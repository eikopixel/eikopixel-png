//! zlib codec calls through libz-sys. The deflate side is configured with
//! libpng 1.6's default write parameters (see `encode`) so the emitted IDAT
//! bytes match the Ruby ground-truth chain (libpng + zlib) exactly; inflate
//! is used for pixel-surface decoding.
//!
//! Every stream carries explicit `zalloc`/`zfree` implemented over Rust's
//! global allocator, because libz-sys compiles zlib with `Z_SOLO` on
//! `wasm32-unknown-unknown` (no C library), where zlib provides no default
//! allocators and refuses null ones.

use crate::Error;
use std::alloc::{alloc_zeroed, dealloc, Layout};
use std::os::raw::{c_char, c_int};

type ZStream = libz_sys::z_stream;

const Z_NO_FLUSH: c_int = 0;
const Z_FINISH: c_int = 4;
const Z_OK: c_int = 0;
const Z_STREAM_END: c_int = 1;
const Z_DEFLATED: c_int = 8;
const Z_FILTERED: c_int = 1;
const Z_BUF_ERROR: c_int = -5;

/// Bytes prepended to every zlib allocation to record its size, and the
/// alignment of the block handed to zlib. 16 bytes holds a `usize` on every
/// target and preserves the strongest natural alignment zlib's structures
/// need (pointers and `uLong`).
const ALLOC_HEADER: usize = 16;
const ALLOC_ALIGN: usize = 16;

/// `zalloc` for zlib streams: the `calloc` equivalent, backed by Rust's
/// global allocator.
///
/// zlib's built-in `zcalloc`/`zcfree` are compiled out when libz-sys builds
/// zlib with `Z_SOLO`, which it does for `wasm32-unknown-unknown` (that
/// target has no C library). In that build `deflateInit2_`/`inflateInit2_`
/// reject a stream whose `zalloc`/`zfree` are null with `Z_STREAM_ERROR`,
/// so every stream must carry explicit allocators. Installing ours on every
/// target keeps a single code path: native output is unaffected (the
/// compressed bytes depend only on zlib's algorithm, not on where its
/// buffers live), and wasm needs no C allocator.
///
/// zlib frees through `zfree`, which receives only the data pointer and the
/// shared `opaque`, so each block carries its total size in a fixed prefix.
unsafe extern "C" fn zalloc(
    _opaque: libz_sys::voidpf,
    items: libz_sys::uInt,
    size: libz_sys::uInt,
) -> libz_sys::voidpf {
    let Some(total) = (items as usize)
        .checked_mul(size as usize)
        .and_then(|bytes| bytes.checked_add(ALLOC_HEADER))
    else {
        return std::ptr::null_mut();
    };
    let Ok(layout) = Layout::from_size_align(total, ALLOC_ALIGN) else {
        return std::ptr::null_mut();
    };
    let base = alloc_zeroed(layout);
    if base.is_null() {
        return std::ptr::null_mut();
    }
    base.cast::<usize>().write(total);
    base.add(ALLOC_HEADER).cast()
}

/// `zfree` counterpart of [`zalloc`]: recover the recorded block size and
/// release the whole allocation.
unsafe extern "C" fn zfree(_opaque: libz_sys::voidpf, ptr: libz_sys::voidpf) {
    if ptr.is_null() {
        return;
    }
    let base = ptr.cast::<u8>().sub(ALLOC_HEADER);
    let total = base.cast::<usize>().read();
    let layout = Layout::from_size_align(total, ALLOC_ALIGN)
        .expect("zlib allocation was recorded with a valid layout");
    dealloc(base, layout);
}

/// Wire a fresh z_stream to [`zalloc`]/[`zfree`]. Must run before zlib's
/// init call: zlib reads these fields first and, under `Z_SOLO`, refuses
/// null allocators.
unsafe fn install_allocators(strm: *mut ZStream) {
    (*strm).zalloc = zalloc;
    (*strm).zfree = zfree;
    (*strm).opaque = std::ptr::null_mut();
}

unsafe fn z_version() -> *const c_char {
    libz_sys::zlibVersion()
}

unsafe fn init_deflate(strm: *mut ZStream, level: i32, window_bits: i32) -> Result<(), Error> {
    install_allocators(strm);
    let ret = libz_sys::deflateInit2_(
        strm,
        level,
        Z_DEFLATED,
        window_bits,
        8, // memLevel: libpng default
        Z_FILTERED,
        z_version(),
        std::mem::size_of::<ZStream>() as c_int,
    );
    if ret == Z_OK {
        Ok(())
    } else {
        Err(Error::Zlib("deflateInit2 failed"))
    }
}

unsafe fn init_inflate(strm: *mut ZStream) -> Result<(), Error> {
    install_allocators(strm);
    let ret = libz_sys::inflateInit2_(
        strm,
        15, // accept any standard zlib stream
        z_version(),
        std::mem::size_of::<ZStream>() as c_int,
    );
    if ret == Z_OK {
        Ok(())
    } else {
        Err(Error::Zlib("inflateInit2 failed"))
    }
}

/// Compress `input` into a zlib stream with the given level and window bits.
///
/// Mirrors libpng's `png_compress_IDAT`: a continuous deflate over the whole
/// input (Z_NO_FLUSH per feed, Z_FINISH at the end), so output is identical
/// to feeding row-by-row as libpng does.
pub(crate) fn zlib_compress(input: &[u8], level: i32, window_bits: i32) -> Result<Vec<u8>, Error> {
    unsafe {
        let mut uninit = std::mem::MaybeUninit::<ZStream>::zeroed();
        init_deflate(uninit.as_mut_ptr(), level, window_bits)?;
        let strm = uninit.assume_init_mut();
        let mut out = Vec::with_capacity(input.len() / 2 + 64);
        let mut cursor = 0usize;
        loop {
            let avail_in = (input.len() - cursor).min(u32::MAX as usize);
            strm.next_in = input[cursor..].as_ptr().cast_mut().cast();
            strm.avail_in = avail_in as libz_sys::uInt;
            let flush = if cursor + avail_in == input.len() {
                Z_FINISH
            } else {
                Z_NO_FLUSH
            };
            loop {
                let before = out.len();
                strm.next_out = out.spare_capacity_mut().as_mut_ptr().cast();
                strm.avail_out = out.capacity().saturating_sub(before) as libz_sys::uInt;
                if strm.avail_out == 0 {
                    out.reserve(4096);
                    continue;
                }
                let ret = libz_sys::deflate(strm, flush);
                let written = out.capacity().saturating_sub(before) - strm.avail_out as usize;
                out.set_len(before + written);
                if ret == Z_STREAM_END {
                    libz_sys::deflateEnd(strm);
                    return Ok(out);
                }
                if ret != Z_OK {
                    libz_sys::deflateEnd(strm);
                    return Err(Error::Zlib("deflate failed"));
                }
                if strm.avail_out == 0 {
                    out.reserve(4096);
                    continue;
                }
                if flush == Z_FINISH {
                    libz_sys::deflateEnd(strm);
                    return Err(Error::Zlib("deflate unfinished"));
                }
                break;
            }
            cursor += avail_in;
        }
    }
}

/// Inflate a zlib stream, returning the decompressed bytes.
pub(crate) fn zlib_decompress(input: &[u8]) -> Result<Vec<u8>, Error> {
    unsafe {
        let mut uninit = std::mem::MaybeUninit::<ZStream>::zeroed();
        init_inflate(uninit.as_mut_ptr())?;
        let strm = uninit.assume_init_mut();
        let mut out: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 65536];
        let mut cursor = 0usize;
        loop {
            let avail_in = (input.len() - cursor).min(u32::MAX as usize);
            strm.next_in = input[cursor..].as_ptr().cast_mut().cast();
            strm.avail_in = avail_in as libz_sys::uInt;
            strm.next_out = chunk.as_mut_ptr().cast();
            strm.avail_out = chunk.len() as libz_sys::uInt;
            let ret = libz_sys::inflate(strm, Z_NO_FLUSH);
            let produced = chunk.len() - strm.avail_out as usize;
            out.extend_from_slice(&chunk[..produced]);
            cursor = input.len() - strm.avail_in as usize;
            if ret == Z_STREAM_END {
                libz_sys::inflateEnd(strm);
                return Ok(out);
            }
            if ret == Z_OK {
                if produced == 0 && cursor == input.len() {
                    libz_sys::inflateEnd(strm);
                    return Err(Error::Zlib("truncated zlib stream"));
                }
                continue;
            }
            if ret == Z_BUF_ERROR {
                libz_sys::inflateEnd(strm);
                return Err(Error::Zlib("truncated zlib stream"));
            }
            libz_sys::inflateEnd(strm);
            return Err(Error::Zlib("inflate failed"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocator_zeroes_and_returns_blocks_of_the_requested_size() {
        unsafe {
            let ptr = zalloc(std::ptr::null_mut(), 4, 16);
            assert!(!ptr.is_null());
            let bytes = std::slice::from_raw_parts(ptr.cast::<u8>(), 64);
            assert!(bytes.iter().all(|&b| b == 0));
            zfree(std::ptr::null_mut(), ptr);
            // zlib frees null pointers on partial-init teardown.
            zfree(std::ptr::null_mut(), std::ptr::null_mut());
        }
    }

    #[test]
    fn allocator_refuses_overflowing_sizes() {
        unsafe {
            let ptr = zalloc(
                std::ptr::null_mut(),
                libz_sys::uInt::MAX,
                libz_sys::uInt::MAX,
            );
            assert!(ptr.is_null());
        }
    }

    #[test]
    fn deflate_stream_installs_explicit_allocators() {
        unsafe {
            let mut uninit = std::mem::MaybeUninit::<ZStream>::zeroed();
            init_deflate(uninit.as_mut_ptr(), 6, 15).expect("deflate init");
            let strm = uninit.assume_init_mut();
            assert_eq!(
                strm.zalloc as *const () as usize,
                zalloc as *const () as usize
            );
            assert_eq!(
                strm.zfree as *const () as usize,
                zfree as *const () as usize
            );
            libz_sys::deflateEnd(strm);
        }
    }

    #[test]
    fn inflate_stream_installs_explicit_allocators() {
        unsafe {
            let mut uninit = std::mem::MaybeUninit::<ZStream>::zeroed();
            init_inflate(uninit.as_mut_ptr()).expect("inflate init");
            let strm = uninit.assume_init_mut();
            assert_eq!(
                strm.zalloc as *const () as usize,
                zalloc as *const () as usize
            );
            assert_eq!(
                strm.zfree as *const () as usize,
                zfree as *const () as usize
            );
            libz_sys::inflateEnd(strm);
        }
    }

    #[test]
    fn round_trips_across_the_allocator() {
        let mut large = Vec::with_capacity(200_000);
        for i in 0..200_000u32 {
            large.push((i % 251) as u8 ^ (i >> 8) as u8);
        }
        let inputs: [&[u8]; 5] = [b"", b"a", b"hello hello hello hello", &[0u8; 4096], &large];
        for input in inputs {
            for level in [0, 1, 6, 9] {
                let compressed = zlib_compress(input, level, 15).expect("compress");
                let round_tripped = zlib_decompress(&compressed).expect("decompress");
                assert_eq!(round_tripped, input, "level {level}");
            }
        }
    }
}

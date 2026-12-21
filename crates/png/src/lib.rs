//! The PNG chunk model: parse the chunks of a PNG stream into typed
//! views over the standard chunk types, keep the raw bytes so a parsed
//! stream round-trips byte-for-byte, and reject malformed structure with
//! typed errors.

use std::fmt;

/// The eight-octet PNG signature.
pub const SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

/// Every way a PNG stream can be malformed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PngError {
    /// The stream does not begin with the PNG signature.
    BadSignature { offset: usize },
    /// The stream ends inside a chunk header, payload, or CRC.
    Truncated { offset: usize, needed: &'static str },
    /// A chunk length exceeds the remaining stream.
    LengthOverrun { offset: usize, declared: usize },
    /// The stream carries no IHDR chunk at all.
    MissingIhdr,
}

impl fmt::Display for PngError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadSignature { offset } => write!(f, "bad PNG signature at byte {offset}"),
            Self::Truncated { offset, needed } => {
                write!(
                    f,
                    "unexpected end of stream at byte {offset}, needed {needed}"
                )
            }
            Self::LengthOverrun { offset, declared } => {
                write!(
                    f,
                    "chunk at byte {offset} declares {declared} bytes past the stream"
                )
            }
            Self::MissingIhdr => write!(f, "the stream carries no IHDR chunk"),
        }
    }
}

impl std::error::Error for PngError {}

/// One PNG chunk: its type, its payload, and its stored CRC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chunk {
    /// The four-octet chunk type, e.g. `IHDR`.
    pub kind: [u8; 4],
    /// The chunk payload octets.
    pub data: Vec<u8>,
    /// The stored CRC-32 over the type and the payload.
    pub crc: u32,
    /// Whether the stored CRC matches the computed one.
    pub crc_valid: bool,
    /// The byte offset of the chunk in the input.
    pub offset: usize,
}

impl Chunk {
    /// The chunk type as a string, e.g. `"IHDR"`.
    pub fn name(&self) -> String {
        String::from_utf8_lossy(&self.kind).into_owned()
    }

    /// Whether the chunk is critical (the first type byte is uppercase).
    pub fn is_critical(&self) -> bool {
        self.kind[0].is_ascii_uppercase()
    }
}

/// The image header chunk, decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ihdr {
    pub width: u32,
    pub height: u32,
    pub bit_depth: u8,
    pub colour_type: u8,
    pub compression: u8,
    pub filter: u8,
    pub interlace: u8,
}

/// A parsed PNG stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Document {
    input: Vec<u8>,
    chunks: Vec<Chunk>,
    ihdr: Ihdr,
}

impl Document {
    /// Parse the PNG signature and every chunk of `bytes`.
    pub fn parse(bytes: &[u8]) -> Result<Self, PngError> {
        if bytes.len() < 8 || bytes[..8] != SIGNATURE {
            return Err(PngError::BadSignature { offset: 0 });
        }
        let mut chunks = Vec::new();
        let mut ihdr: Option<Ihdr> = None;
        let mut cursor = 8usize;
        while cursor < bytes.len() {
            let chunk = read_chunk(bytes, cursor)?;
            if chunk.kind == *b"IHDR" && ihdr.is_none() {
                ihdr = Some(decode_ihdr(&chunk.data)?);
            }
            let start = chunk.offset;
            chunks.push(chunk);
            cursor = start + 12 + chunks.last().unwrap().data.len();
        }
        let ihdr = ihdr.ok_or(PngError::MissingIhdr)?;
        Ok(Self {
            input: bytes.to_vec(),
            chunks,
            ihdr,
        })
    }

    pub fn chunks(&self) -> &[Chunk] {
        &self.chunks
    }

    pub fn ihdr(&self) -> &Ihdr {
        &self.ihdr
    }

    /// The image data chunks (`IDAT`) concatenated, as stored.
    pub fn idat(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for chunk in self.chunks.iter().filter(|c| &c.kind == b"IDAT") {
            out.extend_from_slice(&chunk.data);
        }
        out
    }

    /// The palette entries of a `PLTE` chunk, as RGB triples.
    pub fn palette(&self) -> Option<Vec<[u8; 3]>> {
        let chunk = self.chunks.iter().find(|c| &c.kind == b"PLTE")?;
        Some(chunk.data.as_chunks::<3>().0.to_vec())
    }

    /// The raw input bytes. Round-trips are byte-identical by construction.
    pub fn to_bytes(&self) -> &[u8] {
        &self.input
    }
}

fn read_chunk(bytes: &[u8], offset: usize) -> Result<Chunk, PngError> {
    if offset + 8 > bytes.len() {
        return Err(PngError::Truncated {
            offset,
            needed: "a chunk length and type",
        });
    }
    let length = u32::from_be_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ]) as usize;
    let kind = [
        bytes[offset + 4],
        bytes[offset + 5],
        bytes[offset + 6],
        bytes[offset + 7],
    ];
    let data_start = offset + 8;
    let data_end = data_start + length;
    if data_end + 4 > bytes.len() {
        if data_end > bytes.len() {
            return Err(PngError::LengthOverrun {
                offset,
                declared: length,
            });
        }
        return Err(PngError::Truncated {
            offset: data_end,
            needed: "the chunk CRC",
        });
    }
    let data = bytes[data_start..data_end].to_vec();
    let stored = u32::from_be_bytes([
        bytes[data_end],
        bytes[data_end + 1],
        bytes[data_end + 2],
        bytes[data_end + 3],
    ]);
    let computed = crc32(kind, &data);
    Ok(Chunk {
        kind,
        data,
        crc: stored,
        crc_valid: stored == computed,
        offset,
    })
}

fn decode_ihdr(data: &[u8]) -> Result<Ihdr, PngError> {
    if data.len() < 13 {
        return Err(PngError::Truncated {
            offset: 0,
            needed: "the 13-octet IHDR payload",
        });
    }
    Ok(Ihdr {
        width: u32::from_be_bytes([data[0], data[1], data[2], data[3]]),
        height: u32::from_be_bytes([data[4], data[5], data[6], data[7]]),
        bit_depth: data[8],
        colour_type: data[9],
        compression: data[10],
        filter: data[11],
        interlace: data[12],
    })
}

/// The PNG CRC-32 over a chunk type and its payload.
pub fn crc32(kind: [u8; 4], data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in kind.iter().chain(data.iter()) {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build one chunk with its CRC.
    pub(crate) fn chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(kind);
        out.extend_from_slice(data);
        out.extend_from_slice(&crc32(*kind, data).to_be_bytes());
        out
    }

    pub(crate) fn minimal_png() -> Vec<u8> {
        let mut out = SIGNATURE.to_vec();
        out.extend(chunk(b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 0, 0, 0, 0]));
        out.extend(chunk(b"IDAT", &[0x78, 0x9C, 0x03]));
        out.extend(chunk(b"IEND", &[]));
        out
    }

    #[test]
    fn a_minimal_png_parses_into_typed_chunks() {
        let bytes = minimal_png();
        let document = Document::parse(&bytes).unwrap();
        assert_eq!(document.chunks().len(), 3);
        assert_eq!(document.chunks()[0].name(), "IHDR");
        assert!(document.chunks()[0].is_critical());
        assert!(document.chunks().iter().all(|chunk| chunk.crc_valid));
        let ihdr = document.ihdr();
        assert_eq!((ihdr.width, ihdr.height), (1, 1));
        assert_eq!(ihdr.bit_depth, 8);
        assert_eq!(document.idat(), vec![0x78, 0x9C, 0x03]);
    }

    #[test]
    fn round_trips_are_byte_identical() {
        let bytes = minimal_png();
        let document = Document::parse(&bytes).unwrap();
        assert_eq!(document.to_bytes(), bytes.as_slice());
    }

    #[test]
    fn a_bad_signature_is_a_typed_error() {
        assert!(matches!(
            Document::parse(b"not a png at all"),
            Err(PngError::BadSignature { .. })
        ));
    }

    #[test]
    fn a_truncated_chunk_is_a_typed_error() {
        let mut bytes = minimal_png();
        bytes.truncate(20);
        assert!(matches!(
            Document::parse(&bytes),
            Err(PngError::LengthOverrun { .. }) | Err(PngError::Truncated { .. })
        ));
    }

    #[test]
    fn a_corrupted_crc_is_flagged_not_fatal() {
        let mut bytes = minimal_png();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xFF;
        let document = Document::parse(&bytes).unwrap();
        assert!(document.chunks().iter().any(|chunk| !chunk.crc_valid));
    }

    #[test]
    fn the_crc_check_matches_the_standard_check_value() {
        // CRC-32 of "123456789" is 0xCBF43926; run it through the chunk
        // path: type "IEND" with empty data is the well-known 0xAE426082.
        assert_eq!(crc32(*b"IEND", &[]), 0xAE42_6082);
    }

    #[test]
    fn a_stream_without_ihdr_is_rejected() {
        let mut bytes = SIGNATURE.to_vec();
        bytes.extend(chunk(b"IEND", &[]));
        assert!(matches!(
            Document::parse(&bytes),
            Err(PngError::MissingIhdr)
        ));
    }
}

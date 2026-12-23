#![no_main]

//! Byte-level fuzzing of the PNG chunk model.
//!
//! `Document::parse` is called inside `catch_unwind`: a typed `PngError` is
//! the accepted outcome for malformed input, and a panic is a bug that
//! libFuzzer records as a crash artifact. Every accepted stream is checked
//! against the chunk-model invariants (contiguous spans, CRC flags, bounded
//! views, and a byte-identical reserialization).

#[path = "../common.rs"]
mod common;

use libfuzzer_sys::fuzz_target;
use std::panic::catch_unwind;

fuzz_target!(|data: &[u8]| {
    // Fail outside the catch so libFuzzer records the crashing input.
    catch_unwind(|| common::check(data)).expect("binary PNG parser panicked");
});

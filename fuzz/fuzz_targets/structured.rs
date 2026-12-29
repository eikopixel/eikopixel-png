#![no_main]

//! Structure-aware fuzzing of PNG chunk framing.
//!
//! Byte-level mutation rarely produces a stream whose chunk lengths, types
//! and CRCs line up, so the chunk walk and the typed views stay shallow.
//! This target keeps the input chunk-shaped. Its custom mutator splits the
//! input (a seed PNG or an earlier discovery) into framed chunks, mutates
//! whole chunks and their framing fields, and frames the result again:
//!
//! - chunk types swapped for the standard critical and ancillary types or
//!   for arbitrary four-letter types;
//! - declared lengths that disagree with the payload octets that follow;
//! - stored CRCs left valid, bit-flipped, or replaced with arbitrary words;
//! - spliced, duplicated, dropped and reordered chunks, with the IHDR
//!   chunk moved past other chunks, repeated or removed;
//! - fresh IHDR (including short payloads), IDAT, PLTE, IEND and ancillary
//!   chunks inserted at any position;
//! - payload octets mutated inside otherwise valid framing;
//! - a tail of unframed octets after the last chunk.
//!
//! The target parses inside `catch_unwind`. A typed `Error` is an accepted
//! outcome; a panic is a bug. A successful parse must also keep the
//! chunk-model invariants: a byte-identical reserialization from the parsed
//! chunk fields, contiguous chunk spans covering the input, CRC agreement
//! with the model's `Chunk::crc`, and the header view matching the IHDR
//! payload.

#[path = "../common.rs"]
mod common;

use eikopixel_png::{Chunk, SIGNATURE};
use libfuzzer_sys::{fuzz_crossover, fuzz_mutator, fuzz_target};
use std::panic::catch_unwind;

/// The largest payload one mutation grows a chunk to.
const MAX_CHUNK_DATA: usize = 16 * 1024;

/// CRC-32 over a chunk type and payload, through the model's `Chunk::crc`.
fn crc32(kind: [u8; 4], data: &[u8]) -> u32 {
    Chunk {
        kind,
        data: data.to_vec(),
    }
    .crc()
}

fuzz_target!(|data: &[u8]| {
    // Fail outside the catch so libFuzzer records the crashing input.
    catch_unwind(|| common::check(data)).expect("structured PNG decode panicked");
});

/// One framed chunk. `declared` is the length written in the header, which
/// mutations may set apart from the payload octets that follow; `stored` is
/// the CRC written after the payload (`None` writes the recomputed CRC).
#[derive(Clone)]
struct ChunkItem {
    kind: [u8; 4],
    data: Vec<u8>,
    declared: u32,
    stored: Option<u32>,
}

#[derive(Clone)]
enum Item {
    Chunk(ChunkItem),
    /// Octets after the last framable chunk, kept as they are.
    Tail(Vec<u8>),
}

fn known_kind(index: usize) -> [u8; 4] {
    match index % 10 {
        0 => *b"IHDR",
        1 => *b"IDAT",
        2 => *b"PLTE",
        3 => *b"IEND",
        4 => *b"tEXt",
        5 => *b"gAMA",
        6 => *b"pHYs",
        7 => *b"iCCP",
        8 => *b"sRGB",
        _ => *b"zTXt",
    }
}

/// Split a PNG stream into framed chunks, keeping any unframeable rest as a
/// tail. A stream without the PNG signature is kept whole as a tail.
fn decompose(bytes: &[u8]) -> Vec<Item> {
    let Some(rest) = bytes.strip_prefix(&SIGNATURE) else {
        return vec![Item::Tail(bytes.to_vec())];
    };
    let mut items = Vec::new();
    let mut cursor = 0usize;
    while cursor + 8 <= rest.len() {
        let declared = u32::from_be_bytes(rest[cursor..cursor + 4].try_into().unwrap());
        let kind: [u8; 4] = rest[cursor + 4..cursor + 8].try_into().unwrap();
        let data_start = cursor + 8;
        let Some(data_end) = data_start.checked_add(declared as usize) else {
            break;
        };
        let Some(crc_end) = data_end.checked_add(4) else {
            break;
        };
        if crc_end > rest.len() {
            break;
        }
        let stored = u32::from_be_bytes(rest[data_end..crc_end].try_into().unwrap());
        items.push(Item::Chunk(ChunkItem {
            kind,
            data: rest[data_start..data_end].to_vec(),
            declared,
            stored: Some(stored),
        }));
        cursor = crc_end;
    }
    if cursor < rest.len() {
        items.push(Item::Tail(rest[cursor..].to_vec()));
    }
    items
}

/// Frame the items again, writing each declared length and stored CRC as it
/// stands.
fn encode(items: &[Item]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&SIGNATURE);
    for item in items {
        match item {
            Item::Tail(bytes) => out.extend_from_slice(bytes),
            Item::Chunk(chunk) => {
                out.extend_from_slice(&chunk.declared.to_be_bytes());
                out.extend_from_slice(&chunk.kind);
                out.extend_from_slice(&chunk.data);
                let crc = chunk
                    .stored
                    .unwrap_or_else(|| crc32(chunk.kind, &chunk.data));
                out.extend_from_slice(&crc.to_be_bytes());
            }
        }
    }
    out
}

/// splitmix64: the mutator stays deterministic for a given libFuzzer seed.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// A value in `0..n`, or 0 when `n` is 0.
    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }
}

fn chunk_indices(items: &[Item]) -> Vec<usize> {
    items
        .iter()
        .enumerate()
        .filter(|(_, item)| matches!(item, Item::Chunk(_)))
        .map(|(index, _)| index)
        .collect()
}

fn pick_chunk(items: &[Item], rng: &mut Rng) -> Option<usize> {
    let indices = chunk_indices(items);
    if indices.is_empty() {
        None
    } else {
        Some(indices[rng.below(indices.len())])
    }
}

fn fresh_chunk(kind: [u8; 4], data: Vec<u8>) -> Item {
    let declared = data.len() as u32;
    Item::Chunk(ChunkItem {
        kind,
        data,
        declared,
        stored: None,
    })
}

fn mutate(items: &mut Vec<Item>, rng: &mut Rng) {
    let len = items.len();
    match rng.below(15) {
        // Duplicate a chunk somewhere else in the stream.
        0 if len > 0 => {
            let copy = items[rng.below(len)].clone();
            items.insert(rng.below(len + 1), copy);
        }
        // Drop a chunk.
        1 if len > 0 => {
            items.remove(rng.below(len));
        }
        // Swap two chunks.
        2 if len > 1 => {
            let (a, b) = (rng.below(len), rng.below(len));
            items.swap(a, b);
        }
        // Move one chunk to another position.
        3 if len > 1 => {
            let item = items.remove(rng.below(len));
            let at = rng.below(items.len() + 1);
            items.insert(at, item);
        }
        // Give a chunk another type: a standard type or random letters.
        4 => {
            if let Some(index) = pick_chunk(items, rng) {
                if let Item::Chunk(chunk) = &mut items[index] {
                    chunk.kind = if rng.below(4) == 0 {
                        let mut kind = [0u8; 4];
                        for byte in &mut kind {
                            *byte = b'A' + (rng.next() % 58) as u8;
                        }
                        kind
                    } else {
                        known_kind(rng.below(10))
                    };
                }
            }
        }
        // Insert a fresh, correctly framed chunk.
        5 => {
            let kind = known_kind(rng.below(10));
            let size = if kind == *b"IHDR" {
                // Some IHDR payloads stay short of the 13 octets.
                rng.below(20)
            } else {
                rng.below(48)
            };
            let item = fresh_chunk(kind, rng.bytes(size));
            items.insert(rng.below(len + 1), item);
        }
        // Declare a length that disagrees with the octets that follow.
        6 => {
            if let Some(index) = pick_chunk(items, rng) {
                if let Item::Chunk(chunk) = &mut items[index] {
                    let actual = chunk.data.len() as u32;
                    chunk.declared = match rng.below(6) {
                        0 => 0,
                        1 => actual.saturating_add(1),
                        2 => actual.saturating_sub(1),
                        3 => u32::MAX,
                        4 => actual.saturating_add(12),
                        _ => (rng.next() % 65_536) as u32,
                    };
                }
            }
        }
        // Store a CRC that is valid, bit-flipped, or arbitrary.
        7 => {
            if let Some(index) = pick_chunk(items, rng) {
                if let Item::Chunk(chunk) = &mut items[index] {
                    let valid = crc32(chunk.kind, &chunk.data);
                    chunk.stored = match rng.below(4) {
                        0 => None,
                        1 => Some(valid),
                        2 => Some(valid ^ (1u32 << rng.below(32))),
                        _ => Some(rng.next() as u32),
                    };
                }
            }
        }
        // Mutate the payload octets inside otherwise valid framing.
        8 => {
            if let Some(index) = pick_chunk(items, rng) {
                if let Item::Chunk(chunk) = &mut items[index] {
                    let size = chunk.data.len();
                    let room = (size * 2 + 16).min(MAX_CHUNK_DATA).max(size);
                    chunk.data.resize(room, 0);
                    let new_size = libfuzzer_sys::fuzzer_mutate(&mut chunk.data, size, room);
                    chunk.data.truncate(new_size);
                    if rng.below(2) == 0 {
                        chunk.declared = new_size as u32;
                    }
                }
            }
        }
        // Insert a fresh IHDR chunk, possibly not at the front.
        9 => {
            let size = if rng.below(2) == 0 { 13 } else { rng.below(20) };
            let item = fresh_chunk(*b"IHDR", rng.bytes(size));
            items.insert(rng.below(len + 1), item);
        }
        // Cut a chunk's payload short or grow it with zeros.
        10 => {
            if let Some(index) = pick_chunk(items, rng) {
                if let Item::Chunk(chunk) = &mut items[index] {
                    if rng.below(2) == 0 {
                        let at = rng.below(chunk.data.len() + 1);
                        chunk.data.truncate(at);
                    } else {
                        let extra = rng.below(32);
                        chunk.data.resize(chunk.data.len() + extra, 0);
                    }
                }
            }
        }
        // Append or replace a tail of unframed octets.
        11 => {
            let size = rng.below(32);
            let tail = Item::Tail(rng.bytes(size));
            let existing = items
                .iter()
                .position(|item| matches!(item, Item::Tail(_)))
                .unwrap_or(items.len());
            if existing < items.len() {
                items[existing] = tail;
            } else {
                items.push(tail);
            }
        }
        // Mutate the tail octets.
        12 => {
            if let Some(index) = items
                .iter()
                .position(|item| matches!(item, Item::Tail(_)))
            {
                if let Item::Tail(tail) = &mut items[index] {
                    let size = tail.len();
                    let room = (size * 2 + 16).min(MAX_CHUNK_DATA).max(size);
                    tail.resize(room, 0);
                    let new_size = libfuzzer_sys::fuzzer_mutate(tail, size, room);
                    tail.truncate(new_size);
                }
            }
        }
        // Cut a chunk short, leaving a tail from its partial framing.
        13 if len > 0 => {
            let at = rng.below(len);
            let bytes = encode(&items[at..=at]);
            let cut = rng.below(bytes.len() + 1);
            items[at] = Item::Tail(bytes[..cut].to_vec());
        }
        // Drop the tail.
        14 => {
            if let Some(index) = items
                .iter()
                .position(|item| matches!(item, Item::Tail(_)))
            {
                items.remove(index);
            }
        }
        _ => {}
    }
}

fuzz_mutator!(|data: &mut [u8], size: usize, max_size: usize, seed: u32| {
    let mut rng = Rng(u64::from(seed));
    // A share of plain byte mutations keeps libFuzzer's own search in play.
    if rng.below(8) == 0 {
        return libfuzzer_sys::fuzzer_mutate(data, size, max_size);
    }
    let mut items = decompose(&data[..size]);
    for _ in 0..=rng.below(4) {
        mutate(&mut items, &mut rng);
    }
    let bytes = encode(&items);
    let len = bytes.len().min(max_size);
    data[..len].copy_from_slice(&bytes[..len]);
    len
});

fuzz_crossover!(|data1: &[u8], data2: &[u8], out: &mut [u8], seed: u32| {
    // Splice a run of whole chunks from the second input into the first.
    let mut rng = Rng(u64::from(seed));
    let first = decompose(data1);
    let second = decompose(data2);
    let at = rng.below(first.len() + 1);
    let start = rng.below(second.len() + 1);
    let end = start + rng.below(second.len() - start + 1);
    let mut items = first[..at].to_vec();
    items.extend_from_slice(&second[start..end]);
    items.extend_from_slice(&first[at..]);
    let bytes = encode(&items);
    let len = bytes.len().min(out.len());
    out[..len].copy_from_slice(&bytes[..len]);
    len
});

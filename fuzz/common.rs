//! Shared invariant checks for the PNG chunk-tree model.
//!
//! `Png::decode` returns `Ok` or a typed `Error`; a panic is a bug.
//! Whenever a stream decodes, the chunk model must keep its contract: the
//! chunks are contiguous and cover the whole input after the signature,
//! every stored CRC equals a fresh `Chunk::crc` computation, the header view
//! matches the IHDR payload, and re-serializing the model reproduces the
//! input byte-for-byte.

use eikopixel_png::{Png, SIGNATURE};

/// Parse `data` and, when it is accepted, check the chunk-model invariants.
pub fn check(data: &[u8]) {
    let Ok(model) = Png::decode(data) else {
        // A typed decode error is the accepted outcome for malformed input.
        return;
    };

    assert_eq!(
        model.serialize(),
        data,
        "the round trip is not byte-identical"
    );

    let chunks = &model.chunks;
    assert!(!chunks.is_empty(), "a decoded stream carries no chunks");
    assert_eq!(chunks[0].kind, *b"IHDR", "IHDR is not the first chunk");
    assert_eq!(
        chunks[chunks.len() - 1].kind,
        *b"IEND",
        "IEND is not the last chunk"
    );

    let mut cursor = SIGNATURE.len();
    let mut rebuilt = Vec::with_capacity(data.len());
    rebuilt.extend_from_slice(&SIGNATURE);
    for chunk in chunks {
        assert!(
            chunk.kind.iter().all(|byte| byte.is_ascii_alphabetic()),
            "a chunk kind is not four ASCII letters"
        );
        let end = cursor + 12 + chunk.data.len();
        assert!(end <= data.len(), "a chunk span runs past the input");
        assert_eq!(
            &data[cursor..cursor + 4],
            &(chunk.data.len() as u32).to_be_bytes(),
            "a chunk offset does not point at its length"
        );
        assert_eq!(
            &data[cursor + 4..cursor + 8],
            &chunk.kind,
            "a chunk offset does not point at its type"
        );
        assert_eq!(
            &data[cursor + 8..cursor + 8 + chunk.data.len()],
            chunk.data.as_slice(),
            "a chunk payload differs from the input bytes"
        );
        let stored = u32::from_be_bytes(
            data[end - 4..end]
                .try_into()
                .expect("four CRC octets are present"),
        );
        assert_eq!(chunk.crc(), stored, "the stored CRC differs from Chunk::crc");

        // Re-serialize the chunk from the parsed fields.
        rebuilt.extend_from_slice(&(chunk.data.len() as u32).to_be_bytes());
        rebuilt.extend_from_slice(&chunk.kind);
        rebuilt.extend_from_slice(&chunk.data);
        rebuilt.extend_from_slice(&chunk.crc().to_be_bytes());

        cursor = end;
    }
    assert_eq!(cursor, data.len(), "the chunks do not cover the input");
    assert_eq!(rebuilt, data, "reserialized chunks differ from the input");

    // The IHDR view is decoded from the first IHDR chunk; check it matches.
    let ihdr_chunk = &chunks[0];
    assert!(
        ihdr_chunk.data.len() == 13,
        "the IHDR payload is not 13 octets"
    );
    let ihdr = model.ihdr;
    let payload = &ihdr_chunk.data;
    assert_eq!(
        ihdr.width,
        u32::from_be_bytes(payload[0..4].try_into().unwrap())
    );
    assert_eq!(
        ihdr.height,
        u32::from_be_bytes(payload[4..8].try_into().unwrap())
    );
    assert_eq!(ihdr.bit_depth, payload[8]);
    assert_eq!(ihdr.color_type, payload[9]);
    assert_eq!(ihdr.compression_method, payload[10]);
    assert_eq!(ihdr.filter_method, payload[11]);
    assert_eq!(ihdr.interlace_method, payload[12]);

    let idat = model.idat();
    assert!(
        idat.len() <= data.len(),
        "IDAT payload exceeds the input size"
    );
    let joined: Vec<u8> = chunks
        .iter()
        .filter(|chunk| &chunk.kind == b"IDAT")
        .flat_map(|chunk| chunk.data.iter().copied())
        .collect();
    assert_eq!(idat, joined, "idat() disagrees with the IDAT chunks");
}

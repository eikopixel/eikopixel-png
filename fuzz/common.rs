//! Shared invariant checks for the PNG chunk model.
//!
//! `Document::parse` returns `Ok` or a typed `PngError`; a panic is a bug.
//! Whenever a stream parses, the chunk model must keep its contract: the
//! chunks are contiguous and cover the whole input after the signature,
//! every stored CRC and its validity flag agree with a fresh `crc32`
//! computation, the typed views stay bounded by the input size, and
//! re-serializing the parsed chunks reproduces the input byte-for-byte.

use eikopixel_png::{crc32, Document, SIGNATURE};

/// Parse `data` and, when it is accepted, check the chunk-model invariants.
pub fn check(data: &[u8]) {
    let Ok(document) = Document::parse(data) else {
        // A typed parse error is the accepted outcome for malformed input.
        return;
    };

    assert_eq!(
        document.to_bytes(),
        data,
        "the round trip is not byte-identical"
    );

    let chunks = document.chunks();
    assert!(!chunks.is_empty(), "a parsed stream carries no chunks");
    assert!(
        chunks.len() <= (data.len() - SIGNATURE.len()) / 12,
        "{} chunks framed from {} octets",
        chunks.len(),
        data.len()
    );

    let mut cursor = SIGNATURE.len();
    let mut rebuilt = Vec::with_capacity(data.len());
    rebuilt.extend_from_slice(&SIGNATURE);
    for chunk in chunks {
        assert_eq!(chunk.offset, cursor, "chunk offsets are not contiguous");
        let end = chunk.offset + 12 + chunk.data.len();
        assert!(end <= data.len(), "a chunk span runs past the input");
        assert_eq!(
            &data[chunk.offset..chunk.offset + 4],
            &(chunk.data.len() as u32).to_be_bytes(),
            "a chunk offset does not point at its length"
        );
        assert_eq!(
            &data[chunk.offset + 4..chunk.offset + 8],
            &chunk.kind,
            "a chunk offset does not point at its type"
        );
        assert_eq!(
            &data[chunk.offset + 8..chunk.offset + 8 + chunk.data.len()],
            chunk.data.as_slice(),
            "a chunk payload differs from the input bytes"
        );
        let stored = u32::from_be_bytes(
            data[end - 4..end]
                .try_into()
                .expect("four CRC octets are present"),
        );
        assert_eq!(chunk.crc, stored, "the stored CRC differs from the input");
        assert_eq!(
            chunk.crc_valid,
            stored == crc32(chunk.kind, &chunk.data),
            "the CRC validity flag disagrees with the recomputed CRC"
        );
        assert_eq!(
            chunk.is_critical(),
            chunk.kind[0].is_ascii_uppercase(),
            "criticality disagrees with the first type octet"
        );
        assert_eq!(
            chunk.name(),
            String::from_utf8_lossy(&chunk.kind),
            "the chunk name disagrees with the chunk type"
        );

        // Re-serialize the chunk from the parsed fields.
        rebuilt.extend_from_slice(&(chunk.data.len() as u32).to_be_bytes());
        rebuilt.extend_from_slice(&chunk.kind);
        rebuilt.extend_from_slice(&chunk.data);
        rebuilt.extend_from_slice(&chunk.crc.to_be_bytes());

        cursor = end;
    }
    assert_eq!(cursor, data.len(), "the chunks do not cover the input");
    assert_eq!(rebuilt, data, "reserialized chunks differ from the input");

    // The IHDR view is decoded from the first IHDR chunk; check it matches.
    let ihdr_chunk = chunks
        .iter()
        .find(|chunk| &chunk.kind == b"IHDR")
        .expect("a parsed document always has an IHDR chunk");
    assert!(ihdr_chunk.data.len() >= 13, "the IHDR payload is too short");
    let ihdr = document.ihdr();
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
    assert_eq!(ihdr.colour_type, payload[9]);
    assert_eq!(ihdr.compression, payload[10]);
    assert_eq!(ihdr.filter, payload[11]);
    assert_eq!(ihdr.interlace, payload[12]);

    let idat = document.idat();
    assert!(
        idat.len() <= data.len(),
        "IDAT payload exceeds the input size"
    );
    if let Some(palette) = document.palette() {
        assert!(
            palette.len() * 3 <= data.len(),
            "PLTE palette exceeds the input size"
        );
    }
}

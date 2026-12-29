//! Conformance against the shared corpus when the eikopixel-png-testsuite
//! checkout is present: every valid stream decodes to the manifest's IHDR,
//! chunk and frame facts and round-trips byte-stably; every invalid stream is
//! refused (the chunk grammar by `Png::decode`, the pixel stream by
//! `surface`).

use eikopixel_png::surface::surface;
use eikopixel_png::Png;
use std::fs;
use std::path::{Path, PathBuf};

/// Error kinds recorded by the manifest that live above the PNG chunk
/// grammar: APNG container rules (acTL/fcTL/fdAT sequencing and frame
/// counts). The chunk-tree model retains those chunks verbatim but does not
/// model animation frames, so these fixtures are structurally valid chunk
/// streams and decode as such.
const APNG_CONTAINER_RULES: &[&str] = &[
    "apng_actl_after_idat",
    "apng_frame_count_mismatch",
    "apng_missing_actl",
    "apng_sequence_order",
];

fn suite_dir() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("EIKOPIXEL_PNG_TESTSUITE") {
        return Some(PathBuf::from(path));
    }
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .find_map(|dir| {
            let candidate = dir.join("eikopixel-png-testsuite");
            (candidate
                .join("expectations")
                .join("manifest.json")
                .exists())
            .then_some(candidate)
        })
}

/// The acTL chunk payload as `(num_frames, num_plays)`.
fn actl_facts(png: &Png) -> Option<(u64, u64)> {
    png.chunks
        .iter()
        .find(|chunk| &chunk.kind == b"acTL")
        .and_then(|chunk| {
            let frames = u32::from_be_bytes(chunk.data.get(0..4)?.try_into().ok()?);
            let plays = u32::from_be_bytes(chunk.data.get(4..8)?.try_into().ok()?);
            Some((u64::from(frames), u64::from(plays)))
        })
}

#[test]
fn the_shared_corpus_matches_the_manifest() {
    let Some(suite) = suite_dir() else {
        eprintln!("skipping: no eikopixel-png-testsuite checkout next to this repo");
        return;
    };
    let manifest: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(suite.join("expectations").join("manifest.json"))
            .expect("manifest is readable"),
    )
    .expect("manifest is valid JSON");
    let corpus = suite.join("corpus");

    let mut checked = 0;
    let mut apng_container = 0;
    let mut seen: Vec<String> = Vec::new();
    for fixture in fs::read_dir(corpus.join("synthetic")).expect("synthetic directory is readable")
    {
        let path = fixture.expect("fixture is readable").path();
        let relative = format!(
            "synthetic/{}",
            path.file_name().expect("fixture name").to_string_lossy()
        );
        let Some(entry) = manifest["fixtures"].get(&relative) else {
            panic!("{relative}: missing from the manifest");
        };
        let bytes = fs::read(&path).expect("fixture is readable");
        let decoded = Png::decode(&bytes);
        checked += 1;
        seen.push(relative.clone());

        match entry["status"].as_str().expect("manifest status") {
            "ok" => {
                let png = decoded.unwrap_or_else(|error| {
                    panic!("{relative}: the suite expects a clean decode; failed with {error}")
                });
                let ihdr = &png.ihdr;
                assert_eq!(
                    i64::from(ihdr.width),
                    entry["width"].as_i64().expect("manifest width"),
                    "{relative}: width differs from the manifest"
                );
                assert_eq!(
                    i64::from(ihdr.height),
                    entry["height"].as_i64().expect("manifest height"),
                    "{relative}: height differs from the manifest"
                );
                assert_eq!(
                    i64::from(ihdr.bit_depth),
                    entry["bit_depth"].as_i64().expect("manifest bit depth"),
                    "{relative}: bit depth differs from the manifest"
                );
                assert_eq!(
                    i64::from(ihdr.color_type),
                    entry["color_type"].as_i64().expect("manifest color type"),
                    "{relative}: color type differs from the manifest"
                );
                assert_eq!(
                    i64::from(ihdr.interlace_method),
                    entry["interlace"].as_i64().expect("manifest interlace"),
                    "{relative}: interlace method differs from the manifest"
                );

                let kinds: Vec<String> = png
                    .chunks
                    .iter()
                    .map(|chunk| String::from_utf8_lossy(&chunk.kind).into_owned())
                    .collect();
                let expected_chunks: Vec<String> = entry["chunks"]
                    .as_array()
                    .expect("manifest chunks")
                    .iter()
                    .map(|kind| kind.as_str().expect("chunk kind").to_string())
                    .collect();
                assert_eq!(
                    kinds, expected_chunks,
                    "{relative}: chunk sequence differs from the manifest"
                );

                if let Some(plays) = entry.get("plays").and_then(|v| v.as_i64()) {
                    let (frames, actual_plays) = actl_facts(&png).unwrap_or_else(|| {
                        panic!("{relative}: the manifest names plays but no acTL chunk parsed")
                    });
                    assert_eq!(
                        frames,
                        entry["frames"].as_u64().expect("manifest frames"),
                        "{relative}: acTL frame count differs from the manifest"
                    );
                    assert_eq!(
                        actual_plays, plays as u64,
                        "{relative}: acTL play count differs from the manifest"
                    );
                }

                assert_eq!(
                    png.serialize(),
                    bytes,
                    "{relative}: the chunk tree does not round-trip byte-stably"
                );

                let image = surface(&png).unwrap_or_else(|error| {
                    panic!("{relative}: the suite expects a decodable pixel stream; failed with {error}")
                });
                assert_eq!(
                    i64::from(image.width),
                    entry["width"].as_i64().expect("manifest width"),
                    "{relative}: surface width differs from the manifest"
                );
                assert_eq!(
                    i64::from(image.height),
                    entry["height"].as_i64().expect("manifest height"),
                    "{relative}: surface height differs from the manifest"
                );
                assert_eq!(
                    image.rgba.len() as u64,
                    image.width as u64 * image.height as u64 * 4,
                    "{relative}: surface is not RGBA-8"
                );
            }
            "error" => {
                let kind = entry["error"].as_str().expect("manifest error kind");
                if APNG_CONTAINER_RULES.contains(&kind) {
                    // Structurally valid chunk stream; the APNG container
                    // rule is not part of the chunk-tree model.
                    assert!(
                        decoded.is_ok(),
                        "{relative}: the chunk stream is well formed, but {kind} rejected it"
                    );
                    apng_container += 1;
                    continue;
                }
                match kind {
                    "bad_zlib" => {
                        // The chunk grammar is intact; the pixel stream is
                        // refused by the surface decoder.
                        let png = decoded.unwrap_or_else(|error| {
                            panic!("{relative}: bad-zlib is a pixel-stream error, not a chunk error: {error}")
                        });
                        assert!(
                            surface(&png).is_err(),
                            "{relative}: the suite expects a zlib rejection"
                        );
                    }
                    _ => assert!(
                        decoded.is_err(),
                        "{relative}: the suite expects {kind}; eikopixel-png accepted it"
                    ),
                }
            }
            other => panic!("{relative}: unknown status {other}"),
        }
    }

    let mut manifest_fixtures: Vec<String> = manifest["fixtures"]
        .as_object()
        .expect("manifest fixtures")
        .keys()
        .cloned()
        .collect();
    manifest_fixtures.sort();
    seen.sort();
    assert_eq!(
        seen, manifest_fixtures,
        "the corpus and the manifest disagree on the fixture set"
    );
    assert!(
        checked >= 50,
        "the corpus unexpectedly shrank: only {checked} fixtures"
    );
    eprintln!(
        "eikopixel-png-testsuite: checked {checked} fixtures ({apng_container} APNG container rules outside the chunk-tree model)"
    );
}

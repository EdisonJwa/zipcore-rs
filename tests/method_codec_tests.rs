//! Real archives using methods 9 (Deflate64), 14 (LZMA), 95 (XZ) and 98 (PPMd), produced by
//! 7-Zip 25.01.
//!
//! These methods are relatively rare, and a decoder that silently produces garbage is worse than
//! one that refuses: the CRC-32 check is what makes these tests meaningful, because it fails if
//! the decoded bytes are wrong in any way.
//!
//! Regenerate with:
//!   7z a -tzip -mm=Deflate64 out.zip payload.txt
//!   7z a -tzip -mm=LZMA      out.zip payload.txt
//!   7z a -tzip -mm=XZ        out.zip payload.txt
//!   7z a -tzip -mm=PPMd      out.zip payload.txt

mod common;

#[allow(unused_imports)]
use common::codec_fixtures::{SEVEN_ZIP_DEFLATE64, SEVEN_ZIP_LZMA, SEVEN_ZIP_PPMD, SEVEN_ZIP_XZ};
use std::io::Cursor;
#[allow(unused_imports)]
use std::io::Read;
use zipcore::{Archive, Compression, Error};

/// The archive's single entry must decode to a repeating "Line N of a repetitive corpus" text.
#[allow(dead_code)]
fn check_decoded(archive_bytes: &[u8], expected_method: u16) {
    let mut archive =
        Archive::new(Cursor::new(archive_bytes.to_vec())).expect("the archive must parse");
    let entry = archive.entries().first().expect("one entry");
    assert_eq!(entry.method(), expected_method, "unexpected method id");

    let data = archive.read_entry(0).expect("the entry must decode");
    // 400 lines of that sentence, so check the shape rather than embedding 30 KB of text.
    assert_eq!(data.len(), 29_890, "unexpected decoded length");
    let text = String::from_utf8(data).expect("payload is UTF-8");
    assert!(
        text.starts_with("Line 0 of a repetitive corpus"),
        "{:?}",
        &text[..40]
    );
    assert!(
        text.contains("Line 399 of a repetitive corpus"),
        "payload is truncated"
    );
    // Reading it again must give the same answer.
    assert_eq!(archive.read_entry(0).unwrap().len(), 29_890);
}

#[cfg(feature = "deflate64")]
#[test]
fn reads_a_deflate64_entry() {
    check_decoded(SEVEN_ZIP_DEFLATE64, 9);
}

#[cfg(feature = "lzma")]
#[test]
fn reads_an_lzma_entry() {
    check_decoded(SEVEN_ZIP_LZMA, 14);
}

#[cfg(feature = "ppmd")]
#[test]
fn reads_a_ppmd_entry() {
    check_decoded(SEVEN_ZIP_PPMD, 98);
}

/// Removing two trailing range-coder bytes still lets the old decoder emit all 29,890 declared
/// bytes with the original CRC. The PPMd tail validator must refuse that damaged stream.
#[cfg(feature = "ppmd")]
#[test]
fn truncated_ppmd_range_coder_tail_is_rejected() {
    let original = SEVEN_ZIP_PPMD;
    let intact = Archive::new(Cursor::new(original.to_vec())).unwrap();
    let expected_entry = intact.entries()[0].clone();
    let central = original
        .windows(4)
        .position(|window| window == b"PK\x01\x02")
        .expect("fixture has a central directory");
    let name_len = u16::from_le_bytes([original[26], original[27]]) as usize;
    let extra_len = u16::from_le_bytes([original[28], original[29]]) as usize;
    let payload_at = 30 + name_len + extra_len;
    let compressed =
        u32::from_le_bytes(original[central + 20..central + 24].try_into().unwrap()) as usize;
    assert_eq!(payload_at + compressed, central);

    let cut = 2usize;
    let mut bytes = original.to_vec();
    bytes.drain(central - cut..central);
    let damaged_central = central - cut;
    let damaged_size = (compressed - cut) as u32;
    bytes[18..22].copy_from_slice(&damaged_size.to_le_bytes());
    bytes[damaged_central + 20..damaged_central + 24].copy_from_slice(&damaged_size.to_le_bytes());
    let eocd = bytes
        .windows(4)
        .rposition(|window| window == b"PK\x05\x06")
        .expect("fixture has an EOCD");
    let recorded_cd = u32::from_le_bytes(bytes[eocd + 16..eocd + 20].try_into().unwrap());
    bytes[eocd + 16..eocd + 20].copy_from_slice(&(recorded_cd - cut as u32).to_le_bytes());

    let mut damaged = Archive::new(Cursor::new(bytes)).expect("truncated fixture still parses");
    assert_eq!(
        damaged.entries()[0].uncompressed_size(),
        expected_entry.uncompressed_size()
    );
    assert_eq!(damaged.entries()[0].crc32(), expected_entry.crc32());
    let error = match damaged.read_entry(0) {
        Ok(data) => panic!(
            "truncated PPMd stream was accepted with {} bytes",
            data.len()
        ),
        Err(error) => error,
    };
    match error {
        Error::Io(error) => {
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
            assert!(error.to_string().contains("PPMd"), "{error}");
        }
        other => panic!("expected a PPMd integrity error, got {other:?}"),
    }
}

/// Without the feature, the error must name the method and the feature that would enable it,
/// rather than returning ciphertext-shaped garbage.
#[test]
fn without_the_feature_the_method_is_named_not_guessed() {
    // Only the fixtures whose feature is *off* are interesting here.
    #[allow(unused_mut)]
    let mut cases: Vec<(&[u8], u16, &str)> = Vec::new();
    #[cfg(not(feature = "deflate64"))]
    cases.push((SEVEN_ZIP_DEFLATE64, 9, "Deflate64"));
    #[cfg(not(feature = "lzma"))]
    cases.push((SEVEN_ZIP_LZMA, 14, "LZMA"));
    #[cfg(not(feature = "ppmd"))]
    cases.push((SEVEN_ZIP_PPMD, 98, "PPMd"));
    for (bytes, method, name) in cases {
        let supported = Compression::from_method(method).is_supported();
        if supported {
            continue;
        }
        let mut archive = Archive::new(Cursor::new(bytes.to_vec())).expect("parses");
        let error = archive.read_entry(0).unwrap_err();
        let message = error.to_string();
        assert!(
            message.contains(&method.to_string()) || message.contains(name),
            "error should identify method {method} ({name}), got: {message}"
        );
        assert!(
            matches!(error, Error::UnsupportedCompression { .. }),
            "{error:?}"
        );
    }
}

/// A corrupted payload must be an error, not a panic or a short read reported as success.
///
/// The archive structure is left intact so it still parses; only the compressed bytes are
/// damaged. This is the case that matters, because a decoder handed bad data must fail rather
/// than return whatever it managed to produce.
#[cfg(feature = "lzma")]
#[test]
fn a_corrupted_lzma_payload_is_an_error() {
    let mut bytes = SEVEN_ZIP_LZMA.to_vec();
    // The payload follows the 30-byte local header plus the 10-byte name "payload.txt".
    let payload_at = 30 + "payload.txt".len() + 9; // skip the LZMA header too
    for offset in 0..24 {
        bytes[payload_at + offset] ^= 0xFF;
    }
    let mut archive = Archive::new(Cursor::new(bytes)).unwrap();
    // The LZMA decoder runs eagerly (it drives its own output loop), so the failure surfaces when
    // the entry is opened rather than on the first read. Either surface is acceptable; silently
    // returning garbage is not.
    // `by_index` may succeed lazily and fail on read, or fail outright; both are fine, and the
    // only unacceptable outcome is a clean decode.
    let decoded_ok = match archive.by_index(0) {
        Ok(mut file) => {
            let mut out = Vec::new();
            file.read_to_end(&mut out).is_ok()
        }
        Err(_) => false,
    };
    assert!(!decoded_ok, "a corrupted payload must not decode cleanly");
}

/// A LZMA entry declares its dictionary size *inside* the stream, so it is attacker-controlled.
/// A tiny entry must not be able to ask for a multi-gigabyte allocation.
#[cfg(feature = "lzma")]
#[test]
fn rejects_an_absurd_lzma_dictionary() {
    // Patch the real 7-Zip fixture's dictionary field rather than hand-crafting a stream.
    let mut bytes = SEVEN_ZIP_LZMA.to_vec();
    let name_len = u16::from_le_bytes([bytes[26], bytes[27]]) as usize;
    let extra_len = u16::from_le_bytes([bytes[28], bytes[29]]) as usize;
    let lzma_header = 30 + name_len + extra_len;
    // Layout: version(2) | props_len(2) | props(5) = [pb_lc_lp, dict_le(4)]
    let dict_at = lzma_header + 5;
    bytes[dict_at..dict_at + 4].copy_from_slice(&0xF000_0000u32.to_le_bytes());

    let mut archive = Archive::new(Cursor::new(bytes)).expect("the archive still parses");
    let error = archive
        .read_entry(0)
        .expect_err("an absurd dictionary must be refused");
    let message = error.to_string();
    assert!(
        message.contains("dictionary") && message.contains("limit"),
        "the error should explain the refusal: {message}"
    );
}

#[cfg(feature = "lzma")]
#[test]
fn reads_an_xz_entry() {
    let mut archive = Archive::new(Cursor::new(SEVEN_ZIP_XZ.to_vec())).expect("parses");
    assert_eq!(archive.entries()[0].method(), 95);
    let data = archive.read_entry(0).expect("must decode");
    let text = String::from_utf8(data).expect("UTF-8 payload");
    assert!(
        text.starts_with("Line 0 of an xz-compressed corpus"),
        "{:?}",
        &text[..40]
    );
    assert!(text.contains("Line 299"), "payload is truncated");
}

//! Regression coverage for the 0.10.3 reader, writer and interoperability fixes.
mod common;

use std::io::{self, Cursor, Read, Write};
use std::path::PathBuf;
use zipcore::stream::ZipStreamWriter;
use zipcore::{
    Archive, AtomicWrite, Compression, Error, ExtractLimits, FileOptions, Overwrite, ReadOptions,
    TarEntryOptions, TarWriter, WriteOptions, ZipWriter, MAX_IN_MEMORY_ENTRY,
};

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("zipcore-review-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn original(options: WriteOptions) -> Vec<u8> {
    let mut w = ZipWriter::new_with_options(Cursor::new(Vec::new()), options).unwrap();
    w.add_file("one", b"first", &FileOptions::stored()).unwrap();
    w.finish().unwrap().into_inner()
}

fn append(bytes: Vec<u8>) -> Vec<u8> {
    let mut w = ZipWriter::new_append(Cursor::new(bytes.clone()), Cursor::new(bytes)).unwrap();
    w.add_file("two", b"second", &FileOptions::stored())
        .unwrap();
    w.finish().unwrap().into_inner()
}

#[test]
fn append_preserves_the_archive_comment_and_both_members() {
    let bytes = original(WriteOptions {
        comment: Some("release notes ".repeat(32)),
        ..WriteOptions::default()
    });
    let after = append(bytes);
    let mut a = Archive::new(Cursor::new(after)).unwrap();
    assert_eq!(a.len(), 2);
    assert_eq!(a.read_entry(0).unwrap(), b"first");
    assert_eq!(a.read_entry(1).unwrap(), b"second");
    assert_eq!(a.comment().len(), 448);
    assert_eq!(a.comment(), "release notes ".repeat(32).as_bytes());
}

#[test]
fn append_preserves_the_absolute_position_of_a_prefixed_entry() {
    let mut bytes = b"test-prefix".to_vec();
    bytes.extend(original(WriteOptions::default()));
    let mut before = Archive::new(Cursor::new(&bytes)).unwrap();
    assert_eq!(before.read_entry(0).unwrap(), b"first");
    let mut after = Archive::new(Cursor::new(append(bytes))).unwrap();
    assert_eq!(after.read_entry(1).unwrap(), b"second");
    assert_eq!(after.read_entry(0).unwrap(), b"first");
}

#[test]
fn append_preserves_descriptor_flag_on_unchanged_local_header() {
    let mut w = ZipStreamWriter::new(Vec::new()).unwrap();
    w.add_file("one", b"first", &FileOptions::stored()).unwrap();
    let bytes = append(w.finish().unwrap());
    let a = Archive::new(Cursor::new(&bytes)).unwrap();
    assert_eq!(
        a.entries()[0].flags(),
        u16::from_le_bytes([bytes[6], bytes[7]])
    );
}

fn cp437_comment_archive() -> Vec<u8> {
    let mut builder = common::ZipBuilder::new();
    builder.add_stored("one", b"first");
    let mut bytes = builder.finish();
    let cd = bytes
        .windows(4)
        .position(|window| window == b"PK\x01\x02")
        .unwrap();
    let eocd = bytes
        .windows(4)
        .rposition(|window| window == b"PK\x05\x06")
        .unwrap();
    let name_len = u16::from_le_bytes([bytes[cd + 28], bytes[cd + 29]]) as usize;
    let extra_len = u16::from_le_bytes([bytes[cd + 30], bytes[cd + 31]]) as usize;
    assert_eq!(cd + 46 + name_len + extra_len, eocd);

    let cd_size = u32::from_le_bytes(bytes[eocd + 12..eocd + 16].try_into().unwrap()) + 2;
    bytes.splice(eocd..eocd, [0x82, 0x83]);
    bytes[cd + 32..cd + 34].copy_from_slice(&2u16.to_le_bytes());
    let new_eocd = eocd + 2;
    bytes[new_eocd + 12..new_eocd + 16].copy_from_slice(&cd_size.to_le_bytes());
    bytes
}

fn first_central_comment(bytes: &[u8]) -> &[u8] {
    let cd = bytes
        .windows(4)
        .position(|window| window == b"PK\x01\x02")
        .unwrap();
    let name_len = u16::from_le_bytes([bytes[cd + 28], bytes[cd + 29]]) as usize;
    let extra_len = u16::from_le_bytes([bytes[cd + 30], bytes[cd + 31]]) as usize;
    let comment_len = u16::from_le_bytes([bytes[cd + 32], bytes[cd + 33]]) as usize;
    let start = cd + 46 + name_len + extra_len;
    &bytes[start..start + comment_len]
}

#[test]
fn raw_copy_and_append_preserve_cp437_comment_bytes() {
    let bytes = cp437_comment_archive();
    let mut source = Archive::new(Cursor::new(bytes.clone())).unwrap();
    assert_eq!(source.entries()[0].comment(), Some("\u{e9}\u{e2}"));

    let mut writer = ZipWriter::new(Cursor::new(Vec::new())).unwrap();
    writer.copy_from(&mut source).unwrap();
    let copied = writer.finish().unwrap().into_inner();
    assert_eq!(first_central_comment(&copied), &[0x82, 0x83]);
    let copied_archive = Archive::new(Cursor::new(copied)).unwrap();
    assert_eq!(copied_archive.entries()[0].comment(), Some("\u{e9}\u{e2}"));

    let appended = append(bytes);
    assert_eq!(first_central_comment(&appended), &[0x82, 0x83]);
    let appended_archive = Archive::new(Cursor::new(appended)).unwrap();
    assert_eq!(
        appended_archive.entries()[0].comment(),
        Some("\u{e9}\u{e2}")
    );
    assert_eq!(appended_archive.entries()[1].name(), "two");
}

#[test]
fn implicit_tar_close_pads_a_completed_entry_or_fails_finalization() {
    let mut tar = TarWriter::new(Vec::new());
    let o = TarEntryOptions::default();
    {
        let mut e = tar.start_file("one", 1, &o).unwrap();
        e.write_all(b"x").unwrap();
    }
    if tar.add_file("two", b"y", &o).is_err() {
        return;
    }
    if let Ok(out) = tar.finish() {
        assert_eq!(
            &out[1024..1027],
            b"two",
            "second header must be block-aligned"
        );
        assert_eq!(out.len() % 512, 0);
    }
}

struct FailDescriptorOnce(bool);
impl Write for FailDescriptorOnce {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if !self.0 && bytes.starts_with(b"PK\x07\x08") {
            self.0 = true;
            return Err(io::Error::other("test descriptor write failed"));
        }
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn implicit_stream_close_keeps_a_descriptor_failure() {
    let mut w = ZipStreamWriter::new(FailDescriptorOnce(false)).unwrap();
    {
        let mut e = w.start_file("one", &FileOptions::stored()).unwrap();
        e.write_all(b"x").unwrap();
    }
    assert!(
        w.finish_ref().is_err(),
        "missing member must not be reported as success"
    );
}

#[test]
fn preserved_entry_source_error_blocks_finalization() {
    struct Broken;
    impl Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("test source failed"))
        }
    }
    let src = Archive::new(Cursor::new(original(WriteOptions::default()))).unwrap();
    let mut w = ZipWriter::new(Cursor::new(Vec::new())).unwrap();
    assert!(w.add_preserved(&src.entries()[0], &mut Broken).is_err());
    assert!(w.finish_ref().is_err());
}

#[test]
fn taking_the_error_detail_does_not_clear_terminal_failure() {
    let mut bytes = original(WriteOptions::default());
    // A one-bit storage error in the first byte of this Stored member.
    let i = bytes.windows(5).position(|s| s == b"first").unwrap();
    bytes[i] ^= 1;
    let mut a = Archive::new(Cursor::new(bytes)).unwrap();
    let mut member = a.by_index(0).unwrap();
    assert!(member.read_to_end(&mut Vec::new()).is_err());
    assert!(matches!(
        member.take_terminal_error(),
        Some(zipcore::Error::CrcMismatch { .. })
    ));
    assert!(member.read(&mut [0; 1]).is_err());
}

#[test]
fn streaming_preserves_entry_comment_and_extended_timestamp() {
    let mut w = ZipStreamWriter::new(Vec::new()).unwrap();
    let options = FileOptions::stored()
        .with_comment("note")
        .with_unix_mtime(Some(1_700_000_001))
        .with_unix_mode(0o100_640);
    w.add_file("one", b"x", &options).unwrap();
    w.add_directory("dir", &FileOptions::default().with_unix_mode(0o040_755))
        .unwrap();
    let a = Archive::new(Cursor::new(w.finish().unwrap())).unwrap();
    let e = &a.entries()[0];
    assert_eq!(
        (e.comment(), e.unix_mtime()),
        (Some("note"), Some(1_700_000_001))
    );
    assert_eq!(e.unix_mode(), Some(0o100_640));
    assert_eq!(e.external_attrs(), (0o100_640 << 16) | 0x20);
    assert!(e.has_data_descriptor());
    assert_ne!(e.dos_timestamp(), (0, 0));

    let dir = &a.entries()[1];
    assert_eq!(dir.name(), "dir/");
    assert_eq!(dir.compression(), Compression::Stored);
    assert_eq!(dir.unix_mode(), Some(0o040_755));
    assert_eq!(dir.external_attrs(), (0o040_755 << 16) | 0x10);
}

#[test]
fn symlink_keeps_its_file_type_when_permissions_are_supplied() {
    let mut w = ZipWriter::new(Cursor::new(Vec::new())).unwrap();
    w.add_symlink(
        "current",
        "one",
        &FileOptions::default().with_unix_mode(0o755),
    )
    .unwrap();
    let a = Archive::new(w.finish().unwrap()).unwrap();
    assert!(a.entries()[0].is_symlink());
}

#[cfg(feature = "aes-crypto")]
mod aes {
    use super::*;
    use zipcore::{Encryption, ReadOptions};
    fn write_aes_data(data: &[u8], options: FileOptions) -> zipcore::Result<Vec<u8>> {
        let opts = WriteOptions {
            password: Some(b"fixture".to_vec()),
            ..WriteOptions::default()
        };
        let mut w = ZipWriter::new_with_options(Cursor::new(Vec::new()), opts)?;
        let file = FileOptions {
            encryption: Some(Encryption::Aes256),
            ..options
        };
        w.add_file("one", data, &file)?;
        Ok(w.finish()?.into_inner())
    }

    fn write_aes(options: FileOptions) -> zipcore::Result<Vec<u8>> {
        write_aes_data(b"first", options)
    }

    #[test]
    fn stored_aes_round_trips() {
        let bytes = write_aes(FileOptions::stored()).unwrap();
        let opts = ReadOptions::default()
            .with_password("fixture")
            .with_max_entry_size(Some(5));
        let mut a = Archive::new_with_options(Cursor::new(bytes), opts).unwrap();
        assert_eq!(a.read_entry(0).unwrap(), b"first");
    }
    #[test]
    fn ae2_uses_zero_crc_in_both_headers() {
        let data = write_aes(FileOptions::default()).unwrap();
        let a = Archive::new(Cursor::new(&data)).unwrap();
        assert_eq!((&data[14..18], a.entries()[0].crc32()), (&[0; 4][..], 0));
    }
    #[test]
    fn aes_copy_keeps_the_local_aes_extra_field() {
        let data = write_aes(FileOptions::default()).unwrap();
        let mut a = Archive::new(Cursor::new(&data)).unwrap();
        let mut dest = ZipWriter::new(Cursor::new(Vec::new())).unwrap();
        dest.copy_from(&mut a).unwrap();
        let out = dest.finish().unwrap().into_inner();
        let name = u16::from_le_bytes([out[26], out[27]]) as usize;
        let length = u16::from_le_bytes([out[28], out[29]]) as usize;
        let extra = &out[30 + name..30 + name + length];
        assert!(extra.windows(4).any(|s| s == [1, 0x99, 7, 0]));
        let opts = ReadOptions::default().with_password("fixture");
        let mut copied = Archive::new_with_options(Cursor::new(out), opts).unwrap();
        assert_eq!(copied.read_entry(0).unwrap(), b"first");
    }

    #[test]
    fn encrypted_input_limit_caps_buffering_before_decryption() {
        let mut state = 0x1234_5678u32;
        let mut data = Vec::with_capacity(200_000);
        while data.len() < 200_000 {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            data.push((state >> 16) as u8);
        }
        let bytes = write_aes_data(&data, FileOptions::deflate(6)).unwrap();
        let opts = ReadOptions::default()
            .with_password("fixture")
            .with_max_entry_size(Some(1024));
        let mut archive = Archive::new_with_options(Cursor::new(bytes), opts).unwrap();
        let error = archive.by_index(0).unwrap_err();
        assert!(matches!(error, Error::LimitExceeded { .. }), "{error:?}");
    }

    #[test]
    fn explicit_encrypted_input_limit_is_enforced() {
        let bytes = write_aes(FileOptions::stored()).unwrap();
        let opts = ReadOptions::default().with_password("fixture");
        let mut archive = Archive::new_with_options(Cursor::new(bytes), opts).unwrap();
        archive.set_encrypted_input_limit(16);
        let error = archive.by_index(0).unwrap_err();
        assert!(matches!(error, Error::LimitExceeded { .. }), "{error:?}");
    }
}

// Small Info-ZIP fixture, made with the test password "fixture" and flag bit 3 set.
// A rewrap must retain the check-byte convention used by the original header.
#[test]
fn zipcrypto_with_descriptor_remains_readable_after_raw_copy() {
    let bytes: &[u8] = &[
        0x50, 0x4b, 0x03, 0x04, 0x0a, 0x00, 0x09, 0x00, 0x00, 0x00, 0x20, 0x08, 0x21, 0x58, 0x10,
        0xe6, 0xaa, 0x29, 0x34, 0x00, 0x00, 0x00, 0x28, 0x00, 0x00, 0x00, 0x08, 0x00, 0x1c, 0x00,
        0x6e, 0x6f, 0x74, 0x65, 0x2e, 0x74, 0x78, 0x74, 0x55, 0x54, 0x09, 0x00, 0x03, 0x3c, 0x90,
        0x91, 0x65, 0x3c, 0x90, 0x91, 0x65, 0x75, 0x78, 0x0b, 0x00, 0x01, 0x04, 0xf5, 0x01, 0x00,
        0x00, 0x04, 0x14, 0x00, 0x00, 0x00, 0x5f, 0x68, 0x04, 0x3a, 0xf3, 0x95, 0x72, 0xf4, 0x66,
        0x40, 0x58, 0xba, 0x0a, 0x8a, 0x33, 0x63, 0x2f, 0xb9, 0x66, 0x37, 0x8b, 0xad, 0x02, 0xb9,
        0xbc, 0x61, 0x41, 0xce, 0x43, 0x2f, 0xbe, 0x89, 0x77, 0x5f, 0x5e, 0xa4, 0x32, 0x66, 0x0c,
        0x2e, 0x56, 0x86, 0x49, 0x6c, 0xef, 0xd8, 0x4e, 0x94, 0x28, 0xde, 0x06, 0x87, 0x50, 0x4b,
        0x07, 0x08, 0x10, 0xe6, 0xaa, 0x29, 0x34, 0x00, 0x00, 0x00, 0x28, 0x00, 0x00, 0x00, 0x50,
        0x4b, 0x01, 0x02, 0x1e, 0x03, 0x0a, 0x00, 0x09, 0x00, 0x00, 0x00, 0x20, 0x08, 0x21, 0x58,
        0x10, 0xe6, 0xaa, 0x29, 0x34, 0x00, 0x00, 0x00, 0x28, 0x00, 0x00, 0x00, 0x08, 0x00, 0x18,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xa4, 0x81, 0x00, 0x00, 0x00, 0x00,
        0x6e, 0x6f, 0x74, 0x65, 0x2e, 0x74, 0x78, 0x74, 0x55, 0x54, 0x05, 0x00, 0x03, 0x3c, 0x90,
        0x91, 0x65, 0x75, 0x78, 0x0b, 0x00, 0x01, 0x04, 0xf5, 0x01, 0x00, 0x00, 0x04, 0x14, 0x00,
        0x00, 0x00, 0x50, 0x4b, 0x05, 0x06, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x4e,
        0x00, 0x00, 0x00, 0x86, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    let opts = zipcore::ReadOptions::default().with_password("fixture");
    let mut source = Archive::new_with_options(Cursor::new(bytes), opts.clone()).unwrap();
    let original = source.read_entry(0).unwrap();
    assert!(source.entries()[0].has_data_descriptor());
    let mut w = ZipWriter::new(Cursor::new(Vec::new())).unwrap();
    w.copy_from(&mut source).unwrap();
    let mut copy = Archive::new_with_options(w.finish().unwrap(), opts).unwrap();
    assert_eq!(copy.read_entry(0).unwrap(), original);
}

#[test]
fn utf8_comment_on_an_ascii_filename_survives_round_trip() {
    let mut w = ZipWriter::new(Cursor::new(Vec::new())).unwrap();
    let options = FileOptions::stored().with_comment("café");
    w.add_file("one", b"x", &options).unwrap();
    let a = Archive::new(w.finish().unwrap()).unwrap();
    assert_eq!(a.entries()[0].comment(), Some("café"));
}

#[test]
fn archive_level_compression_applies_to_default_file_options() {
    let opts = WriteOptions {
        compression: zipcore::Compression::Stored,
        ..WriteOptions::default()
    };
    let mut w = ZipWriter::new_with_options(Cursor::new(Vec::new()), opts).unwrap();
    w.add_file("one", b"first", &FileOptions::default())
        .unwrap();
    let a = Archive::new(w.finish().unwrap()).unwrap();
    assert_eq!(a.entries()[0].compression(), zipcore::Compression::Stored);
}

#[test]
fn all_enabled_decoder_methods_have_feature_hints() {
    let expected = [
        (9, "deflate64"),
        (12, "bzip2"),
        (14, "lzma"),
        (93, "zstd"),
        (95, "lzma"),
        (98, "ppmd"),
    ];
    for (id, feature) in expected {
        assert_eq!(
            zipcore::Compression::from_method(id).required_feature(),
            Some(feature),
            "method {id}"
        );
    }
}

#[test]
fn zero_byte_entries_are_allowed_at_a_spent_total_byte_budget() {
    let mut w = ZipWriter::new(Cursor::new(Vec::new())).unwrap();
    w.add_file("empty.bin", b"", &FileOptions::stored())
        .unwrap();
    let bytes = w.finish().unwrap().into_inner();

    let dir = temp_dir("zero-budget");
    let limits = ExtractLimits {
        max_total_bytes: Some(0),
        ..ExtractLimits::default()
    };
    let mut archive = Archive::new(Cursor::new(bytes)).unwrap();
    let report = archive.extract_all_with_limits(&dir, &limits).unwrap();
    assert_eq!(report.written, vec![dir.join("empty.bin")]);
    assert_eq!(report.total_bytes, 0);
    assert_eq!(std::fs::read(dir.join("empty.bin")).unwrap(), b"");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn zero_byte_entry_succeeds_after_a_budget_is_exactly_spent() {
    let mut w = ZipWriter::new(Cursor::new(Vec::new())).unwrap();
    w.add_file("first.bin", b"hello", &FileOptions::stored())
        .unwrap();
    w.add_file("empty.bin", b"", &FileOptions::stored())
        .unwrap();
    w.add_file("overflow.bin", b"x", &FileOptions::stored())
        .unwrap();
    let bytes = w.finish().unwrap().into_inner();

    let dir = temp_dir("zero-after-budget");
    let limits = ExtractLimits {
        max_total_bytes: Some(5),
        ..ExtractLimits::default()
    };
    let mut archive = Archive::new(Cursor::new(bytes)).unwrap();
    let error = archive.extract_all_with_limits(&dir, &limits).unwrap_err();
    assert!(matches!(error, Error::LimitExceeded { .. }), "{error:?}");
    assert_eq!(std::fs::read(dir.join("first.bin")).unwrap(), b"hello");
    assert_eq!(std::fs::read(dir.join("empty.bin")).unwrap(), b"");
    assert!(!dir.join("overflow.bin").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn skipped_existing_entry_is_allowed_after_the_byte_budget_is_spent() {
    let mut w = ZipWriter::new(Cursor::new(Vec::new())).unwrap();
    w.add_file("first.bin", b"hello", &FileOptions::stored())
        .unwrap();
    w.add_file("keep.txt", b"from archive", &FileOptions::stored())
        .unwrap();
    let bytes = w.finish().unwrap().into_inner();

    let dir = temp_dir("skip-after-budget");
    std::fs::write(dir.join("keep.txt"), b"keep me").unwrap();
    let limits = ExtractLimits {
        max_total_bytes: Some(5),
        overwrite: Overwrite::Skip,
        ..ExtractLimits::default()
    };
    let mut archive = Archive::new(Cursor::new(bytes)).unwrap();
    let report = archive.extract_all_with_limits(&dir, &limits).unwrap();
    assert_eq!(report.written, vec![dir.join("first.bin")]);
    assert_eq!(report.skipped_existing, vec![dir.join("keep.txt")]);
    assert_eq!(report.total_bytes, 5);
    assert_eq!(std::fs::read(dir.join("keep.txt")).unwrap(), b"keep me");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn huge_declared_size_does_not_allocate_or_return_data() {
    let mut builder = common::ZipBuilder::new();
    builder.add_stored_with_declared_size("huge.bin", b"x", u64::MAX, true);
    let mut archive =
        Archive::new(Cursor::new(builder.finish_zip64())).expect("ZIP64 archive parses");
    assert_eq!(archive.entries()[0].uncompressed_size(), u64::MAX);

    let error = archive.read_entry(0).unwrap_err();
    assert!(
        matches!(error, Error::SizeLimitExceeded { limit, .. } if limit == MAX_IN_MEMORY_ENTRY),
        "{error:?}"
    );

    let mut member = archive.by_index(0).unwrap();
    let mut out = Vec::new();
    assert!(member.read_to_end(&mut out).is_err());
    assert!(
        out.is_empty(),
        "no bytes may be released from a size mismatch"
    );
    assert!(matches!(
        member.take_terminal_error(),
        Some(Error::SizeMismatch { .. })
    ));
}

#[test]
fn deflate_surplus_output_is_rejected_even_when_the_prefix_crc_matches() {
    let prefix = b"hello";
    let full = b"hello world";
    let payload = miniz_oxide::deflate::compress_to_vec(full, 6);
    let mut builder = common::ZipBuilder::new();
    builder.add_entry_inner(
        "surplus.txt",
        prefix.len() as u64,
        payload.len() as u64,
        &payload,
        8,
        0,
        common::crc32(prefix),
        false,
    );
    let mut archive = Archive::new(Cursor::new(builder.finish())).unwrap();
    match archive.read_entry(0) {
        Err(Error::SizeMismatch {
            expected, actual, ..
        }) => {
            assert_eq!(expected, prefix.len() as u64);
            assert!(actual >= full.len() as u64, "actual was {actual}");
        }
        other => panic!("surplus output must not be accepted: {other:?}"),
    }
}

#[test]
fn trailing_bytes_after_a_deflate_stream_are_rejected() {
    let content = b"exact payload";
    let mut payload = miniz_oxide::deflate::compress_to_vec(content, 6);
    payload.extend_from_slice(&[0, 0, 0]);
    let mut builder = common::ZipBuilder::new();
    builder.add_entry_inner(
        "trailing.txt",
        content.len() as u64,
        payload.len() as u64,
        &payload,
        8,
        0,
        common::crc32(content),
        false,
    );
    let mut archive = Archive::new(Cursor::new(builder.finish())).unwrap();
    let error = archive.read_entry(0).unwrap_err();
    assert!(matches!(error, Error::Compression { .. }), "{error:?}");
}

#[test]
fn debug_output_redacts_passwords_and_zeroize_clears_options() {
    let read_secret = "read-secret-value";
    let read = ReadOptions::default().with_password(read_secret);
    let read_debug = format!("{read:?}");
    assert!(read_debug.contains("has_password: true"), "{read_debug}");
    assert!(!read_debug.contains(read_secret), "{read_debug}");

    let write_secret = b"write-secret-value".to_vec();
    let mut write = WriteOptions {
        password: Some(write_secret.clone()),
        ..WriteOptions::default()
    };
    let write_debug = format!("{write:?}");
    assert!(write_debug.contains("has_password: true"), "{write_debug}");
    assert!(!write_debug.contains("write-secret-value"), "{write_debug}");

    zeroize::Zeroize::zeroize(&mut write);
    assert!(write.password.is_none());
    assert_eq!(write.compression, Compression::Deflate);
}

#[test]
fn overwrite_skip_preserves_existing_files_in_both_write_modes() {
    let mut w = ZipWriter::new(Cursor::new(Vec::new())).unwrap();
    w.add_file("a.txt", b"new contents", &FileOptions::stored())
        .unwrap();
    let bytes = w.finish().unwrap().into_inner();

    for atomic in [AtomicWrite::Enabled, AtomicWrite::Disabled] {
        let dir = temp_dir(&format!("skip-{atomic:?}"));
        std::fs::write(dir.join("a.txt"), b"keep me").unwrap();
        let limits = ExtractLimits {
            overwrite: Overwrite::Skip,
            atomic_write: atomic,
            ..ExtractLimits::default()
        };
        let mut archive = Archive::new(Cursor::new(bytes.clone())).unwrap();
        let report = archive.extract_all_with_limits(&dir, &limits).unwrap();
        assert_eq!(report.skipped_existing, vec![dir.join("a.txt")]);
        assert!(report.written.is_empty());
        assert_eq!(std::fs::read(dir.join("a.txt")).unwrap(), b"keep me");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(unix)]
#[test]
fn pre_existing_directory_symlink_cannot_redirect_extraction() {
    for atomic in [AtomicWrite::Enabled, AtomicWrite::Disabled] {
        let base = temp_dir(&format!("dir-link-{atomic:?}"));
        let dest = base.join("dest");
        let outside = base.join("outside");
        std::fs::create_dir_all(&dest).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, dest.join("esc")).unwrap();

        let mut w = ZipWriter::new(Cursor::new(Vec::new())).unwrap();
        w.add_file("esc/evil.txt", b"ESCAPED", &FileOptions::stored())
            .unwrap();
        let bytes = w.finish().unwrap().into_inner();
        let limits = ExtractLimits {
            atomic_write: atomic,
            ..ExtractLimits::default()
        };
        let mut archive = Archive::new(Cursor::new(bytes)).unwrap();
        let error = archive.extract_all_with_limits(&dest, &limits).unwrap_err();
        assert!(matches!(error, Error::UnsafePath { .. }), "{error:?}");
        assert!(!outside.join("evil.txt").exists());
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[test]
fn directory_entries_ignore_decode_only_archive_compression() {
    let options = WriteOptions {
        compression: Compression::Bzip2,
        ..WriteOptions::default()
    };
    let mut writer = ZipWriter::new_with_options(Cursor::new(Vec::new()), options).unwrap();
    writer
        .add_directory("folder", &FileOptions::default())
        .unwrap();
    let bytes = writer.finish().unwrap().into_inner();
    let archive = Archive::new(Cursor::new(bytes)).unwrap();
    assert_eq!(archive.entries()[0].compression(), Compression::Stored);
}

// A real cumulative offset above the ZIP32 boundary, with small, bounded memory use.
// Run separately with cargo test --locked --all-features --test review_regressions -- --ignored
#[test]
#[ignore = "streams 4 GiB through CRC-32 into a counting sink"]
fn stream_stores_a_zip64_offset_for_a_late_small_entry() {
    #[derive(Default)]
    struct CountingSink {
        position: u64,
        tail: Vec<u8>,
    }
    impl Write for CountingSink {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            if self.position >= 1u64 << 32 {
                self.tail.extend_from_slice(data);
            }
            self.position += data.len() as u64;
            Ok(data.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let mut sink = CountingSink::default();
    let chunk = vec![0; 1024 * 1024];
    let mut zip = ZipStreamWriter::new(&mut sink).unwrap();
    for name in ["a", "b"] {
        let mut entry = zip.start_file(name, &FileOptions::stored()).unwrap();
        for _ in 0..2048 {
            entry.write_all(&chunk).unwrap();
        }
        entry.finish().unwrap();
    }
    zip.add_file("last", b"end", &FileOptions::stored())
        .unwrap();
    zip.finish().unwrap();
    // Two 31-byte local headers and two 16-byte descriptors surround the 4 GiB of data.
    let expected_offset = (1u64 << 32) + 94;
    let i = sink
        .tail
        .windows(4)
        .rposition(|s| s == b"PK\x01\x02")
        .unwrap();
    let central = &sink.tail[i..];
    assert_eq!(&central[46..50], b"last");
    assert_eq!(
        u16::from_le_bytes([central[4], central[5]]) & 0xff,
        45,
        "the streaming record should carry its ZIP64 version"
    );
    let stored_offset = u32::from_le_bytes(central[42..46].try_into().unwrap());
    assert_eq!(
        stored_offset,
        u32::MAX,
        "expected a ZIP64 sentinel for offset {expected_offset}"
    );
    let extra_len = u16::from_le_bytes(central[30..32].try_into().unwrap()) as usize;
    let mut extra = &central[50..50 + extra_len];
    let mut found = false;
    while extra.len() >= 4 {
        let field = u16::from_le_bytes([extra[0], extra[1]]);
        let len = u16::from_le_bytes([extra[2], extra[3]]) as usize;
        let data = &extra[4..4 + len];
        if field == 1 {
            let mut offset_pos = 0;
            if central[24..28] == [0xff; 4] {
                offset_pos += 8;
            }
            if central[20..24] == [0xff; 4] {
                offset_pos += 8;
            }
            assert_eq!(
                u64::from_le_bytes(data[offset_pos..offset_pos + 8].try_into().unwrap()),
                expected_offset
            );
            found = true;
        }
        extra = &extra[4 + len..];
    }
    assert!(found, "missing ZIP64 offset");
}

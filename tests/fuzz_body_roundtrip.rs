//! Auto-generated from fuzz/fuzz_targets/roundtrip.rs so the fuzz target's logic is type-checked and
//! run by the normal test suite, since libFuzzer needs a C++ toolchain to build.

use std::io::{Cursor, Read};
use zipcore::{Archive, Compression, FileOptions, WriteOptions, ZipWriter};

fn body(data: &[u8]) {
    if data.len() < 9 {
        return;
    }

    let control = &data[..9];
    let rest = &data[9..];

    let name_len = usize::from(control[3]) % (rest.len().min(48) + 1);
    let (name_bytes, after_name) = rest.split_at(name_len);
    let comments_wanted = control[0] & 0x60 != 0;
    let comment_len = if comments_wanted {
        usize::from(control[2]) % (after_name.len().min(48) + 1)
    } else {
        0
    };
    let (comment_bytes, payload) = after_name.split_at(comment_len);

    let want_archive_comment = control[0] & 0x20 != 0;
    let want_entry_comment = control[0] & 0x40 != 0;
    let (archive_bytes, entry_bytes) = match (want_archive_comment, want_entry_comment) {
        (true, true) => comment_bytes.split_at(comment_bytes.len() / 2),
        (true, false) => (comment_bytes, &[][..]),
        (false, true) => (&[][..], comment_bytes),
        (false, false) => (&[][..], &[][..]),
    };
    let comment_string = |bytes: &[u8]| {
        let text = String::from_utf8_lossy(bytes).into_owned();
        (!text.is_empty()).then_some(text)
    };
    let archive_comment = comment_string(archive_bytes);
    let entry_comment = comment_string(entry_bytes);

    let name = String::from_utf8_lossy(name_bytes).into_owned();
    let is_directory = control[1] & 2 != 0;
    let stored = control[1] & 4 != 0;
    let use_mode = control[1] & 1 != 0;
    let level = (control[1] >> 4).min(10);
    let unix_mtime = (control[0] & 0x10 != 0)
        .then(|| u64::from(u32::from_le_bytes(control[4..8].try_into().unwrap())));
    let dos_date = u16::from_le_bytes(control[4..6].try_into().unwrap());
    let dos_time = u16::from_le_bytes(control[6..8].try_into().unwrap());
    let mode = use_mode.then(|| {
        let file_type = if is_directory { 0o040_000 } else { 0o100_000 };
        file_type | (u32::from(control[8]) & 0o777)
    });

    let mut options = if stored {
        FileOptions::stored()
    } else {
        FileOptions::deflate(level)
    };
    if let Some(timestamp) = unix_mtime {
        options = options.with_unix_mtime(Some(timestamp));
    } else {
        options = options.with_dos_timestamp(dos_date, dos_time);
    }
    if let Some(mode) = mode {
        options = options.with_unix_mode(mode);
    }
    if let Some(comment) = &entry_comment {
        options = options.with_comment(comment);
    }

    let mut writer = ZipWriter::new_with_options(
        Cursor::new(Vec::new()),
        WriteOptions {
            comment: archive_comment.clone(),
            ..WriteOptions::default()
        },
    )
    .expect("an empty cursor always accepts a new writer");
    let result = if is_directory {
        writer.add_directory(&name, &options)
    } else {
        writer.add_file(&name, payload, &options)
    };
    if result.is_err() {
        // Unsafe or otherwise invalid names are deliberately refused by the writer.
        return;
    }
    let bytes = writer
        .finish()
        .expect("a completed entry must finish")
        .into_inner();

    let mut archive = Archive::new(Cursor::new(bytes))
        .expect("the writer must produce an archive the reader accepts");
    assert_eq!(archive.len(), 1);
    assert_eq!(
        archive.comment(),
        archive_comment.as_deref().unwrap_or("").as_bytes()
    );

    let expected_name = if is_directory && !name.ends_with('/') {
        format!("{name}/")
    } else {
        name.clone()
    };
    let expected_payload = if is_directory { &[][..] } else { payload };
    let expected_method = if is_directory || stored {
        Compression::Stored
    } else {
        Compression::Deflate
    };
    let expected_attrs = mode.unwrap_or(0) << 16 | if is_directory { 0x10 } else { 0x20 };
    let expected_utf8 = !expected_name.is_ascii()
        || entry_comment
            .as_ref()
            .is_some_and(|comment| !comment.is_ascii());

    let entry = &archive.entries()[0];
    assert_eq!(entry.name(), expected_name);
    assert_eq!(entry.name_raw(), expected_name.as_bytes());
    assert_eq!(entry.compression(), expected_method);
    assert_eq!(entry.method(), expected_method.method_id());
    assert_eq!(entry.uncompressed_size(), expected_payload.len() as u64);
    assert_eq!(entry.external_attrs(), expected_attrs);
    assert_eq!(entry.unix_mode(), Some(mode.unwrap_or(0)));
    assert_eq!(entry.comment(), entry_comment.as_deref());
    assert_eq!(entry.unix_mtime(), unix_mtime);
    if unix_mtime.is_none() {
        assert_eq!(entry.dos_timestamp(), (dos_date, dos_time));
    }
    assert_eq!(entry.flags(), if expected_utf8 { 1 << 11 } else { 0 });
    assert!(!entry.is_encrypted());
    assert!(!entry.is_aes());
    assert!(!entry.has_data_descriptor());
    assert!(!entry.is_symlink());
    if stored || is_directory {
        assert_eq!(entry.compressed_size(), expected_payload.len() as u64);
    }

    {
        let mut file = archive
            .by_index(0)
            .expect("the entry produced by the writer must open");
        let mut output = Vec::new();
        file.read_to_end(&mut output)
            .expect("the entry produced by the writer must decode and verify");
        assert_eq!(output, expected_payload);
        assert!(file.terminal_error().is_none());
    }
    assert_eq!(
        archive
            .read_entry(0)
            .expect("read_entry must agree with by_index"),
        expected_payload
    );
}

fn seed(flags: u8, entry_flags: u8, name: &[u8], comment: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut data = vec![
        flags,
        entry_flags,
        comment.len() as u8,
        name.len() as u8,
        0x78,
        0x56,
        0x34,
        0x12,
        0o24,
    ];
    data.extend_from_slice(name);
    data.extend_from_slice(comment);
    data.extend_from_slice(payload);
    data
}

#[test]
fn fuzz_body_compiles_and_runs() {
    let cases = [
        seed(0, 4, b"stored.txt", b"", b"stored payload"),
        seed(0, 0, b"deflated.txt", b"", &[b'a'; 512]),
        seed(0, 2, b"folder", b"", b"ignored"),
        seed(0x10, 4, b"stamped.txt", b"", b"timestamped"),
        seed(
            0x60,
            4,
            b"unicode-caf\xc3\xa9.txt",
            b"caf\xc3\xa9 comment",
            b"payload",
        ),
    ];
    for case in cases {
        body(&case);
    }
    for seed in [b"".as_slice(), b"short", &[0u8; 64]] {
        body(seed);
    }
}

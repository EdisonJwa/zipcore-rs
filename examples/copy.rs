//! Copy a ZIP archive without recompressing its entries.
//!
//! ```text
//! cargo run --example copy -- source.zip dest.zip
//! ```
//!
//! Every payload is copied byte for byte, so the compressed sizes in the result are identical to
//! the source's. This is the cheap way to re-wrap an archive — adding entries, dropping entries,
//! or changing the archive comment — without paying to inflate and deflate everything again.
//!
//! The destination is written to a temporary sibling and renamed only after the copy has been
//! reopened and checked. That also makes `source.zip dest.zip` safe when both names resolve to the
//! same file: the source is never truncated while it is being read. Metadata and raw payload bytes
//! are always compared. Entries this build can decode are also decompressed and compared byte for
//! byte. Encrypted archives can be copied without a password. Set `ZIPCORE_COPY_PASSWORD` to verify
//! their decompressed contents as well.

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};
use zipcore::{Archive, Error, ReadOptions, WriteOptions, ZipWriter};

fn usage() -> String {
    "usage: copy <source.zip> <dest.zip>".to_string()
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::FAILURE
        }
    }
}

struct Staged {
    path: PathBuf,
    keep: bool,
}

impl Drop for Staged {
    fn drop(&mut self) {
        if !self.keep {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn create_staged(destination: &Path) -> Result<(Staged, File), String> {
    let filename = destination
        .file_name()
        .ok_or_else(|| format!("{}: destination must name a file", destination.display()))?;
    let parent = destination
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();

    for attempt in 0..100 {
        let mut name = OsString::from(".");
        name.push(filename);
        name.push(format!(
            ".zipcore-copy-{}-{stamp}-{attempt}.tmp",
            std::process::id()
        ));
        let path = parent.join(name);
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(file) => {
                return Ok((
                    Staged {
                        path: path.clone(),
                        keep: false,
                    },
                    file,
                ))
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(format!("{}: {error}", path.display())),
        }
    }
    Err(format!(
        "{}: could not create a temporary output file",
        destination.display()
    ))
}

fn read_chunk(reader: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(filled)
}

fn readers_equal(left: &mut impl Read, right: &mut impl Read) -> io::Result<bool> {
    let mut left_buf = [0u8; 16 * 1024];
    let mut right_buf = [0u8; 16 * 1024];
    loop {
        let left_len = read_chunk(left, &mut left_buf)?;
        let right_len = read_chunk(right, &mut right_buf)?;
        if left_len != right_len || left_buf[..left_len] != right_buf[..right_len] {
            return Ok(false);
        }
        if left_len == 0 {
            return Ok(true);
        }
    }
}

struct Validation {
    decompressed: usize,
    raw_only: usize,
}

fn same_metadata(left: &zipcore::Entry, right: &zipcore::Entry) -> bool {
    const DATA_DESCRIPTOR: u16 = 1 << 3;
    left.name_raw() == right.name_raw()
        && left.method() == right.method()
        && left.crc32() == right.crc32()
        && left.compressed_size() == right.compressed_size()
        && left.uncompressed_size() == right.uncompressed_size()
        && left.external_attrs() == right.external_attrs()
        && left.version_made_by() == right.version_made_by()
        && left.dos_timestamp() == right.dos_timestamp()
        && left.unix_mtime() == right.unix_mtime()
        && left.comment() == right.comment()
        && left.is_encrypted() == right.is_encrypted()
        && left.is_aes() == right.is_aes()
        && (left.flags() & !DATA_DESCRIPTOR) == (right.flags() & !DATA_DESCRIPTOR)
}

fn validate(
    source: &mut Archive<File>,
    copy: &mut Archive<File>,
    source_label: &str,
    copy_label: &str,
    password_supplied: bool,
) -> Result<Validation, String> {
    if source.len() != copy.len() {
        return Err(format!(
            "entry count changed: {} became {}",
            source.len(),
            copy.len()
        ));
    }

    let mut decompressed = 0usize;
    let mut raw_only = 0usize;
    for index in 0..source.len() {
        let source_entry = source.entries()[index].clone();
        let copy_entry = copy.entries()[index].clone();
        if !same_metadata(&source_entry, &copy_entry) {
            return Err(format!(
                "entry {index} metadata changed (`{}`)",
                source_entry.name()
            ));
        }

        {
            let mut left = source
                .raw_reader(index)
                .map_err(|error| format!("{source_label}: {error}"))?;
            let mut right = copy
                .raw_reader(index)
                .map_err(|error| format!("{copy_label}: {error}"))?;
            if !readers_equal(&mut left, &mut right)
                .map_err(|error| format!("comparing raw payload {index}: {error}"))?
            {
                return Err(format!(
                    "compressed bytes changed for `{}`",
                    source_entry.name()
                ));
            }
        }

        if source_entry.is_encrypted() && !password_supplied {
            raw_only += 1;
            continue;
        }

        match source.by_index(index) {
            Ok(mut left) => {
                let mut right = copy
                    .by_index(index)
                    .map_err(|error| format!("{copy_label}: {error}"))?;
                if !readers_equal(&mut left, &mut right)
                    .map_err(|error| format!("comparing decoded payload {index}: {error}"))?
                {
                    return Err(format!(
                        "decoded bytes changed for `{}`",
                        source_entry.name()
                    ));
                }
                left.verify_to_end()
                    .map_err(|error| format!("{source_label}: {error}"))?;
                right
                    .verify_to_end()
                    .map_err(|error| format!("{copy_label}: {error}"))?;
                decompressed += 1;
            }
            Err(Error::UnsupportedCompression { .. }) => raw_only += 1,
            Err(Error::Encrypted { .. }) => raw_only += 1,
            Err(error) => return Err(format!("{source_label}: {error}")),
        }
    }

    Ok(Validation {
        decompressed,
        raw_only,
    })
}

fn checked_compressed_total(archive: &Archive<File>, label: &str) -> Result<u64, String> {
    archive
        .entries()
        .iter()
        .try_fold(0u64, |total, entry| {
            total.checked_add(entry.compressed_size())
        })
        .ok_or_else(|| format!("{label}: compressed-size total overflow"))
}

fn run() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let from = args.next().ok_or_else(usage)?;
    let to = args.next().ok_or_else(usage)?;
    if args.next().is_some() {
        return Err(usage());
    }

    let password = std::env::var("ZIPCORE_COPY_PASSWORD")
        .ok()
        .map(String::into_bytes);
    let read_options = match &password {
        Some(password) => ReadOptions::default().with_password(password.clone()),
        None => ReadOptions::default(),
    };

    let source_file = File::open(&from).map_err(|error| format!("{from}: {error}"))?;
    let mut source = Archive::new_with_options(source_file, read_options.clone())
        .map_err(|error| format!("{from}: {error}"))?;
    let compressed_in = checked_compressed_total(&source, &from)?;
    let entries = source.len();
    let expected_comment = match std::str::from_utf8(source.comment()) {
        Ok(text) => Some(text.to_owned()),
        Err(_) => {
            eprintln!("note: the source archive comment is not UTF-8 and will not be copied");
            None
        }
    };

    let destination = Path::new(&to);
    let (mut staged, file) = create_staged(destination)?;
    let write_options = WriteOptions {
        comment: expected_comment.clone(),
        ..WriteOptions::default()
    };
    let mut writer = ZipWriter::new_with_options(BufWriter::new(file), write_options)
        .map_err(|error| format!("{to}: {error}"))?;
    let copied = writer
        .copy_from(&mut source)
        .map_err(|error| format!("copy: {error}"))?;
    let buffered = writer
        .finish()
        .map_err(|error| format!("finish: {error}"))?;
    let file = buffered
        .into_inner()
        .map_err(|error| format!("flush: {}", error.error()))?;
    file.sync_all().map_err(|error| format!("sync: {error}"))?;
    let length = file
        .metadata()
        .map_err(|error| format!("stat: {error}"))?
        .len();
    drop(file);

    let copied_label = staged.path.display().to_string();
    let validation = {
        let copied_file =
            File::open(&staged.path).map_err(|error| format!("{copied_label}: {error}"))?;
        let mut copy = Archive::new_with_options(copied_file, read_options)
            .map_err(|error| format!("{copied_label}: {error}"))?;
        if let Some(expected) = &expected_comment {
            if copy.comment() != expected.as_bytes() {
                return Err("archive comment changed during copy".to_string());
            }
        }
        let compressed_out = checked_compressed_total(&copy, &copied_label)?;
        if compressed_out != compressed_in {
            return Err(format!(
                "payload sizes changed: {compressed_in} became {compressed_out} compressed bytes"
            ));
        }
        validate(
            &mut source,
            &mut copy,
            &from,
            &copied_label,
            password.is_some(),
        )?
    };

    // Close the source before replacing it, which matters when both paths name the same file and
    // on Windows, where an open file can prevent rename.
    drop(source);
    fs::rename(&staged.path, destination)
        .map_err(|error| format!("{}: {error}", destination.display()))?;
    staged.keep = true;

    let final_archive =
        Archive::open(destination).map_err(|error| format!("reopen {to}: {error}"))?;
    if final_archive.len() != entries {
        return Err(format!(
            "entry count changed after rename: {entries} became {}",
            final_archive.len()
        ));
    }
    if final_archive.len() != copied {
        return Err(format!(
            "copy count disagrees with the directory: copied {copied}, parsed {}",
            final_archive.len()
        ));
    }

    println!("{from}: {entries} entries, {compressed_in} compressed bytes");
    println!("{to}: {copied} entries, {length} bytes on disk");
    println!(
        "verified: metadata and raw payloads match; {} entries fully decoded, {} checked without decoding",
        validation.decompressed, validation.raw_only
    );
    Ok(())
}

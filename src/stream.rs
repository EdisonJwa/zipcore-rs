//! Streaming ZIP output for sinks that cannot seek.
//!
//! [`ZipWriter`](crate::ZipWriter) needs `Write + Seek` because it records each entry's CRC-32 and
//! sizes by seeking back to patch the local file header. That makes it unusable for a socket, a
//! pipe, or `stdout`.
//!
//! This module takes the other route the format allows: set general-purpose flag bit 3, leave the
//! local header's CRC-32 and sizes zeroed, and emit a **data descriptor** after the payload with
//! the real values. Every implementation written since the mid-1990s understands this — it is what
//! `zip -` and streaming archivers produce.
//!
//! Two consequences worth knowing:
//!
//! * An entry's metadata is not final until the entry ends, so the ZIP64 extra field cannot be
//!   reserved in advance. Entries at or past 4 GiB are **rejected** rather than truncated.
//! * Encryption is refused, because it needs the payload length before the descriptor is written.
//!
//! For a seekable sink prefer [`ZipWriter`](crate::ZipWriter): no data descriptors are needed and
//! the result is the more widely compatible layout.

use std::io::Write;

use crate::entry::Compression;
use crate::error::{Error, Result};
use crate::spec::{
    FLAG_DATA_DESCRIPTOR, FLAG_UTF8, LOCAL_FILE_HEADER_SIG, METHOD_DEFLATE, METHOD_STORED,
};
use crate::write::{
    append_metadata, check_name_len, data_descriptor, needs_zip64, new_deflate_encoder,
    write_archive_trailer, CentralRecord, Encoder, FileOptions, WriteOptions, OUT_BUF_SIZE,
};
use crate::{dos, spec};

/// Writes a ZIP archive to a sink that can only be written forwards.
///
/// ```no_run
/// use zipcore::stream::ZipStreamWriter;
/// use zipcore::FileOptions;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let mut writer = ZipStreamWriter::new(std::io::stdout())?;
/// writer.add_file("hello.txt", b"hi", &FileOptions::default())?;
/// writer.finish()?;
/// # Ok(())
/// # }
/// ```
pub struct ZipStreamWriter<W: Write> {
    sink: W,
    options: zeroize::Zeroizing<WriteOptions>,
    failure: Option<String>,
    records: Vec<CentralRecord>,
    /// Bytes written so far, tracked so entry offsets need no `seek`.
    position: u64,
    current: Option<Pending>,
    finished: bool,
}

impl<W: Write> std::fmt::Debug for ZipStreamWriter<W> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ZipStreamWriter")
            .field("entries", &self.records.len())
            .field("position", &self.position)
            .field("finished", &self.finished)
            .finish_non_exhaustive()
    }
}

/// State for the entry currently being written.
struct Pending {
    encoded_name: Vec<u8>,
    comment: Vec<u8>,
    unix_mtime: Option<u64>,
    flags: u16,
    method: u16,
    dos_date: u16,
    dos_time: u16,
    header_offset: u64,
    external_attrs: u32,
    encoder: Encoder,
    crc: crc32fast::Hasher,
    uncompressed: u64,
    compressed: u64,
    out_buf: Vec<u8>,
}

impl<W: Write> ZipStreamWriter<W> {
    /// Start an archive with default options.
    pub fn new(sink: W) -> Result<Self> {
        Self::new_with_options(sink, WriteOptions::default())
    }

    /// Start an archive with explicit options.
    pub fn new_with_options(sink: W, options: WriteOptions) -> Result<Self> {
        let options = zeroize::Zeroizing::new(options);
        if options.password.is_some() {
            return Err(Error::malformed(
                "the streaming writer cannot encrypt: a data descriptor is written after the \
                 payload, but encryption needs the payload length first. Use ZipWriter for \
                 encrypted archives",
            ));
        }
        Ok(Self {
            sink,
            options,
            records: Vec::new(),
            position: 0,
            current: None,
            finished: false,
            failure: None,
        })
    }

    /// Write a whole entry from a slice.
    pub fn add_file(&mut self, name: &str, data: &[u8], options: &FileOptions) -> Result<()> {
        let mut entry = self.start_file(name, options)?;
        entry.write_all(data).map_err(Error::Io)?;
        entry.finish()
    }

    /// Write a directory entry.
    pub fn add_directory(&mut self, name: &str, options: &FileOptions) -> Result<()> {
        let mut name = name.to_string();
        if !name.ends_with('/') {
            name.push('/');
        }
        self.add_file(
            &name,
            b"",
            &FileOptions {
                compression: Compression::Stored,
                ..options.clone()
            },
        )
    }

    /// Begin an entry whose payload will arrive in pieces.
    ///
    /// The returned writer must be finished (or dropped) before another entry starts.
    pub fn start_file(&mut self, name: &str, options: &FileOptions) -> Result<StreamEntry<'_, W>> {
        self.begin_entry(name, options)?;
        Ok(StreamEntry { zip: self })
    }

    /// Finish the archive, returning the sink.
    pub fn finish(mut self) -> Result<W> {
        self.finish_ref()?;
        Ok(self.sink)
    }

    /// Finish the archive, leaving the sink borrowed.
    pub fn finish_ref(&mut self) -> Result<()> {
        self.checked(|s| {
            s.end_entry_inner()?;
            s.finish_inner()?;
            s.sink.flush().map_err(Error::Io)
        })
    }

    fn ensure_usable(&self) -> Result<()> {
        if let Some(detail) = &self.failure {
            return Err(Error::WriterFailed {
                detail: detail.clone(),
            });
        }
        Ok(())
    }

    // Once an encoder advances or any bytes reach the sink, a retry is unsafe.
    fn checked(&mut self, op: impl FnOnce(&mut Self) -> Result<()>) -> Result<()> {
        self.ensure_usable()?;
        let result = op(self);
        if let Err(error) = &result {
            self.failure = Some(error.to_string());
        }
        result
    }

    fn finish_inner(&mut self) -> Result<()> {
        if self.finished {
            return Ok(());
        }
        let comment = self
            .options
            .comment
            .as_ref()
            .map(|text| text.as_bytes().to_vec());
        // The central directory starts exactly where the last entry ended.
        write_archive_trailer(&mut self.sink, &self.records, comment, self.position)?;
        self.finished = true;
        Ok(())
    }

    /// Emit a local header with flag bit 3 set and the sizes deferred to the descriptor.
    fn begin_entry(&mut self, name: &str, options: &FileOptions) -> Result<()> {
        self.ensure_usable()?;
        if self.finished {
            return Err(Error::WriterFailed {
                detail: "the archive has already been finished".to_string(),
            });
        }
        if self.current.is_some() {
            return Err(Error::WriterFailed {
                detail: "an entry is still in progress".to_string(),
            });
        }
        if options.encryption.is_some() {
            return Err(Error::malformed(
                "the streaming writer cannot encrypt entries; use ZipWriter",
            ));
        }

        if !self.options.allow_unsafe_names {
            crate::path::safe_archive_name(name).map_err(|reason| Error::UnsafePath {
                entry: name.to_owned(),
                reason,
            })?;
        }
        let comment = options
            .comment
            .as_deref()
            .unwrap_or_default()
            .as_bytes()
            .to_vec();
        if comment.len() > u16::MAX as usize {
            return Err(Error::malformed("entry comment too long"));
        }
        let encoded_name = name.as_bytes().to_vec();
        if encoded_name.is_empty() {
            return Err(Error::malformed("entry name must not be empty"));
        }
        check_name_len(&encoded_name)?;

        let (compression, level) = self.options.settings(options);
        let method = match compression {
            Compression::Stored => METHOD_STORED,
            Compression::Deflate => METHOD_DEFLATE,
            other => {
                return Err(Error::UnsupportedCompression {
                    entry: name.to_string(),
                    method: other.method_id(),
                })
            }
        };

        let mut flags = FLAG_DATA_DESCRIPTOR;
        if !encoded_name.is_ascii() || !comment.is_ascii() {
            flags |= FLAG_UTF8;
        }

        let (dos_date, dos_time) = match options.unix_mtime {
            Some(unix) => dos::from_unix_seconds(unix),
            None => options.dos_timestamp.unwrap_or_else(dos::now),
        };

        let mut header = Vec::with_capacity(30 + encoded_name.len());
        header.extend_from_slice(&LOCAL_FILE_HEADER_SIG.to_le_bytes());
        let version: u16 = if needs_zip64(self.position) { 45 } else { 20 };
        header.extend_from_slice(&version.to_le_bytes());
        header.extend_from_slice(&flags.to_le_bytes());
        header.extend_from_slice(&method.to_le_bytes());
        header.extend_from_slice(&dos_time.to_le_bytes());
        header.extend_from_slice(&dos_date.to_le_bytes());
        header.extend_from_slice(&0u32.to_le_bytes()); // CRC-32 -> descriptor
        header.extend_from_slice(&0u32.to_le_bytes()); // compressed size -> descriptor
        header.extend_from_slice(&0u32.to_le_bytes()); // uncompressed size -> descriptor
        header.extend_from_slice(&(encoded_name.len() as u16).to_le_bytes());
        let mut extra = Vec::new();
        append_metadata(&mut extra, None, options.unix_mtime);
        header.extend_from_slice(&(extra.len() as u16).to_le_bytes());
        header.extend_from_slice(&encoded_name);
        header.extend_from_slice(&extra);

        let header_offset = self.position;
        self.checked(|s| s.emit(&header))?;

        let external_attrs = (options.unix_mode.unwrap_or_default() << 16)
            | if name.ends_with('/') { 0x10 } else { 0x20 };

        self.current = Some(Pending {
            encoded_name,
            comment,
            unix_mtime: options.unix_mtime,
            flags,
            method,
            dos_date,
            dos_time,
            header_offset,
            external_attrs,
            encoder: match method {
                METHOD_STORED => Encoder::Stored,
                _ => new_deflate_encoder(level),
            },
            crc: crc32fast::Hasher::new(),
            uncompressed: 0,
            compressed: 0,
            out_buf: if method == METHOD_STORED {
                Vec::new()
            } else {
                vec![0u8; OUT_BUF_SIZE]
            },
        });
        Ok(())
    }

    /// Push payload bytes through the compressor.
    fn push(&mut self, data: &[u8]) -> Result<()> {
        let pending = self.current.as_mut().ok_or(Error::NoEntryInProgress)?;
        pending.crc.update(data);
        pending.uncompressed += data.len() as u64;

        if matches!(pending.encoder, Encoder::Stored) {
            self.sink.write_all(data).map_err(Error::Io)?;
            pending.compressed += data.len() as u64;
            self.position += data.len() as u64;
            return Ok(());
        }

        let produced = encode(&mut pending.encoder, &mut pending.out_buf, data, false)?;
        let compressed = produced.len() as u64;
        pending.compressed += compressed;

        self.sink.write_all(&produced).map_err(Error::Io)?;
        self.position += compressed;
        Ok(())
    }

    /// Flush the compressor, write the data descriptor and record the entry.
    fn end_entry(&mut self) -> Result<()> {
        self.checked(Self::end_entry_inner)
    }

    fn end_entry_inner(&mut self) -> Result<()> {
        let mut pending = match self.current.take() {
            Some(pending) => pending,
            None => return Ok(()),
        };

        let tail = encode(&mut pending.encoder, &mut pending.out_buf, &[], true)?;
        pending.compressed += tail.len() as u64;
        self.sink.write_all(&tail).map_err(Error::Io)?;
        self.position += tail.len() as u64;

        if pending.compressed >= u32::MAX as u64 || pending.uncompressed >= u32::MAX as u64 {
            return Err(Error::Zip64Required {
                entry: String::from_utf8_lossy(&pending.encoded_name).into_owned(),
            });
        }

        let crc32 = pending.crc.clone().finalize();
        let descriptor = data_descriptor(crc32, pending.compressed, pending.uncompressed, false);
        self.emit(&descriptor)?;

        let zip64_offset = needs_zip64(pending.header_offset);
        self.records.push(CentralRecord {
            name: pending.encoded_name,
            flags: pending.flags,
            method: pending.method,
            dos_date: pending.dos_date,
            dos_time: pending.dos_time,
            crc32,
            compressed_size: pending.compressed,
            uncompressed_size: pending.uncompressed,
            header_offset: pending.header_offset,
            external_attrs: pending.external_attrs,
            comment: pending.comment,
            zip64_sizes: false,
            zip64_offset,
            version_made_by: crate::write::version_made_by(if zip64_offset {
                45
            } else {
                spec::ZIP_VERSION_STREAMING
            }),
            unix_mtime: pending.unix_mtime,
            aes: None,
        });
        Ok(())
    }

    fn emit(&mut self, bytes: &[u8]) -> Result<()> {
        self.sink.write_all(bytes).map_err(Error::Io)?;
        self.position += bytes.len() as u64;
        Ok(())
    }
}

/// Drive the shared encoder, returning the bytes it produced.
fn encode(encoder: &mut Encoder, out: &mut [u8], data: &[u8], finish: bool) -> Result<Vec<u8>> {
    crate::write::drive_encoder(encoder, out, data, finish)
}

/// A writer for one entry's payload.
pub struct StreamEntry<'a, W: Write> {
    zip: &'a mut ZipStreamWriter<W>,
}

impl<W: Write> StreamEntry<'_, W> {
    /// Close the entry, writing its data descriptor.
    pub fn finish(self) -> Result<()> {
        self.zip.end_entry()
    }
}

impl<W: Write> Write for StreamEntry<'_, W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self.zip.checked(|s| s.push(buf)) {
            Ok(()) => Ok(buf.len()),
            Err(Error::Io(error)) => Err(error),
            Err(error) => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                error.to_string(),
            )),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.zip
            .checked(|s| s.sink.flush().map_err(Error::Io))
            .map_err(Into::into)
    }
}

impl<W: Write> Drop for StreamEntry<'_, W> {
    fn drop(&mut self) {
        // Dropping without `finish` would leave a dangling entry; close it so the archive stays
        // structurally valid rather than silently losing the data descriptor.
        let _ = self.zip.end_entry();
    }
}

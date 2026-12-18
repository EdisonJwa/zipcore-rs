use crate::entry::{Compression, Entry};
use crate::error::{Error, Result};
use crate::ReadOptions;
use miniz_oxide::inflate::core::{decompress as core_decompress, inflate_flags, DecompressorOxide};
use miniz_oxide::inflate::TINFLStatus;
use std::io::{self, Read, Seek, SeekFrom};

/// Size of the compressed-input staging buffer.
const IN_BUF_SIZE: usize = 64 * 1024;
/// Size of the decompression output buffer.
///
/// Must exceed the LZ77 window: the tail is retained across refills so that back-references
/// which reach behind the current chunk can still be resolved.
const OUT_BUF_SIZE: usize = 64 * 1024;
/// Maximum DEFLATE back-reference distance, and therefore how much decoded output has to be
/// kept as history when the output buffer is recycled.
const HISTORY_SIZE: usize = 32 * 1024;

/// A view of one entry's payload, limited to a known length.
///
/// Handed to a codec from another crate, which owns it while it decompresses. This is what makes
/// such a codec usable at all: a zstd or bzip2 decoder wants to own its input, and giving it a
/// bounded view of the archive means no payload ever has to be buffered whole.
///
/// It owns whatever it wraps, so the same wrapper serves a borrow of the archive (unencrypted
/// members) and the decrypted payload (encrypted ones).
#[cfg(any(
    feature = "zstd",
    feature = "bzip2",
    feature = "deflate64",
    feature = "lzma",
    feature = "ppmd"
))]
struct Bounded<R: Read> {
    reader: R,
    remaining: u64,
}

#[cfg(any(
    feature = "zstd",
    feature = "bzip2",
    feature = "deflate64",
    feature = "lzma",
    feature = "ppmd"
))]
impl<R: Read> Bounded<R> {
    fn new(reader: R, remaining: u64) -> Self {
        Self { reader, remaining }
    }
}

#[cfg(any(
    feature = "zstd",
    feature = "bzip2",
    feature = "deflate64",
    feature = "lzma",
    feature = "ppmd"
))]
impl<R: Read> Read for Bounded<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || self.remaining == 0 {
            return Ok(0);
        }
        let want = (buf.len() as u64).min(self.remaining) as usize;
        let read = self.reader.read(&mut buf[..want])?;
        self.remaining -= read as u64;
        Ok(read)
    }
}

/// The decrypted payload of an encrypted member, held as a self-scrubbing buffer.
///
/// `io::Cursor` cannot sit over `zeroize::Zeroizing<Vec<u8>>` because it requires `AsRef<[u8]>`,
/// and copying the plaintext into a plain `Vec` to get one would leave an unscrubbed copy behind.
/// This wires the two together, so the plaintext is wiped when the decoder holding it is dropped.
struct PlaintextCursor {
    plain: zeroize::Zeroizing<Vec<u8>>,
    pos: u64,
}

impl PlaintextCursor {
    fn new(plain: zeroize::Zeroizing<Vec<u8>>) -> Self {
        Self { plain, pos: 0 }
    }

    /// Current position, clamped to the buffer for indexing.
    fn at(&self) -> usize {
        usize::try_from(self.pos)
            .unwrap_or(usize::MAX)
            .min(self.plain.len())
    }
}

impl Read for PlaintextCursor {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let start = self.at();
        let n = buf.len().min(self.plain.len() - start);
        buf[..n].copy_from_slice(&self.plain[start..start + n]);
        self.pos = self.pos.saturating_add(n as u64);
        Ok(n)
    }
}

impl Seek for PlaintextCursor {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        let len = self.plain.len() as i128;
        let target = match from {
            SeekFrom::Start(offset) => i128::from(offset),
            SeekFrom::End(offset) => len + i128::from(offset),
            SeekFrom::Current(offset) => i128::from(self.pos) + i128::from(offset),
        };
        if target < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "seek before the start of the decrypted payload",
            ));
        }
        // Past the end is allowed, as `io::Cursor` allows it: the next read simply returns zero.
        self.pos = u64::try_from(target).unwrap_or(u64::MAX);
        Ok(self.pos)
    }
}

/// PPMd decoder that also validates the range-coder tail at end of stream.
///
/// A PPMd stream without an end marker can decode every declared byte and match its CRC while still
/// having a non-zero range-coder code. `ppmd-rust` exposes that check separately because the
/// caller must read exactly the declared byte count before asking whether the stream finished
/// cleanly.
#[cfg(feature = "ppmd")]
struct PpmdReader<R: Read> {
    decoder: ppmd_rust::Ppmd8Decoder<R>,
    finished: bool,
}

#[cfg(feature = "ppmd")]
impl<R: Read> PpmdReader<R> {
    fn new(decoder: ppmd_rust::Ppmd8Decoder<R>) -> Self {
        Self {
            decoder,
            finished: false,
        }
    }
}

#[cfg(feature = "ppmd")]
impl<R: Read> Read for PpmdReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || self.finished {
            return Ok(0);
        }
        let read = self.decoder.read(buf)?;
        if read == 0 {
            if !self.decoder.is_finished_ok() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "PPMd stream did not finish cleanly",
                ));
            }
            self.finished = true;
        }
        Ok(read)
    }
}

/// The incremental inflater, driven with our own buffers.
///
/// Everything is read through this rather than handing the archive to a codec, so a DEFLATE entry
/// costs a fixed amount of memory no matter what the headers claim.
struct DeflateInput<R: Read + Seek> {
    reader: R,
    data_start: u64,
    compressed: u64,
    consumed: u64,
    state: Box<DecompressorOxide>,
    in_buf: Vec<u8>,
    in_pos: usize,
    in_len: usize,
    in_eof: bool,
    /// Sliding output window: `out_buf[..out_write]` is valid decoded history and the space from
    /// `out_write` onwards is free.
    out_buf: Vec<u8>,
    out_write: usize,
    /// How much of the decoded output has already been handed to the caller.
    out_served: usize,
    stream_end: bool,
    /// Scrub both buffers on drop when the source is decrypted plaintext.
    scrub: bool,
}

impl<R: Read + Seek> DeflateInput<R> {
    fn new(reader: R, data_start: u64, compressed: u64, scrub: bool) -> Self {
        Self {
            reader,
            data_start,
            compressed,
            consumed: 0,
            state: Box::<DecompressorOxide>::default(),
            in_buf: vec![0u8; IN_BUF_SIZE],
            in_pos: 0,
            in_len: 0,
            in_eof: false,
            out_buf: vec![0u8; OUT_BUF_SIZE],
            out_write: 0,
            out_served: 0,
            stream_end: false,
            scrub,
        }
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        // No compressed payload at all: there is nothing to inflate. Some writers store empty
        // members this way instead of emitting an empty DEFLATE stream.
        if self.compressed == 0 {
            self.stream_end = true;
            return Ok(0);
        }

        loop {
            // 1. Anything decoded but not yet handed out takes priority.
            if self.out_served < self.out_write {
                let n = buf.len().min(self.out_write - self.out_served);
                buf[..n].copy_from_slice(&self.out_buf[self.out_served..self.out_served + n]);
                self.out_served += n;
                return Ok(n);
            }

            if self.stream_end {
                return Ok(0);
            }

            // 2. Nothing pending: recycle the output buffer, keeping the last window's worth of
            //    decoded data so back-references across the boundary still resolve.
            if self.out_write > HISTORY_SIZE {
                let keep = HISTORY_SIZE;
                self.out_buf
                    .copy_within(self.out_write - keep..self.out_write, 0);
                self.out_write = keep;
                self.out_served = keep;
            }

            // 3. Refill the compressed input while any remains.
            if self.in_pos >= self.in_len && !self.in_eof {
                let remaining = self.compressed.saturating_sub(self.consumed);
                if remaining == 0 {
                    self.in_eof = true;
                } else {
                    let want = (IN_BUF_SIZE as u64).min(remaining) as usize;
                    self.reader
                        .seek(SeekFrom::Start(self.data_start + self.consumed))
                        .map_err(Error::Io)?;
                    // The payload range was bounds-checked when the entry was opened, so a short
                    // read here means the file shrank underneath us.
                    self.reader
                        .read_exact(&mut self.in_buf[..want])
                        .map_err(Error::Io)?;
                    self.consumed += want as u64;
                    self.in_len = want;
                    self.in_pos = 0;
                    self.in_eof = self.consumed >= self.compressed;
                }
            }

            // 4. Decompress with the output buffer as a non-wrapping window.
            let mut flags = inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF;
            if !self.in_eof {
                flags |= inflate_flags::TINFL_FLAG_HAS_MORE_INPUT;
            }
            let (status, in_consumed, out_consumed) = {
                let in_slice = &self.in_buf[self.in_pos..self.in_len];
                let out_write = self.out_write;
                core_decompress(
                    &mut self.state,
                    in_slice,
                    &mut self.out_buf[..],
                    out_write,
                    flags,
                )
            };
            self.in_pos += in_consumed;
            self.out_write += out_consumed;

            match status {
                TINFLStatus::Done => {
                    if self.in_pos != self.in_len || self.consumed != self.compressed {
                        return Err(Error::Compression {
                            detail: "trailing bytes after DEFLATE stream".into(),
                        });
                    }
                    self.stream_end = true;
                }
                // The output buffer filled up. It is served on the next iteration.
                TINFLStatus::HasMoreOutput => {}
                TINFLStatus::NeedsMoreInput => {
                    if self.in_eof {
                        return Err(Error::Compression {
                            detail: "truncated DEFLATE stream".into(),
                        });
                    }
                }
                other => {
                    return Err(Error::Compression {
                        detail: format!("{other:?}"),
                    })
                }
            }

            if out_consumed > 0 {
                continue;
            }
            if self.stream_end {
                return Ok(0);
            }
            if self.in_pos >= self.in_len {
                if self.in_eof {
                    return Err(Error::Compression {
                        detail: "missing DEFLATE end marker".into(),
                    });
                }
                continue; // fetch the next input chunk
            }
            if in_consumed == 0 {
                return Err(Error::Compression {
                    detail: "decoder made no progress".to_string(),
                });
            }
        }
    }
}

impl<R: Read + Seek> Drop for DeflateInput<R> {
    fn drop(&mut self) {
        if self.scrub {
            zeroize::Zeroize::zeroize(&mut self.in_buf);
            zeroize::Zeroize::zeroize(&mut self.out_buf);
        }
    }
}

/// Where an entry's decompressed bytes come from.
enum Input<'a, R: Read + Seek> {
    /// Copied straight out of the archive.
    Stored {
        reader: &'a mut R,
        data_start: u64,
        /// Full Stored payload length, checked independently from the declared output size.
        payload: u64,
        read: u64,
        /// Where the reader is known to be positioned, so a sequential read needs one seek per
        /// entry rather than one per call.
        reader_pos: Option<u64>,
    },
    /// Inflated incrementally with our own buffers.
    Deflate(DeflateInput<&'a mut R>),
    DecryptedDeflate(DeflateInput<PlaintextCursor>),
    /// A codec from another crate that owns a bounded view of the archive.
    Codec(Box<dyn Read + 'a>),
}

/// Buffer compressed input for authentication, then use the same bounded
/// output path as unencrypted members. Never allocate from an unchecked size.
fn decrypt_entry<'a, R: Read + Seek>(
    reader: &mut R,
    entry: &Entry,
    data_start: u64,
    password: &[u8],
    input_limit: u64,
) -> Result<Input<'a, R>> {
    let scheme = encryption_scheme(entry)?;
    if entry.compressed_size > input_limit {
        return Err(Error::LimitExceeded {
            detail: format!("encrypted input exceeds the {input_limit}-byte buffer limit"),
        });
    }
    reader.seek(SeekFrom::Start(data_start))?;
    let size = usize::try_from(entry.compressed_size)
        .map_err(|_| Error::malformed("encrypted member too large for this platform"))?;
    let mut sealed = Vec::new();
    // Grow only as data arrives, so a short underlying source costs one chunk.
    while sealed.len() < size {
        let start = sealed.len();
        let n = (size - start).min(IN_BUF_SIZE);
        sealed.try_reserve(n).map_err(|_| Error::LimitExceeded {
            detail: "cannot allocate encrypted input buffer".into(),
        })?;
        sealed.resize(start + n, 0);
        reader.read_exact(&mut sealed[start..])?;
    }
    #[allow(unreachable_patterns)]
    let plain = match scheme {
        crate::crypto::Scheme::ZipCrypto => {
            // The 12-byte header's check byte, then the payload.
            let check = if entry.flags() & crate::spec::FLAG_DATA_DESCRIPTOR != 0 {
                crate::crypto::zipcrypto::CheckByte::DosTime(entry.dos_timestamp().1)
            } else {
                crate::crypto::zipcrypto::CheckByte::Crc(entry.crc32())
            };
            if sealed.len() < crate::crypto::zipcrypto::HEADER_LEN {
                return Err(Error::malformed(
                    "encrypted entry is shorter than its header",
                ));
            }
            crate::crypto::zipcrypto::decrypt_owned(password, check, sealed)?
        }
        #[cfg(feature = "aes-crypto")]
        crate::crypto::Scheme::Aes(strength) => {
            crate::crypto::aes::decrypt_owned(password, strength, sealed)?
        }
        // Without the feature the entry is reported as needing it.
        #[allow(unreachable_patterns)]
        _ => unreachable!("AES without the feature is rejected by encryption_scheme"),
    };

    // Now decompress the plaintext according to the real method. The cursor owns the
    // self-scrubbing buffer, so whatever decoder is built here wipes the plaintext when dropped.
    let method = entry
        .aes
        .map(|info| info.actual_method)
        .unwrap_or_else(|| entry.method());
    let len = plain.len() as u64;
    let cursor = PlaintextCursor::new(zeroize::Zeroizing::new(plain));
    match Compression::from_method(method) {
        Compression::Stored => Ok(Input::Codec(Box::new(cursor))),
        Compression::Deflate => Ok(Input::DecryptedDeflate(DeflateInput::new(
            cursor, 0, len, true,
        ))),
        other => Ok(Input::Codec(build_codec_from(cursor, len, entry, other)?)),
    }
}

/// Which encryption scheme an entry uses, or an error explaining what is missing.
fn encryption_scheme(entry: &Entry) -> Result<crate::crypto::Scheme> {
    if entry.method() == crate::spec::METHOD_WINZIP_AES || entry.aes.is_some() {
        #[cfg(feature = "aes-crypto")]
        {
            let strength = entry
                .aes
                .and_then(|info| crate::crypto::aes::Strength::from_byte(info.strength))
                .ok_or_else(|| {
                    Error::malformed("WinZip AES entry has a missing or invalid strength byte")
                })?;
            return Ok(crate::crypto::Scheme::Aes(strength));
        }
        #[cfg(not(feature = "aes-crypto"))]
        {
            return Err(Error::UnsupportedCompression {
                entry: entry.name.clone(),
                method: crate::spec::METHOD_WINZIP_AES,
            });
        }
    }
    Ok(crate::crypto::Scheme::ZipCrypto)
}

/// Build the decoder for a method handled by an external codec.
///
/// The source already starts at the member payload and is bounded to the remaining bytes,
/// either by the archive seek performed by the caller or by the decrypted payload itself.
#[allow(unused_variables)]
fn build_codec_from<'a, R: Read + 'a>(
    source: R,
    remaining: u64,
    entry: &Entry,
    compression: Compression,
) -> Result<Box<dyn Read + 'a>> {
    match compression {
        #[cfg(feature = "zstd")]
        Compression::Zstd => {
            let bounded = Bounded::new(source, remaining);
            let decoder = zstd::stream::read::Decoder::new(bounded).map_err(Error::Io)?;
            // Each ZIP member is exactly one zstd frame, so stopping at the frame boundary keeps
            // the decoder from reading bytes that belong to the next entry.
            Ok(Box::new(decoder.single_frame()))
        }
        #[cfg(feature = "deflate64")]
        Compression::Deflate64 => {
            let bounded = Bounded::new(source, remaining);
            // Deflate64 is a Deflate variant with a 64 KiB window; a plain Read adapter.
            Ok(Box::new(deflate64::Deflate64Decoder::new(bounded)))
        }
        #[cfg(feature = "lzma")]
        Compression::Lzma => {
            let bounded = Bounded::new(source, remaining);
            let mut input = std::io::BufReader::new(bounded);
            // ZIP's method 14 is not a `.lzma` file: APPNOTE 5.3.3 puts a 2-byte version, a
            // 2-byte properties length, then the 5-byte LZMA properties (lc/lp/pb packed, and a
            // dictionary size), and only then the raw range-coded stream.
            let mut header = [0u8; 4];
            input.read_exact(&mut header).map_err(Error::Io)?;
            let props_len = u16::from_le_bytes([header[2], header[3]]) as usize;
            if props_len != 5 {
                return Err(Error::malformed(format!(
                    "LZMA entry has a {props_len}-byte properties field, expected 5"
                )));
            }
            let mut props = [0u8; 5];
            input.read_exact(&mut props).map_err(Error::Io)?;
            let dict_size = u32::from_le_bytes([props[1], props[2], props[3], props[4]]);
            if dict_size > 256 * 1024 * 1024 {
                return Err(Error::malformed(
                    "LZMA dictionary exceeds the 256 MiB limit",
                ));
            }
            // ZIP bit 1 tells us whether the stream includes an end marker.
            let length = if entry.flags() & 2 != 0 {
                u64::MAX
            } else {
                entry.uncompressed_size
            };
            let decoder =
                lzma_rust2::LzmaReader::new_with_props(input, length, props[0], dict_size, None)
                    .map_err(|error| Error::malformed(format!("LZMA decoder: {error}")))?;
            Ok(Box::new(decoder))
        }
        #[cfg(feature = "lzma")]
        Compression::Xz => {
            let bounded = Bounded::new(source, remaining);
            Ok(Box::new(lzma_rust2::XzReader::new_mem_limit(
                std::io::BufReader::new(bounded),
                true,
                256 * 1024,
            )))
        }
        #[cfg(feature = "ppmd")]
        Compression::Ppmd => {
            let bounded = Bounded::new(source, remaining);
            let mut input = std::io::BufReader::new(bounded);
            // One 16-bit little-endian field: order-1 (4 bits), memory in MiB - 1 (8 bits),
            // restoration method (4 bits). There is no size field.
            let mut buf = [0u8; 2];
            input.read_exact(&mut buf).map_err(Error::Io)?;
            let parameters = u16::from_le_bytes(buf);
            let order = u32::from(parameters & 0x0F) + 1;
            let memory_size = 1024 * 1024 * (u32::from((parameters >> 4) & 0xFF) + 1);
            let restoration = (parameters >> 12) & 0x0F;
            let decoder = ppmd_rust::Ppmd8Decoder::new(
                input,
                order,
                memory_size,
                ppmd_rust::RestoreMethod::from(restoration),
            )
            .map_err(|error| Error::malformed(format!("PPMd decoder: {error:?}")))?;
            Ok(Box::new(PpmdReader::new(decoder)))
        }
        #[cfg(feature = "bzip2")]
        Compression::Bzip2 => {
            let bounded = Bounded::new(source, remaining);
            // A bzip2 member is a complete stream, so it ends where the stream says it does.
            Ok(Box::new(bzip2::read::BzDecoder::new(bounded)))
        }
        other => Err(Error::UnsupportedCompression {
            entry: entry.name.clone(),
            method: other.method_id(),
        }),
    }
}

/// A streaming reader over a single archive entry.
///
/// Implements [`Read`]. CRC-32 and size verification happen when the entry is read to the end; a
/// partial read is not verified. Use [`Archive::read_entry`](crate::Archive::read_entry) or
/// [`Read::read_to_end`] if you want verification to have run.
pub struct ZipFile<'a, R: Read + Seek> {
    entry: Entry,
    options: ReadOptions,
    input: Input<'a, R>,
    /// Total bytes handed to the caller.
    produced: u64,
    crc: crc32fast::Hasher,
    finished: bool,
    /// Set once the entry fails terminally. `Read` can only report `io::Error`, so the structured
    /// cause is kept here, and every later read repeats the failure instead of being downgraded to
    /// a clean end of stream.
    terminal_error: Option<Error>,
    // Taking the structured error must never clear the failure latch.
    failure: Option<String>,
}

impl<R: Read + Seek> std::fmt::Debug for ZipFile<'_, R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Hand-written so that `R` does not have to be `Debug`.
        f.debug_struct("ZipFile")
            .field("name", &self.entry.name)
            .field("compressed_size", &self.entry.compressed_size)
            .field("uncompressed_size", &self.entry.uncompressed_size)
            .field("bytes_produced", &self.produced)
            .finish_non_exhaustive()
    }
}

impl<'a, R: Read + Seek> ZipFile<'a, R> {
    pub(crate) fn new(
        reader: &'a mut R,
        entry: Entry,
        data_start: u64,
        options: ReadOptions,
        password: Option<&[u8]>,
        encrypted_input_limit: u64,
    ) -> Result<Self> {
        let input = if entry.is_encrypted() {
            let password = password.ok_or_else(|| Error::Encrypted {
                entry: entry.name.clone(),
            })?;
            decrypt_entry(reader, &entry, data_start, password, encrypted_input_limit)?
        } else {
            match entry.compression() {
                Compression::Stored => Input::Stored {
                    reader,
                    data_start,
                    payload: entry.compressed_size,
                    read: 0,
                    reader_pos: None,
                },
                Compression::Deflate => Input::Deflate(DeflateInput::new(
                    reader,
                    data_start,
                    entry.compressed_size,
                    false,
                )),
                // `Archive` rejects every method this build cannot handle before we get here, so a
                // failure is a bug rather than a caller error — but it is still reported, not panicked.
                other => {
                    reader.seek(SeekFrom::Start(data_start))?;
                    Input::Codec(build_codec_from(
                        reader,
                        entry.compressed_size,
                        &entry,
                        other,
                    )?)
                }
            }
        };

        Ok(ZipFile {
            entry,
            options,
            input,
            produced: 0,
            crc: crc32fast::Hasher::new(),
            finished: false,
            terminal_error: None,
            failure: None,
        })
    }

    /// Metadata for the entry being read.
    pub fn entry(&self) -> &Entry {
        &self.entry
    }

    /// Number of decompressed bytes handed to the caller so far.
    pub fn bytes_produced(&self) -> u64 {
        self.produced
    }

    /// Record a terminal failure and express it as the `io::Error` that `Read` permits.
    fn fail(&mut self, error: Error) -> io::Error {
        let message = error.to_string();
        self.failure = Some(message.clone());
        self.terminal_error = Some(error);
        io::Error::new(io::ErrorKind::InvalidData, message)
    }

    /// Re-raise the latched failure, so a failed entry stays failed.
    fn latched(&self) -> Option<io::Error> {
        self.failure
            .as_ref()
            .map(|s| io::Error::new(io::ErrorKind::InvalidData, s.clone()))
    }

    /// Take the structured cause of a terminal failure, if one occurred.
    ///
    /// [`Read`] can only report [`io::Error`], so a CRC-32 mismatch, a size mismatch or a reached
    /// limit is surfaced as an `InvalidData` error. This recovers the specific [`Error`] behind it.
    pub fn take_terminal_error(&mut self) -> Option<Error> {
        self.terminal_error.take()
    }

    /// The structured terminal failure, if one occurred.
    pub fn terminal_error(&self) -> Option<&Error> {
        self.terminal_error.as_ref()
    }

    /// Drain any remaining bytes and verify the entire entry. A previous
    /// failure is permanent, including after `take_terminal_error`.
    pub fn verify_to_end(&mut self) -> Result<()> {
        if let Some(error) = self.latched() {
            return Err(error.into());
        }
        if !self.finished {
            // Drain the remainder so the CRC and size reflect the whole entry.
            let mut scratch = [0u8; 8 * 1024];
            loop {
                match self.read(&mut scratch) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(io_error) => {
                        return Err(self.terminal_error.take().unwrap_or(Error::Io(io_error)))
                    }
                }
            }
        }
        self.verify()
            .map_err(|io_error| self.terminal_error.take().unwrap_or(Error::Io(io_error)))
    }

    fn verification_failure(&self) -> Option<Error> {
        if self.options.verify_size {
            // Compared unconditionally. Treating a declared size of zero as "unknown" would let an
            // archive switch this check off simply by writing zero in that field.
            let expected = self.entry.uncompressed_size;
            if self.produced != expected {
                return Some(Error::SizeMismatch {
                    entry: self.entry.name.clone(),
                    expected,
                    actual: self.produced,
                });
            }
        }
        if self.options.verify_crc {
            let actual = self.crc.clone().finalize();
            // AE-2 (the WinZip AES convention) deliberately writes a zero CRC-32 because the
            // HMAC already authenticates the payload; checking it would reject every such entry.
            let crc_is_meaningful = !(self.entry.is_aes()
                && self.entry.aes.is_some_and(|info| info.vendor_version >= 2)
                && self.entry.crc32 == 0);
            if crc_is_meaningful && actual != self.entry.crc32 {
                return Some(Error::CrcMismatch {
                    entry: self.entry.name.clone(),
                    expected: self.entry.crc32,
                    actual,
                });
            }
        }
        None
    }

    fn verify(&mut self) -> io::Result<()> {
        match self.verification_failure() {
            None => Ok(()),
            Some(error) => Err(self.fail(error)),
        }
    }

    fn decode(&mut self, buf: &mut [u8]) -> Result<usize> {
        match &mut self.input {
            Input::Stored {
                reader,
                data_start,
                payload,
                read,
                reader_pos,
            } => {
                if self.options.verify_size && *payload != self.entry.uncompressed_size {
                    return Err(Error::SizeMismatch {
                        entry: self.entry.name.clone(),
                        expected: self.entry.uncompressed_size,
                        actual: *payload,
                    });
                }
                let want = (buf.len() as u64).min(*payload - *read) as usize;
                if want == 0 {
                    return Ok(0);
                }
                let target = *data_start + *read;
                if *reader_pos != Some(target) {
                    reader.seek(SeekFrom::Start(target))?;
                }
                let n = reader.read(&mut buf[..want])?;
                if n == 0 {
                    return Err(Error::malformed("truncated Stored entry"));
                }
                *reader_pos = Some(target + n as u64);
                *read += n as u64;
                Ok(n)
            }
            Input::Deflate(state) => state.read(buf),
            Input::DecryptedDeflate(state) => state.read(buf),
            Input::Codec(decoder) => decoder.read(buf).map_err(Error::Io),
        }
    }

    fn read_bounded(&mut self, buf: &mut [u8]) -> Result<usize> {
        let limit = self.options.max_entry_size.unwrap_or(u64::MAX);
        let declared = if self.options.verify_size {
            self.entry.uncompressed_size
        } else {
            u64::MAX
        };
        let remaining = limit.min(declared).saturating_sub(self.produced);
        let want = (buf.len() as u64).min(remaining) as usize;
        if want != 0 {
            return self.decode(&mut buf[..want]);
        }

        // A count is not a codec end marker. Probe privately, including on
        // zero-length entries. Never give the caller an over-budget byte.
        let mut probe = [0u8; 1];
        if self.decode(&mut probe)? == 0 {
            return Ok(0);
        }
        let buffered = match &self.input {
            Input::Deflate(s) => s.out_write - s.out_served,
            Input::DecryptedDeflate(s) => s.out_write - s.out_served,
            _ => 0,
        };
        let actual = self.produced.saturating_add(1 + buffered as u64);
        if self.options.verify_size && self.produced >= self.entry.uncompressed_size {
            return Err(Error::SizeMismatch {
                entry: self.entry.name.clone(),
                expected: self.entry.uncompressed_size,
                actual,
            });
        }
        if self.produced >= limit {
            return Err(Error::SizeLimitExceeded {
                entry: self.entry.name.clone(),
                limit,
            });
        }
        Err(Error::SizeMismatch {
            entry: self.entry.name.clone(),
            expected: declared,
            actual,
        })
    }
}

impl<R: Read + Seek> Read for ZipFile<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        // A failed entry stays failed. Without this, the `finished` flag set when verification
        // fails would turn the next read into a clean end of stream, and a caller that retried
        // would see success on corrupt data.
        if let Some(error) = self.latched() {
            return Err(error);
        }
        if buf.is_empty() || self.finished {
            return Ok(0);
        }

        let n = match self.read_bounded(buf) {
            Ok(n) => n,
            Err(error) => return Err(self.fail(error)),
        };
        if n == 0 {
            self.finished = true;
            self.verify()?;
            return Ok(0);
        }
        self.crc.update(&buf[..n]);
        self.produced += n as u64;
        Ok(n)
    }
}

use crate::cp437::decode_name;
use crate::entry::AesInfo;
use crate::entry::Compression;
use crate::entry::Entry;
use crate::error::{Error, Result};
use crate::multivolume::MultiVolumeReader;
use crate::read::ZipFile;
use crate::spec::*;
use crate::util::{le_u16, le_u32, le_u64, read_exact_at, signature_at, SliceReader};
use cap_primitives::fs as cap_fs;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};

/// Default ceiling on decompressed bytes per entry.
///
/// Also the ceiling re-applied by [`Archive::read_entry`] and [`Archive::extract_entry`] when a
/// caller has removed the limit, because those buffer or materialise the entry. Real
/// spreadsheet, document and archive members are far below this.
pub const MAX_IN_MEMORY_ENTRY: u64 = 1 << 30;

/// Size of the staging buffer `Archive::read_entry` reads through.
///
/// Fixed, so buffering a member costs the same whatever its header claims, and zeroized, because
/// an encrypted member's plaintext passes through it.
const READ_CHUNK: usize = 64 * 1024;

/// Knobs controlling how an archive is opened and how strictly it is verified.
#[derive(Clone)]
pub struct ReadOptions {
    /// Verify the CRC-32 of every entry that is read through to the end. Default `true`.
    pub verify_crc: bool,
    /// Verify that decompression produced exactly the declared number of bytes.
    /// Default `true`.
    pub verify_size: bool,
    /// Hard ceiling on decompressed bytes per entry. Defaults to [`MAX_IN_MEMORY_ENTRY`].
    ///
    /// This is the only bound that does not come from the archive itself, and therefore the
    /// only one that still holds when a header lies about its size. Use
    /// [`ReadOptions::unlimited`] for archives you trust.
    pub max_entry_size: Option<u64>,
    /// If a recorded offset does not point at a valid local file header, retry it shifted by
    /// the discrepancy between the recorded central directory offset and where the central
    /// directory actually is. Recovers archives with a prepended self-extractor stub.
    /// Default `true`.
    pub offset_correction: bool,
    /// Password used to decrypt encrypted entries.
    ///
    /// When `None`, an encrypted entry fails with [`Error::Encrypted`]. Traditional PKWARE
    /// encryption is supported without any feature flag; WinZip AES needs the `aes-crypto`
    /// feature.
    pub password: Option<Vec<u8>>,
}

impl std::fmt::Debug for ReadOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReadOptions")
            .field("verify_crc", &self.verify_crc)
            .field("verify_size", &self.verify_size)
            .field("max_entry_size", &self.max_entry_size)
            .field("offset_correction", &self.offset_correction)
            .field("has_password", &self.password.is_some())
            .finish()
    }
}

impl zeroize::Zeroize for ReadOptions {
    fn zeroize(&mut self) {
        self.password.zeroize();
        *self = Self::default();
    }
}

impl Default for ReadOptions {
    fn default() -> Self {
        Self {
            verify_crc: true,
            verify_size: true,
            // Safe by default: a hostile archive must not be able to drive unbounded work
            // merely by being read with default settings.
            max_entry_size: Some(MAX_IN_MEMORY_ENTRY),
            offset_correction: true,
            password: None,
        }
    }
}

impl ReadOptions {
    /// The defaults, with the per-entry size ceiling removed.
    pub fn unlimited() -> Self {
        Self {
            max_entry_size: None,
            ..Self::default()
        }
    }

    /// Replace the per-entry size ceiling, or remove it by passing `None`.
    pub fn with_max_entry_size(mut self, limit: Option<u64>) -> Self {
        self.max_entry_size = limit;
        self
    }

    /// Supply a password for encrypted entries.
    pub fn with_password(mut self, password: impl Into<Vec<u8>>) -> Self {
        zeroize::Zeroize::zeroize(&mut self.password);
        self.password = Some(password.into());
        self
    }
}

/// Limits applied while extracting, for callers processing untrusted archives.
///
/// [`Archive::extract_all`] applies no limits; prefer
/// [`Archive::extract_all_with_limits`] when the archive is not trusted.
#[derive(Debug, Clone, Default)]
pub struct ExtractLimits {
    /// Maximum number of entries to write. `None` means unlimited.
    pub max_entries: Option<usize>,
    /// Maximum total number of decompressed bytes to write. `None` means unlimited.
    pub max_total_bytes: Option<u64>,
    /// What to do when an entry's target path already exists.
    ///
    /// Defaults to [`Overwrite::Replace`], matching ordinary unzip behaviour.
    pub overwrite: Overwrite,
    /// Whether to write each entry to a temporary file and rename it into place.
    ///
    /// Defaults to [`AtomicWrite::Enabled`], which means a failed entry (bad CRC-32, a limit hit,
    /// an interrupted write) leaves *nothing* at the destination rather than a truncated file
    /// that looks complete.
    ///
    /// That guarantee costs a `rename` per entry, which is the single largest cost of extracting
    /// many small files on Windows — measurably more than the decompression itself. Set
    /// [`AtomicWrite::Disabled`] when throughput matters more than crash-tidiness, and accept
    /// that an interrupted extraction can leave partial files behind.
    pub atomic_write: AtomicWrite,
}

/// Whether extraction writes through a temporary file and renames it into place.
///
/// The trade is real and measured: on Windows one `rename` costs roughly 190 us, against roughly
/// 100 us to create and write a small file at all. For an archive of many small entries that is
/// most of the extraction time, which is why it is configurable rather than unconditional.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum AtomicWrite {
    /// Write to a temporary sibling and rename on success. Nothing partial is left behind.
    #[default]
    Enabled,
    /// Write straight to the destination path.
    Disabled,
}

/// What extraction does when the destination path already exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum Overwrite {
    /// Replace the existing file. The default.
    #[default]
    Replace,
    /// Refuse to touch it: extraction fails with [`Error::AlreadyExists`].
    Never,
    /// Leave the existing file alone and skip the entry, reporting it in
    /// [`ExtractReport::skipped_existing`].
    Skip,
}

impl ExtractReport {
    /// Paths that already existed and were left untouched under [`Overwrite::Skip`].
    pub fn skipped_existing_paths(&self) -> &[PathBuf] {
        &self.skipped_existing
    }
}

/// What an extraction actually did.
#[derive(Debug, Default, Clone)]
pub struct ExtractReport {
    /// Paths written, in archive order.
    pub written: Vec<PathBuf>,
    /// Names of symbolic link entries that were skipped rather than materialised.
    pub skipped_symlinks: Vec<String>,
    /// Paths left untouched because they already existed and the policy was [`Overwrite::Skip`].
    pub skipped_existing: Vec<PathBuf>,
    /// Total number of decompressed bytes actually written for those entries.
    ///
    /// This counts what reached the filesystem, not the size the archive declared, so a header
    /// that understates its size cannot make the total look smaller than it is.
    pub total_bytes: u64,
}

/// Restore an entry's permission bits, where the platform has them.
///
/// Only the permission bits are restored: honouring setuid or setgid out of an archive is a
/// privilege-escalation vector. A recorded mode of zero means nothing was recorded, and is
/// left alone so the umask-derived default stands rather than producing an unreadable file.
///
/// Applying the mode to the open file handle, rather than reopening its path, keeps the change
/// attached to the object this extractor created even if another process swaps the directory entry.
#[cfg(unix)]
fn apply_recorded_mode(file: &File, entry: &Entry) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let Some(mode) = entry.unix_mode() else {
        return Ok(());
    };
    let permissions = mode & 0o777;
    if permissions == 0 {
        return Ok(());
    }
    file.set_permissions(std::fs::Permissions::from_mode(permissions))
        .map_err(Error::Io)
}

#[cfg(not(unix))]
fn apply_recorded_mode(_file: &File, _entry: &Entry) -> Result<()> {
    Ok(())
}

/// The directory entries are extracted into, held open for the whole operation.
///
/// Every later lookup walks from this handle, so a component swapped for a link between the check
/// and the write cannot redirect the write outside the tree.
struct Destination {
    dir: File,
    path: PathBuf,
}

impl Destination {
    fn open(path: &Path) -> Result<Self> {
        fs::create_dir_all(path).map_err(Error::Io)?;
        let dir = cap_fs::open_ambient_dir(path, cap_primitives::ambient_authority())
            .map_err(Error::Io)?;
        Ok(Destination {
            dir,
            path: path.to_path_buf(),
        })
    }

    /// The path a report entry names, built from the caller's own string so that it compares
    /// equal to what the caller would compute itself.
    fn absolute(&self, relative: &Path) -> PathBuf {
        self.path.join(relative)
    }

    fn root(&self) -> Result<File> {
        self.dir.try_clone().map_err(Error::Io)
    }
}

/// Whether resolved metadata describes a link or a Windows reparse point.
///
/// A junction is a reparse point that `is_symlink` does not report, and it redirects a write
/// just as effectively as a symlink, so the attribute is checked as well.
fn is_link(metadata: &cap_fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        metadata.is_symlink()
            || cap_fs::MetadataExt::file_attributes(metadata) & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        metadata.is_symlink()
    }
}

fn outside_destination(relative: &Path) -> Error {
    Error::UnsafePath {
        entry: relative.to_string_lossy().into_owned(),
        reason: "resolves outside the destination directory",
    }
}

/// Split an already-sanitised relative path, rejecting anything that is not an ordinary name.
fn normal_components(relative: &Path) -> Result<Vec<&OsStr>> {
    let mut names = Vec::new();
    for component in relative.components() {
        match component {
            Component::Normal(name) => names.push(name),
            Component::CurDir => {}
            _ => return Err(outside_destination(relative)),
        }
    }
    if names.is_empty() {
        return Err(outside_destination(relative));
    }
    Ok(names)
}

/// Classify the directory named `name` under `parent`.
///
/// Returns `true` when a directory is already there and `false` when nothing is. A link is
/// refused rather than followed, and so is an existing non-directory occupying a path component.
fn probe_directory(parent: &File, name: &OsStr, relative: &Path) -> Result<bool> {
    match cap_fs::stat(parent, Path::new(name), cap_fs::FollowSymlinks::No) {
        Ok(metadata) => {
            if is_link(&metadata) {
                return Err(outside_destination(relative));
            }
            if metadata.is_dir() {
                return Ok(true);
            }
            Err(Error::Io(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!(
                    "`{}` exists and is not a directory",
                    relative.to_string_lossy()
                ),
            )))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(Error::Io(error)),
    }
}

/// Open the directory `name` under `parent`, creating it if it is absent.
fn open_directory(parent: &File, name: &OsStr, relative: &Path) -> Result<File> {
    if !probe_directory(parent, name, relative)? {
        match cap_fs::create_dir(parent, Path::new(name), &cap_fs::DirOptions::new()) {
            Ok(()) => {}
            // Another extractor won the race. The directory exists now, which is all that matters.
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(Error::Io(error)),
        }
    }
    let dir = cap_fs::open_dir_nofollow(parent, Path::new(name)).map_err(Error::Io)?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;

        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        let attributes = dir.metadata().map_err(Error::Io)?.file_attributes();
        if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(outside_destination(relative));
        }
    }
    Ok(dir)
}

/// Removes a half-written file unless it is disarmed first.
///
/// The handle it was written through must already be closed: Windows refuses to delete a file that
/// still has an open handle.
struct Cleanup<'a> {
    parent: &'a File,
    name: OsString,
    armed: bool,
}

impl Drop for Cleanup<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = cap_fs::remove_file(self.parent, Path::new(&self.name));
        }
    }
}

/// Where one entry's payload should be written.
enum Target {
    /// An existing file the overwrite policy says to leave alone.
    Skipped(PathBuf),
    /// A directory, which exists by the time this is returned.
    Directory { dir: File, path: PathBuf },
    /// A file to create or replace.
    File {
        parent: File,
        leaf: OsString,
        path: PathBuf,
    },
}

/// Walk the entry's parent components and decide where its payload goes.
///
/// Each component is opened relative to the previous directory handle, so nothing can be
/// reparented between the check and the write. A link found anywhere is refused.
fn resolve_target(
    destination: &Destination,
    entry: &Entry,
    relative: &Path,
    overwrite: Overwrite,
) -> Result<Target> {
    // Refused before any directory is created: a link record carrying a trailing slash must not
    // end up materialised as a directory.
    if entry.is_symlink() {
        return Err(Error::Unsupported("symbolic link entry"));
    }
    let names = normal_components(relative)?;
    let path = destination.absolute(relative);
    let Some((leaf, parents)) = names.split_last() else {
        return Err(outside_destination(relative));
    };

    let mut current = destination.root()?;
    let mut walked = PathBuf::new();
    for &name in parents {
        walked.push(name);
        current = open_directory(&current, name, &walked)?;
    }

    if entry.is_dir() {
        let dir = open_directory(&current, leaf, relative)?;
        return Ok(Target::Directory { dir, path });
    }

    match cap_fs::stat(&current, Path::new(leaf), cap_fs::FollowSymlinks::No) {
        Ok(metadata) => {
            if is_link(&metadata) {
                return Err(outside_destination(relative));
            }
            if metadata.is_dir() {
                return Err(Error::Io(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("`{}` exists and is a directory", relative.to_string_lossy()),
                )));
            }
            match overwrite {
                Overwrite::Replace => {}
                Overwrite::Never => {
                    return Err(Error::AlreadyExists {
                        path: path.to_string_lossy().into_owned(),
                    })
                }
                Overwrite::Skip => return Ok(Target::Skipped(path)),
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(Error::Io(error)),
    }

    Ok(Target::File {
        parent: current,
        leaf: leaf.to_os_string(),
        path,
    })
}

/// Create a uniquely named file beside the entry's final name and return it with that name.
///
/// The name is fixed width and hidden, so it stays inside every filesystem's component limit and
/// cannot be mistaken for a real entry. It carries no part of the destination name, so an entry
/// whose own name is near the limit still fits.
fn create_staging(parent: &File) -> Result<(File, OsString)> {
    for _ in 0..4 {
        let mut random = [0u8; 8];
        getrandom::fill(&mut random).map_err(|error| {
            Error::Io(io::Error::other(format!(
                "cannot draw a temporary file name: {error}"
            )))
        })?;
        let name = OsString::from(format!(".zipcore-{:016x}.part", u64::from_le_bytes(random)));
        let mut options = cap_fs::OpenOptions::new();
        options.write(true);
        options.create_new(true);
        options._cap_fs_ext_follow(cap_fs::FollowSymlinks::No);
        match cap_fs::open(parent, Path::new(&name), &options) {
            Ok(file) => return Ok((file, name)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(Error::Io(error)),
        }
    }
    Err(Error::Io(io::Error::other(
        "cannot find an unused temporary file name",
    )))
}

/// Create the destination file in place, for `AtomicWrite::Disabled`.
///
/// `Overwrite::Never` is enforced as one step with creation, so a file that
/// appeared after the existence check is refused rather than silently replaced.
fn open_direct(parent: &File, leaf: &OsStr, overwrite: Overwrite) -> Result<File> {
    let mut options = cap_fs::OpenOptions::new();
    options.write(true);
    match overwrite {
        Overwrite::Never | Overwrite::Skip => {
            options.create_new(true);
        }
        Overwrite::Replace => {
            options.create(true);
            options.truncate(true);
        }
    }
    options._cap_fs_ext_follow(cap_fs::FollowSymlinks::No);
    cap_fs::open(parent, Path::new(leaf), &options).map_err(Error::Io)
}

/// Move a fully written staging file onto the entry's final name.
fn publish(
    parent: &File,
    staging: &OsStr,
    leaf: &OsStr,
    path: &Path,
    overwrite: Overwrite,
) -> Result<()> {
    let staging = Path::new(staging);
    let leaf = Path::new(leaf);
    let result = match overwrite {
        // A hard link refuses to replace, so `Never` and `Skip` stay atomic even if a file appears
        // after the initial existence check.
        Overwrite::Never | Overwrite::Skip => cap_fs::hard_link(parent, staging, parent, leaf),
        Overwrite::Replace => cap_fs::rename(parent, staging, parent, leaf),
    };
    match result {
        Ok(()) => {}
        Err(error) => {
            let _ = cap_fs::remove_file(parent, staging);
            return Err(if error.kind() == io::ErrorKind::AlreadyExists {
                Error::AlreadyExists {
                    path: path.to_string_lossy().into_owned(),
                }
            } else {
                Error::Io(error)
            });
        }
    }
    if matches!(overwrite, Overwrite::Never | Overwrite::Skip) {
        // The data now lives at the destination. The staging name is a second link to it.
        let _ = cap_fs::remove_file(parent, staging);
    }
    Ok(())
}

/// Rewrite a per-entry size limit into the aggregate limit when that is what bound.
///
/// The source is read under the smaller of the two, so a `SizeLimitExceeded` can mean
/// either. The caller's total budget is the one worth naming when it is smaller.
fn budget_limit_error(
    error: Error,
    budget: Option<(u64, u64)>,
    entry_limit: u64,
    entry: &Entry,
) -> Error {
    match (&error, budget) {
        (Error::SizeLimitExceeded { .. }, Some((remaining, total))) if remaining < entry_limit => {
            Error::LimitExceeded {
                detail: format!("reached the {total}-byte limit at `{}`", entry.name()),
            }
        }
        _ => error,
    }
}
/// A `Write` that counts what it forwards and refuses to exceed a budget.
///
/// Extraction limits have to be charged against bytes that were really produced, because a
/// header can claim any size it likes. Going through here means the archive's own numbers never
/// decide how much work is done.
struct BudgetedSink<'a, W: Write> {
    inner: &'a mut W,
    written: u64,
    /// Bytes still permitted and the overall limit, for the message.
    budget: Option<(u64, u64)>,
    entry: String,
    /// Set when the budget, not the sink or the codec, was the reason a write failed. `io::Error`
    /// cannot carry the structured `Error`, so it is recovered from here.
    limit_hit: Option<u64>,
}

impl<W: Write> Write for BudgetedSink<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        // An empty write produces nothing, so it must succeed even at a spent budget: a
        // zero-byte entry written exactly at the aggregate limit is still within the limit.
        if buf.is_empty() {
            return Ok(0);
        }
        let allowed = match self.budget {
            Some((remaining, total)) => {
                if remaining == 0 {
                    self.limit_hit = Some(total);
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        Error::LimitExceeded {
                            detail: format!("reached the {total}-byte limit at `{}`", self.entry),
                        }
                        .to_string(),
                    ));
                }
                (buf.len() as u64).min(remaining) as usize
            }
            None => buf.len(),
        };
        let n = self.inner.write(&buf[..allowed])?;
        self.written = self.written.saturating_add(n as u64);
        if let Some(budget) = &mut self.budget {
            budget.0 = budget.0.saturating_sub(n as u64);
        }
        Ok(n)
    }

    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        // `io::copy` prefers `write_all` because it can move a whole buffer at once. The default
        // implementation would loop through `write`, adding a per-chunk bounds check and a
        // `saturating_sub` for every few kilobytes; this does it once.
        if buf.is_empty() {
            return Ok(());
        }
        let allowed = match self.budget {
            Some((remaining, total)) => {
                if remaining == 0 {
                    self.limit_hit = Some(total);
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        Error::LimitExceeded {
                            detail: format!("reached the {total}-byte limit at `{}`", self.entry),
                        }
                        .to_string(),
                    ));
                }
                if buf.len() as u64 > remaining {
                    // Charge what the limit allows, then fail: the caller must know the entry did
                    // not fit rather than see a short write it might mistake for success.
                    let take = remaining as usize;
                    self.inner.write_all(&buf[..take])?;
                    self.written = self.written.saturating_add(take as u64);
                    self.limit_hit = Some(total);
                    self.budget = Some((0, total));
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        Error::LimitExceeded {
                            detail: format!("reached the {total}-byte limit at `{}`", self.entry),
                        }
                        .to_string(),
                    ));
                }
                buf.len()
            }
            None => buf.len(),
        };
        self.inner.write_all(&buf[..allowed])?;
        self.written = self.written.saturating_add(allowed as u64);
        if let Some(budget) = &mut self.budget {
            budget.0 = budget.0.saturating_sub(allowed as u64);
        }
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[derive(Debug)]
struct Eocd {
    disk_number: u16,
    cd_start_disk: u16,
    entries_on_disk: u16,
    total_entries: u16,
    cd_size: u32,
    cd_offset: u32,
    comment: Vec<u8>,
}

/// A parsed, read-only view of a ZIP archive.
///
/// Constructing an `Archive` reads and validates the central directory; entry data is
/// decompressed lazily when an entry is opened.
pub struct Archive<R: Read + Seek> {
    reader: R,
    entries: Vec<Entry>,
    comment: Vec<u8>,
    zip64: bool,
    /// Added to every recorded offset. Non-zero only for archives with prepended data.
    base_offset: i64,
    options: zeroize::Zeroizing<ReadOptions>,
    encrypted_input_limit: u64,
    file_len: u64,
    /// Lazily built `name -> first index` map.
    ///
    /// `by_name` was a linear scan, so looking up many names in a large archive was O(N*M). It is
    /// only built when a by-name lookup actually happens, so an archive that is only ever read by
    /// index never pays for it.
    name_index: std::cell::OnceCell<std::collections::HashMap<String, usize>>,
    /// Absolute offset at which the central directory starts, after any offset correction.
    /// `ZipWriter::new_append` seeks here so the old records are overwritten rather than
    /// accumulated.
    cd_offset: u64,
}

impl<R: Read + Seek> std::fmt::Debug for Archive<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Hand-written so that `R` does not have to be `Debug`.
        f.debug_struct("Archive")
            .field("entries", &self.entries.len())
            .field("zip64", &self.zip64)
            .field("base_offset", &self.base_offset)
            .field("file_len", &self.file_len)
            .finish_non_exhaustive()
    }
}

impl Archive<File> {
    /// Open an archive from a filesystem path.
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self> {
        let file = File::open(path).map_err(Error::Io)?;
        Archive::new(file)
    }
}

impl Archive<MultiVolumeReader> {
    /// Open an archive that was split across several volume files.
    ///
    /// The volumes must be given in order. This covers the ordinary split-file convention
    /// (`.zip.001`, `.zip.002`, …, which is a plain byte split of one stream. See
    /// [`MultiVolumeReader`] for the naming caveat.
    pub fn open_volumes<I, P>(paths: I) -> Result<Self>
    where
        I: IntoIterator<Item = P>,
        P: AsRef<Path>,
    {
        Archive::new(MultiVolumeReader::open(paths)?)
    }
}

impl<R: Read + Seek> Archive<R> {
    /// Parse an archive from any seekable reader.
    pub fn new(reader: R) -> Result<Self> {
        Self::new_with_options(reader, ReadOptions::default())
    }

    /// Parse an archive with explicit options.
    pub fn new_with_options(mut reader: R, options: ReadOptions) -> Result<Self> {
        let options = zeroize::Zeroizing::new(options);
        let file_len = crate::util::stream_len(&mut reader)?;
        let (eocd, eocd_offset) = find_eocd(&mut reader, file_len)?;

        if eocd.disk_number != 0 || eocd.cd_start_disk != 0 {
            return Err(Error::Unsupported("spanned (multi-disk) archive"));
        }
        if eocd.entries_on_disk != eocd.total_entries {
            return Err(Error::Unsupported("spanned (multi-disk) archive"));
        }

        let mut zip64 = false;
        let mut cd_offset = eocd.cd_offset as u64;
        let mut cd_size = eocd.cd_size as u64;
        let mut total_entries = eocd.total_entries as u64;
        // Where the central directory ends: the ZIP64 EOCD record if present, else the EOCD.
        let mut cd_end = eocd_offset;

        if let Some(locator_offset) = eocd_offset.checked_sub(ZIP64_LOCATOR_LEN as u64) {
            if signature_at(&mut reader, locator_offset, ZIP64_LOCATOR_SIG)? {
                let mut locator = [0u8; ZIP64_LOCATOR_LEN];
                read_exact_at(&mut reader, locator_offset, &mut locator)?;
                let total_disks = le_u32(&locator[16..20]);
                if total_disks > 1 {
                    return Err(Error::Unsupported("spanned (multi-disk) archive"));
                }
                let zip64_eocd_offset = le_u64(&locator[8..16]);
                if zip64_eocd_offset
                    .checked_add(ZIP64_EOCD_MIN_LEN as u64)
                    .is_none_or(|end| end > file_len)
                {
                    return Err(Error::malformed("ZIP64 EOCD offset outside the file"));
                }
                let mut record = [0u8; ZIP64_EOCD_MIN_LEN];
                read_exact_at(&mut reader, zip64_eocd_offset, &mut record)?;
                if le_u32(&record[0..4]) != ZIP64_EOCD_SIG {
                    return Err(Error::malformed("bad ZIP64 EOCD signature"));
                }
                total_entries = le_u64(&record[32..40]);
                cd_size = le_u64(&record[40..48]);
                cd_offset = le_u64(&record[48..56]);
                cd_end = zip64_eocd_offset;
                zip64 = true;
            }
        }

        // An entry needs at least CENTRAL_DIR_LEN bytes, so a count larger than that cannot
        // be honest. This bounds every loop below by the real file size.
        if total_entries > file_len / CENTRAL_DIR_LEN as u64 + 1 {
            return Err(Error::malformed(
                "central directory entry count exceeds file size",
            ));
        }

        let derived_cd_offset = cd_end.saturating_sub(cd_size);
        let mut base_offset: i64 = 0;
        let mut effective_cd_offset = cd_offset;
        if total_entries > 0 && !signature_at(&mut reader, cd_offset, CENTRAL_DIR_SIG)? {
            if options.offset_correction
                && signature_at(&mut reader, derived_cd_offset, CENTRAL_DIR_SIG)?
            {
                effective_cd_offset = derived_cd_offset;
                // Both values come from the archive, so the difference is not guaranteed to fit
                // in an i64. Do the subtraction in i128 and refuse anything out of range rather
                // than overflowing — this is reachable with a forged ZIP64 EOCD.
                base_offset = i64::try_from(derived_cd_offset as i128 - cd_offset as i128)
                    .map_err(|_| Error::malformed("offset correction out of range"))?;
            } else {
                return Err(Error::malformed(
                    "central directory not found at recorded offset",
                ));
            }
        }

        let entries =
            read_central_directory(&mut reader, effective_cd_offset, total_entries, file_len)?;

        Ok(Archive {
            reader,
            entries,
            comment: eocd.comment,
            zip64,
            base_offset,
            options,
            encrypted_input_limit: MAX_IN_MEMORY_ENTRY,
            file_len,
            name_index: std::cell::OnceCell::new(),
            cd_offset: effective_cd_offset,
        })
    }

    /// Absolute offset at which this archive's central directory begins.
    ///
    /// This is where [`ZipWriter::new_append`](crate::ZipWriter::new_append) starts writing, so
    /// appending replaces the old directory instead of leaving it behind.
    pub fn central_directory_offset(&self) -> u64 {
        self.cd_offset
    }

    /// Number of entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the archive has no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// All entry metadata, in central directory order.
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// The archive-level comment, if any.
    pub fn comment(&self) -> &[u8] {
        &self.comment
    }

    /// Whether the archive used ZIP64 records.
    pub fn is_zip64(&self) -> bool {
        self.zip64
    }

    /// The options this archive was opened with.
    pub fn options(&self) -> &ReadOptions {
        &self.options
    }

    /// Index of the first entry whose decode name is exactly `name`.
    pub fn index_for_name(&self, name: &str) -> Option<usize> {
        let index = self.name_index.get_or_init(|| {
            let mut map = std::collections::HashMap::with_capacity(self.entries.len());
            for (position, entry) in self.entries.iter().enumerate() {
                // First occurrence wins; later duplicates are reachable by index.
                map.entry(entry.name.clone()).or_insert(position);
            }
            map
        });
        index.get(name).copied()
    }

    /// Iterate over entry names.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.entries.iter().map(|e| e.name.as_str())
    }

    /// Set the global limit on compressed bytes buffered for an encrypted member.
    ///
    /// The default is 1 GiB, even with [`ReadOptions::unlimited`]. When an entry is opened with a
    /// tighter output allowance, the effective input bound is also limited to that allowance plus
    /// bounded compression overhead, so a small output budget cannot trigger a huge decrypt buffer.
    pub fn set_encrypted_input_limit(&mut self, bytes: u64) {
        self.encrypted_input_limit = bytes;
    }

    /// Open the entry at `index` for streaming reads.
    pub fn by_index(&mut self, index: usize) -> Result<ZipFile<'_, R>> {
        self.by_index_with(index, self.options.max_entry_size)
    }

    /// Open the entry called `name` for streaming reads.
    ///
    /// If several entries share a name, the first is returned; use [`Archive::index_for_name`]
    /// together with [`Archive::by_index`] to reach the others.
    pub fn by_name(&mut self, name: &str) -> Result<ZipFile<'_, R>> {
        match self.index_for_name(name) {
            Some(index) => self.by_index(index),
            None => Err(Error::EntryNotFound {
                name: name.to_string(),
            }),
        }
    }

    /// A reader over the entry's *stored* bytes, without decompressing them.
    ///
    /// This is what makes a byte-faithful copy possible: the payload can be handed straight to
    /// [`ZipWriter::add_preserved`](crate::ZipWriter::add_preserved), including for entries whose
    /// compression method this crate cannot decode, and for encrypted entries, whose bytes are
    /// never inspected.
    ///
    /// Nothing is verified — no CRC-32 and no size check — because the bytes are not interpreted.
    pub fn raw_reader(&mut self, index: usize) -> Result<RawEntryReader<'_, R>> {
        let entry = match self.entries.get(index) {
            Some(entry) => entry.clone(),
            None => {
                return Err(Error::IndexOutOfRange {
                    index,
                    len: self.entries.len(),
                })
            }
        };
        let data_start = self.payload_extent(&entry)?;
        self.reader
            .seek(SeekFrom::Start(data_start))
            .map_err(Error::Io)?;
        Ok(RawEntryReader {
            reader: &mut self.reader,
            remaining: entry.compressed_size,
        })
    }

    fn by_index_with(
        &mut self,
        index: usize,
        max_entry_size: Option<u64>,
    ) -> Result<ZipFile<'_, R>> {
        let entry = match self.entries.get(index) {
            Some(e) => e.clone(),
            None => {
                return Err(Error::IndexOutOfRange {
                    index,
                    len: self.entries.len(),
                })
            }
        };

        if entry.is_encrypted() {
            // Without a password there is nothing we can do; report it clearly rather than
            // letting the codec fail on ciphertext.
            if self.options.password.is_none() {
                return Err(Error::Encrypted { entry: entry.name });
            }
        } else if !entry.compression().is_supported() {
            // Read the Copy field before `name` is moved into the error.
            let method = entry.method();
            return Err(Error::UnsupportedCompression {
                entry: entry.name,
                method,
            });
        }

        // An encrypted entry announces method 99; the method actually used sits in its extra
        // field, and that is what decides whether this build can decode it.
        if entry.is_encrypted() {
            let real = entry
                .aes
                .map(|info| info.actual_method)
                .unwrap_or(entry.method());
            if !Compression::from_method(real).is_supported() {
                return Err(Error::UnsupportedCompression {
                    entry: entry.name,
                    method: real,
                });
            }
        }

        let data_start = self.payload_extent(&entry)?;

        // Passwords stay in the archive's guarded options. No per-member key copies.
        let options = ReadOptions {
            verify_crc: self.options.verify_crc,
            verify_size: self.options.verify_size,
            offset_correction: self.options.offset_correction,
            max_entry_size,
            password: None,
        };
        // The configured input ceiling is global. When a caller supplies a tighter output
        // allowance, do not let an encrypted member buffer far beyond it. Compression formats can
        // expand slightly, so retain a fixed slack plus 6.25% for headers and incompressible blocks.
        let encrypted_input_limit = match max_entry_size {
            Some(limit) => {
                let derived = limit.saturating_add((limit / 16).max(64 * 1024));
                self.encrypted_input_limit.min(derived)
            }
            None => self.encrypted_input_limit,
        };
        ZipFile::new(
            &mut self.reader,
            entry,
            data_start,
            options,
            self.options.password.as_deref(),
            encrypted_input_limit,
        )
    }

    /// Read an entire entry into memory.
    ///
    /// Applies [`MAX_IN_MEMORY_ENTRY`] when no explicit limit is configured, and never
    /// pre-allocates from the declared size.
    pub fn read_entry(&mut self, index: usize) -> Result<Vec<u8>> {
        let limit = self.options.max_entry_size.unwrap_or(MAX_IN_MEMORY_ENTRY);
        if let Some(entry) = self.entries.get(index) {
            if entry.uncompressed_size > limit {
                return Err(Error::SizeLimitExceeded {
                    entry: entry.name.clone(),
                    limit,
                });
            }
        }
        let mut file = self.by_index_with(index, Some(limit))?;
        // Every byte is read through a fixed, self-scrubbing buffer and copied into `out` as it
        // arrives, so a header that claims a huge size costs a huge *hint* and nothing more.
        let mut chunk = zeroize::Zeroizing::new(vec![0u8; READ_CHUNK]);
        let mut out = zeroize::Zeroizing::new(Vec::new());
        loop {
            let n = match file.read(&mut chunk[..]) {
                Ok(0) => break,
                Ok(n) => n,
                // Prefer the structured terminal failure over the flattened io::Error.
                Err(io_error) => {
                    return Err(file.take_terminal_error().unwrap_or(Error::Io(io_error)))
                }
            };
            out.try_reserve(n).map_err(|_| Error::LimitExceeded {
                detail: format!(
                    "cannot allocate {} bytes for `{}`",
                    out.len().saturating_add(n),
                    file.entry().name()
                ),
            })?;
            out.extend_from_slice(&chunk[..n]);
        }
        Ok(std::mem::take(&mut *out))
    }

    /// Extract one entry below `dest_dir`, creating parent directories as needed.
    ///
    /// The entry name is sanitised via [`Entry::safe_path`], so absolute names, drive-qualified
    /// names and `..` traversal are rejected rather than written. Symbolic link entries are
    /// refused: extracting a link is how zip-slip turns into arbitrary file overwrite.
    ///
    /// The payload is written to a temporary file in the destination directory and only renamed
    /// into place once its CRC-32 and size have verified, so a corrupt entry never leaves a
    /// complete-looking file behind.
    ///
    /// On Unix the recorded permission bits are restored after the contents are written,
    /// masked to `0o777` so an archive cannot install a setuid binary.
    pub fn extract_entry(&mut self, index: usize, dest_dir: &Path) -> Result<PathBuf> {
        // Checked before the destination is opened, so a bad index creates nothing.
        if index >= self.entries.len() {
            return Err(Error::IndexOutOfRange {
                index,
                len: self.entries.len(),
            });
        }
        let destination = Destination::open(dest_dir)?;
        let entry = self.entries[index].clone();
        let relative = entry.safe_path()?;
        let target = resolve_target(&destination, &entry, &relative, Overwrite::Replace)?;
        let (path, _) = self.write_target(
            &entry,
            target,
            index,
            None,
            Overwrite::Replace,
            AtomicWrite::Enabled,
        )?;
        Ok(path)
    }

    /// Write one entry's payload where [`resolve_target`] decided it belongs.
    fn write_target(
        &mut self,
        entry: &Entry,
        target: Target,
        index: usize,
        budget: Option<(u64, u64)>,
        overwrite: Overwrite,
        atomic: AtomicWrite,
    ) -> Result<(PathBuf, u64)> {
        match target {
            Target::Skipped(path) => Ok((path, 0)),
            Target::Directory { dir, path } => {
                apply_recorded_mode(&dir, entry)?;
                Ok((path, 0))
            }
            Target::File { parent, leaf, path } => self.write_file(
                &parent, &leaf, &path, entry, index, budget, overwrite, atomic,
            ),
        }
    }

    /// Stream one file entry into `parent` and return the path and bytes written.
    #[allow(clippy::too_many_arguments)]
    fn write_file(
        &mut self,
        parent: &File,
        leaf: &OsStr,
        path: &Path,
        entry: &Entry,
        index: usize,
        budget: Option<(u64, u64)>,
        overwrite: Overwrite,
        atomic: AtomicWrite,
    ) -> Result<(PathBuf, u64)> {
        let entry_limit = self.options.max_entry_size.unwrap_or(MAX_IN_MEMORY_ENTRY);
        // The read is capped by whichever ceiling is lower, so the source never produces a byte
        // that the aggregate budget would refuse anyway.
        let read_limit = match budget {
            Some((remaining, _)) => remaining.min(entry_limit),
            None => entry_limit,
        };
        // Opened before any file is created: an entry this build cannot decode must not leave
        // an empty file behind.
        let mut source = match self.by_index_with(index, Some(read_limit)) {
            Ok(source) => source,
            Err(error) => return Err(budget_limit_error(error, budget, entry_limit, entry)),
        };

        let staging = matches!(atomic, AtomicWrite::Enabled);
        let (mut sink, write_name) = if staging {
            let (file, name) = create_staging(parent)?;
            (file, name)
        } else {
            (open_direct(parent, leaf, overwrite)?, leaf.to_os_string())
        };
        // Armed before a byte is written, so a failure removes the partial output.
        let mut cleanup = Cleanup {
            parent,
            name: write_name.clone(),
            armed: true,
        };

        let mut writer = BudgetedSink {
            inner: &mut sink,
            written: 0,
            budget,
            entry: entry.name.clone(),
            limit_hit: None,
        };
        // Streamed, so a large member never lands in memory.
        let copy_result = io::copy(&mut source, &mut writer);
        let written = writer.written;
        let limit_hit = writer.limit_hit;
        drop(writer);
        let flush_result = sink.flush();

        let outcome = match copy_result {
            Ok(_) => flush_result.map_err(Error::Io).and_then(|()| {
                // Verification runs at end of stream, so an error here means the payload is bad.
                source
                    .verify_to_end()
                    .map_err(|error| budget_limit_error(error, budget, entry_limit, entry))
            }),
            Err(io_error) => Err(match limit_hit {
                Some(total) => Error::LimitExceeded {
                    detail: format!("reached the {total}-byte limit at `{}`", entry.name()),
                },
                None => budget_limit_error(
                    source.take_terminal_error().unwrap_or(Error::Io(io_error)),
                    budget,
                    entry_limit,
                    entry,
                ),
            }),
        };
        let outcome = outcome.and_then(|()| apply_recorded_mode(&sink, entry));
        // Closed before any cleanup runs: Windows refuses to unlink an open file.
        drop(sink);
        outcome?;
        drop(source);

        if staging {
            publish(parent, &write_name, leaf, path, overwrite)?;
        }
        cleanup.armed = false;
        Ok((path.to_path_buf(), written))
    }

    /// Extract every entry below `dest_dir`.
    ///
    /// Symbolic link entries are skipped rather than materialised, and are reported in the
    /// result so nothing is dropped silently. No limits are applied: use
    /// [`Archive::extract_all_with_limits`] for archives you do not trust.
    pub fn extract_all(&mut self, dest_dir: &Path) -> Result<ExtractReport> {
        self.extract_all_with_limits(dest_dir, &ExtractLimits::default())
    }

    /// Extract every entry below `dest_dir`, stopping if `limits` are exceeded.
    ///
    /// Limits are enforced against the bytes actually written, not against the sizes the
    /// archive declares, so a header that understates its size cannot buy extra budget.
    pub fn extract_all_with_limits(
        &mut self,
        dest_dir: &Path,
        limits: &ExtractLimits,
    ) -> Result<ExtractReport> {
        // Held open for the whole run, so every lookup is relative to this handle.
        let destination = Destination::open(dest_dir)?;
        let mut report = ExtractReport::default();
        for index in 0..self.entries.len() {
            let entry = self.entries[index].clone();
            if entry.is_symlink() {
                report.skipped_symlinks.push(entry.name().to_string());
                continue;
            }
            if let Some(max) = limits.max_entries {
                if report.written.len() >= max {
                    return Err(Error::LimitExceeded {
                        detail: format!("reached the {max}-entry limit at `{}`", entry.name()),
                    });
                }
            }
            let relative = entry.safe_path()?;
            let target = resolve_target(&destination, &entry, &relative, limits.overwrite)?;
            if let Target::Skipped(path) = target {
                report.skipped_existing.push(path);
                continue;
            }
            // How many more bytes this entry may write before the total limit is reached.
            let budget = limits
                .max_total_bytes
                .map(|max| (max.saturating_sub(report.total_bytes), max));
            let (path, written) = self.write_target(
                &entry,
                target,
                index,
                budget,
                limits.overwrite,
                limits.atomic_write,
            )?;
            report.total_bytes = report.total_bytes.saturating_add(written);
            report.written.push(path);
        }
        Ok(report)
    }

    /// Validate an entry's local file header and return where its payload starts.
    ///
    /// The payload must lie inside the file. `compressed_size` comes from the central directory,
    /// which is authoritative even when the local header has been zeroed out.
    fn payload_extent(&mut self, entry: &Entry) -> Result<u64> {
        let header_offset = self.absolute_offset(entry.local_header_offset)?;
        let mut local = [0u8; LOCAL_HEADER_LEN];
        read_exact_at(&mut self.reader, header_offset, &mut local)?;
        if le_u32(&local[0..4]) != LOCAL_FILE_HEADER_SIG {
            return Err(Error::malformed(format!(
                "bad local file header signature at offset {header_offset}"
            )));
        }
        let name_len = le_u16(&local[26..28]) as u64;
        let extra_len = le_u16(&local[28..30]) as u64;
        let data_start = header_offset
            .checked_add(LOCAL_HEADER_LEN as u64)
            .and_then(|v| v.checked_add(name_len))
            .and_then(|v| v.checked_add(extra_len))
            .ok_or_else(|| Error::malformed("local header offset overflow"))?;

        let data_end = data_start
            .checked_add(entry.compressed_size)
            .ok_or_else(|| Error::malformed("compressed size overflow"))?;
        if data_end > self.file_len {
            return Err(Error::malformed("entry data extends past end of file"));
        }
        Ok(data_start)
    }

    /// Consume the archive and return the underlying reader.
    pub fn into_inner(self) -> R {
        self.reader
    }

    pub(crate) fn file_len(&self) -> u64 {
        self.file_len
    }

    pub(crate) fn absolute_offset(&self, recorded: u64) -> Result<u64> {
        if recorded > self.file_len {
            return Err(Error::malformed("entry offset past end of file"));
        }
        // `recorded` is a 64-bit field from the central directory and `base_offset` is derived
        // from archive data, so the sum overflows for perfectly ordinary values. i128 keeps the
        // arithmetic exact and the result is range-checked before it is narrowed.
        let shifted = recorded as i128 + i128::from(self.base_offset);
        if shifted < 0 {
            return Err(Error::malformed("entry offset before start of file"));
        }
        u64::try_from(shifted).map_err(|_| Error::malformed("entry offset out of range"))
    }
}

/// A reader over one entry's stored bytes, produced by [`Archive::raw_reader`].
///
/// Nothing is decompressed or verified: the bytes are handed out exactly as they appear in the
/// archive. The reader seeks once when it is created and then reads sequentially, so copying an
/// entry costs no seek per chunk.
pub struct RawEntryReader<'a, R: Read + Seek> {
    reader: &'a mut R,
    remaining: u64,
}

impl<R: Read + Seek> std::fmt::Debug for RawEntryReader<'_, R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RawEntryReader")
            .field("remaining", &self.remaining)
            .finish_non_exhaustive()
    }
}

impl<R: Read + Seek> Read for RawEntryReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || self.remaining == 0 {
            return Ok(0);
        }
        // No seek: this reader holds the underlying reader exclusively, so nothing else can move
        // the cursor between calls.
        let want = (buf.len() as u64).min(self.remaining) as usize;
        let read = self.reader.read(&mut buf[..want])?;
        self.remaining -= read as u64;
        Ok(read)
    }
}

/// Locate the end of central directory record, scanning backwards.
///
/// Two passes: the first requires that the record's comment runs exactly to the end of the
/// file, which rejects the case where an archive comment happens to contain the signature.
/// The second pass relaxes that for archives with trailing bytes after the EOCD.
fn find_eocd<R: Read + Seek>(reader: &mut R, file_len: u64) -> Result<(Eocd, u64)> {
    if file_len < EOCD_LEN as u64 {
        return Err(Error::InvalidSignature);
    }
    let window = std::cmp::min(file_len, EOCD_MAX_SEARCH) as usize;
    let window_start = file_len - window as u64;
    let mut buf = vec![0u8; window];
    read_exact_at(reader, window_start, &mut buf)?;

    let sig = EOCD_SIG.to_le_bytes();
    let last = window - EOCD_LEN;

    for exact in [true, false] {
        for i in (0..=last).rev() {
            if buf[i..i + 4] != sig {
                continue;
            }
            let comment_len = le_u16(&buf[i + 20..]) as usize;
            let end = i + EOCD_LEN + comment_len;
            if end > window || (exact && end != window) {
                continue;
            }
            let record = Eocd {
                disk_number: le_u16(&buf[i + 4..]),
                cd_start_disk: le_u16(&buf[i + 6..]),
                entries_on_disk: le_u16(&buf[i + 8..]),
                total_entries: le_u16(&buf[i + 10..]),
                cd_size: le_u32(&buf[i + 12..]),
                cd_offset: le_u32(&buf[i + 16..]),
                comment: buf[i + EOCD_LEN..end].to_vec(),
            };
            return Ok((record, window_start + i as u64));
        }
    }

    Err(Error::InvalidSignature)
}

fn read_central_directory<R: Read + Seek>(
    reader: &mut R,
    cd_offset: u64,
    count: u64,
    file_len: u64,
) -> Result<Vec<Entry>> {
    // Bounded hint: the count itself has already been checked against the file size, but
    // avoid allocating megabytes up front for an archive we may reject immediately.
    let mut entries = Vec::with_capacity(count.min(4096) as usize);
    let mut pos = cd_offset;

    for _ in 0..count {
        let mut fixed = [0u8; CENTRAL_DIR_LEN];
        read_exact_at(reader, pos, &mut fixed).map_err(|error| {
            // A record that runs off the end of the file is a malformed archive, not an I/O
            // failure: the caller can act on "this archive is broken" but not on `UnexpectedEof`.
            match &error {
                Error::Io(io_error) if io_error.kind() == io::ErrorKind::UnexpectedEof => {
                    Error::malformed(format!(
                        "truncated central directory record at offset {pos}"
                    ))
                }
                _ => error,
            }
        })?;
        if le_u32(&fixed[0..4]) != CENTRAL_DIR_SIG {
            return Err(Error::malformed(format!(
                "bad central directory signature at offset {pos}"
            )));
        }
        let name_len = le_u16(&fixed[28..30]) as usize;
        let extra_len = le_u16(&fixed[30..32]) as usize;
        let comment_len = le_u16(&fixed[32..34]) as usize;
        let var_len = name_len + extra_len + comment_len;
        let var_start = pos + CENTRAL_DIR_LEN as u64;

        let mut var = vec![0u8; var_len];
        read_exact_at(reader, var_start, &mut var).map_err(|error| match &error {
            Error::Io(io_error) if io_error.kind() == io::ErrorKind::UnexpectedEof => {
                Error::malformed(format!(
                    "truncated central directory record at offset {pos}"
                ))
            }
            _ => error,
        })?;

        let name_raw = &var[..name_len];
        let extra = &var[name_len..name_len + extra_len];
        let comment_raw = &var[name_len + extra_len..];

        entries.push(parse_central_entry(&fixed, name_raw, extra, comment_raw)?);

        pos = var_start + var_len as u64;
        if pos > file_len {
            return Err(Error::malformed(
                "central directory extends past end of file",
            ));
        }
    }

    Ok(entries)
}

fn parse_central_entry(
    fixed: &[u8; CENTRAL_DIR_LEN],
    name_raw: &[u8],
    extra: &[u8],
    comment_raw: &[u8],
) -> Result<Entry> {
    let version_made_by = le_u16(&fixed[4..]);
    let flags = le_u16(&fixed[8..]);
    let method = le_u16(&fixed[10..]);
    let dos_time = le_u16(&fixed[12..]);
    let dos_date = le_u16(&fixed[14..]);
    let crc32 = le_u32(&fixed[16..]);
    let mut compressed_size = le_u32(&fixed[20..]) as u64;
    let mut uncompressed_size = le_u32(&fixed[24..]) as u64;
    let mut disk_start = le_u16(&fixed[34..]);
    let external_attrs = le_u32(&fixed[38..]);
    let mut local_header_offset = le_u32(&fixed[42..]) as u64;

    let need_zip64 = compressed_size == SENTINEL_U32 as u64
        || uncompressed_size == SENTINEL_U32 as u64
        || local_header_offset == SENTINEL_U32 as u64
        || disk_start == SENTINEL_U16;

    // The extended-timestamp field is independent of ZIP64, so scan for it unconditionally.
    let unix_mtime = parse_extended_timestamp(extra);
    // Likewise for WinZip AES: an entry using method 99 carries its real method in this field.
    let aes = parse_winzip_aes(extra);

    if need_zip64 {
        let mut found = false;
        let mut walker = SliceReader::new(extra);
        while walker.remaining() >= 4 {
            // Optional metadata: a truncated extra field ends the walk rather than failing
            // the whole archive. The ZIP64 case is re-checked below.
            let id = match walker.u16() {
                Ok(v) => v,
                Err(_) => break,
            };
            let size = match walker.u16() {
                Ok(v) => v as usize,
                Err(_) => break,
            };
            let data = match walker.take(size) {
                Ok(d) => d,
                Err(_) => break,
            };
            if id != EXTRA_ZIP64 {
                continue;
            }
            // The ZIP64 field contains only the values that were sentinels, in this order.
            let mut z = SliceReader::new(data);
            if uncompressed_size == SENTINEL_U32 as u64 {
                uncompressed_size = z.u64()?;
            }
            if compressed_size == SENTINEL_U32 as u64 {
                compressed_size = z.u64()?;
            }
            if local_header_offset == SENTINEL_U32 as u64 {
                local_header_offset = z.u64()?;
            }
            if disk_start == SENTINEL_U16 {
                // A 64-bit disk number that does not fit in the 16-bit field would be read as a
                // local entry after truncation, so it is rejected rather than narrowed.
                disk_start = u16::try_from(z.u32()?).map_err(|_| {
                    Error::malformed("ZIP64 disk start number out of the 16-bit range")
                })?;
            }
            found = true;
            break;
        }
        if !found {
            return Err(Error::malformed(
                "ZIP64 sentinel present without a ZIP64 extra field",
            ));
        }
    }

    if disk_start != 0 {
        return Err(Error::Unsupported("spanned (multi-disk) archive"));
    }

    let utf8 = flags & FLAG_UTF8 != 0;
    let name = decode_name(name_raw, utf8);
    let comment = if comment_raw.is_empty() {
        None
    } else {
        Some(decode_name(comment_raw, utf8))
    };

    Ok(Entry {
        name,
        name_raw: name_raw.to_vec(),
        method,
        flags,
        crc32,
        compressed_size,
        uncompressed_size,
        local_header_offset,
        dos_time,
        dos_date,
        external_attrs,
        version_made_by,
        comment,
        comment_raw: comment_raw.to_vec(),
        unix_mtime,
        aes,
    })
}

/// Read the WinZip AES `0x9901` extra field.
///
/// Layout: version (2), vendor id (2, "AE"), strength (1), real compression method (2).
fn parse_winzip_aes(extra: &[u8]) -> Option<AesInfo> {
    let mut walker = SliceReader::new(extra);
    while walker.remaining() >= 4 {
        let id = walker.u16().ok()?;
        let size = walker.u16().ok()? as usize;
        let data = walker.take(size).ok()?;
        if id != EXTRA_WINZIP_AES {
            continue;
        }
        if data.len() < EXTRA_WINZIP_AES_LEN {
            return None;
        }
        // The vendor id must be "AE"; anything else is some other 99-method convention.
        if &data[2..4] != b"AE" {
            return None;
        }
        return Some(AesInfo {
            vendor_version: u16::from_le_bytes([data[0], data[1]]),
            strength: data[4],
            actual_method: u16::from_le_bytes([data[5], data[6]]),
        });
    }
    None
}

/// Pull the modification time out of an extended-timestamp (`0x5455`) extra field, if present.
///
/// Only the modification time is read: the field can also carry access and creation times, which
/// this crate does not model. A malformed field is ignored rather than failing the archive, since
/// it is metadata rather than structure.
fn parse_extended_timestamp(extra: &[u8]) -> Option<u64> {
    let mut walker = SliceReader::new(extra);
    while walker.remaining() >= 4 {
        let id = walker.u16().ok()?;
        let size = walker.u16().ok()? as usize;
        let data = walker.take(size).ok()?;
        if id != EXTRA_EXTENDED_TIMESTAMP {
            continue;
        }
        // layout: 1 byte of flags, then a 4-byte Unix time per flag bit that is set, in the
        // order mtime, atime, ctime.
        let flags = *data.first()?;
        if flags & EXTENDED_TIMESTAMP_FLAG_MTIME == 0 {
            return None;
        }
        let rest = data.get(1..)?;
        if rest.len() < 4 {
            return None;
        }
        return Some(u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]) as u64);
    }
    None
}

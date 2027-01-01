//! Files only the agent may open. On Unix the mode of each file and folder says so. On Windows a
//! file inherits the access rules of its folder, which `headquarter-agent install` sets on the
//! agent's own folders ([ADR-017]), so nothing is set per file.
//!
//! [ADR-017]: https://github.com/host39/headquarter/blob/main/docs/adr/017-windows-agent.md

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
#[cfg(all(windows, feature = "update"))]
use std::os::windows::fs::OpenOptionsExt;
use std::path::Path;

/// `FILE_FLAG_OPEN_REPARSE_POINT`, which `std` does not name: opens a link itself, not its target.
#[cfg(all(windows, feature = "update"))]
const OPEN_LINK: u32 = 0x0020_0000;

/// Creates `directory` and its parents, on Unix with `mode`.
#[cfg_attr(windows, expect(unused_variables, reason = "Windows has no modes"))]
pub fn create_directory(directory: &Path, mode: u32) -> io::Result<()> {
    let mut builder = DirBuilder::new();
    #[cfg(unix)]
    builder.mode(mode);
    builder.recursive(true).create(directory)
}

/// Sets the mode of a file or folder that may have been created more open. Nothing on Windows.
#[cfg_attr(windows, expect(unused_variables, reason = "Windows has no modes"))]
pub fn restrict(path: &Path, mode: u32) -> io::Result<()> {
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(())
}

/// Opens `path` for writing with `options`, on Unix creating it with `mode`.
#[cfg_attr(windows, expect(unused_variables, reason = "Windows has no modes"))]
pub fn create_file(options: &mut OpenOptions, path: &Path, mode: u32) -> io::Result<File> {
    #[cfg(unix)]
    options.mode(mode);
    options.write(true).open(path)
}

/// Opens a regular file for reading. A link is not followed, and a FIFO or a device is an error
/// and never blocks.
#[cfg(any(feature = "update", feature = "router"))]
pub fn open_regular(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        let flags = rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK;
        options.custom_flags(flags.bits().cast_signed());
    }
    #[cfg(windows)]
    options.custom_flags(OPEN_LINK);
    let file = options.read(true).open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    Ok(file)
}

/// Reads a regular file of at most `limit` bytes; a link, a FIFO, a device or a larger file is
/// an error.
#[cfg(any(feature = "update", feature = "router"))]
pub fn bounded(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    read_bounded(open_regular(path)?, limit)
}

/// Reads at most `limit` bytes from a file already checked to be regular.
#[cfg(any(feature = "update", feature = "router"))]
pub(crate) fn read_bounded(file: File, limit: usize) -> io::Result<Vec<u8>> {
    use std::io::Read as _;

    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(io::Error::other("too large"));
    }
    Ok(bytes)
}

/// Whether no one else controls `directory`: a real folder and, on Unix, owned by this process's
/// user or root and writable by no other. Another local user may have created it first, or put a
/// link or a FIFO at its name. On Windows the folder is inside one only administrators may change.
#[cfg(any(feature = "update", feature = "router"))]
pub fn is_trusted(directory: &Path) -> io::Result<bool> {
    let meta = fs::symlink_metadata(directory)?;
    #[cfg(unix)]
    let own = {
        use std::os::unix::fs::MetadataExt;
        let user = rustix::process::geteuid().as_raw();
        (meta.uid() == user || meta.uid() == 0) && meta.mode() & 0o022 == 0
    };
    #[cfg(windows)]
    let own = true;
    Ok(meta.is_dir() && own)
}

/// Creates `directory` with `mode` if it is missing, and makes sure it is this process's own
/// folder and no one else controls it.
#[cfg(any(feature = "update", feature = "router"))]
pub fn own_directory(directory: &Path, mode: u32) -> io::Result<()> {
    let refused = || {
        io::Error::other(format!(
            "{} is not a private directory of this user",
            directory.display()
        ))
    };
    // An existing link or file at the name makes the creation fail.
    create_directory(directory, mode).map_err(|error| {
        if fs::symlink_metadata(directory).is_ok_and(|meta| !meta.is_dir()) {
            refused()
        } else {
            io::Error::new(error.kind(), format!("{}: {error}", directory.display()))
        }
    })?;
    if !is_trusted(directory)? {
        return Err(refused());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if fs::symlink_metadata(directory)?.uid() != rustix::process::geteuid().as_raw() {
            return Err(refused());
        }
    }
    Ok(())
}

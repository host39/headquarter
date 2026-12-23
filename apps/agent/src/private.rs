//! Files only the agent may open. On Unix the mode of each file and folder says so. On Windows a
//! file inherits the access rules of its folder, which `headquarter-agent install` sets on the
//! agent's own folders ([ADR-016]), so nothing is set per file.
//!
//! [ADR-016]: https://github.com/host39/headquarter/blob/main/docs/adr/016-windows-agent.md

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
#[cfg(feature = "update")]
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

/// Whether no one else controls `directory`: a real folder and, on Unix, owned by this process's
/// user and writable by no other. On OpenWrt the updater's folders are in `/tmp`, where another
/// local user could create them first; on Windows they are inside a folder only administrators
/// may change.
#[cfg(feature = "update")]
pub fn is_private(directory: &Path) -> io::Result<bool> {
    let meta = fs::symlink_metadata(directory)?;
    #[cfg(unix)]
    let own = {
        use std::os::unix::fs::MetadataExt;
        meta.uid() == rustix::process::geteuid().as_raw() && meta.mode() & 0o022 == 0
    };
    #[cfg(windows)]
    let own = true;
    Ok(meta.is_dir() && own)
}

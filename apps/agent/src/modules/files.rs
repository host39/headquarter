//! Log files at the paths both policies list (#36, #51). A pattern such as
//! `/var/log/nginx/*.log` is expanded one component at a time; each match is resolved through
//! its links and kept only when the resolved path still matches the pattern, so a link cannot
//! lead the agent outside the folders the device allows.
//!
//! Files are followed like `tail -F`: by device and inode and the offset read so far. A file that
//! shrank or was replaced (log rotation) is read again from its start; a file that appears after
//! the pattern was shared is read from its start; the files there when a pattern is first shared
//! start at their end. A last line without its newline waits for the next read. Positions live in
//! memory, so after a restart every file starts at its end again.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use headquarter_protocol::limits::{LINE_BYTES, TEXT_BYTES};
use headquarter_protocol::{FieldId, Level, Line, Platform, Policy, Source, logs};

use crate::modules::{Tail, level};
use crate::system::now;

/// Files one pattern may match; further matches are skipped.
const FILES: usize = 64;

/// Bytes read from one file per read, so a burst cannot hold the agent's thread or memory.
const READ_BYTES: u64 = 256 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Position {
    device: u64,
    inode: u64,
    offset: u64,
}

pub struct Files {
    /// Patterns the config allows.
    allowed: BTreeSet<String>,
    /// For each shared pattern, the files seen and where reading continues.
    patterns: BTreeMap<String, BTreeMap<PathBuf, Position>>,
}

impl Files {
    pub fn new(allowed: BTreeSet<String>) -> Self {
        Self {
            allowed,
            patterns: BTreeMap::new(),
        }
    }

    /// Reads the new lines of `pattern`'s files at or above `minimum`.
    fn follow(&mut self, pattern: &str, minimum: Level, lines: &mut Vec<Line>) {
        let found = expand(pattern);
        let first = !self.patterns.contains_key(pattern);
        let positions = self.patterns.entry(pattern.to_owned()).or_default();
        positions.retain(|path, _| found.contains(path));
        for path in found {
            let Ok(metadata) = fs::symlink_metadata(&path) else {
                continue;
            };
            let (device, inode, size) = (metadata.dev(), metadata.ino(), metadata.size());
            let start = match positions.get(&path) {
                Some(known)
                    if known.device == device && known.inode == inode && size >= known.offset =>
                {
                    known.offset
                }
                // Replaced or truncated: rotation.
                Some(_) => 0,
                None if first => size,
                None => 0,
            };
            let offset = if size > start {
                read(&path, pattern, start, minimum, lines).unwrap_or(start)
            } else {
                start
            };
            positions.insert(
                path,
                Position {
                    device,
                    inode,
                    offset,
                },
            );
        }
    }
}

/// The regular files matching `pattern`, resolved, that still match it once resolved.
fn expand(pattern: &str) -> BTreeSet<PathBuf> {
    let mut candidates = vec![PathBuf::from("/")];
    for part in pattern[1..].split('/') {
        let mut next = Vec::new();
        for directory in candidates {
            if part.contains(['*', '?']) {
                let Ok(entries) = fs::read_dir(&directory) else {
                    continue;
                };
                let mut names: Vec<String> = entries
                    .filter_map(Result::ok)
                    .filter_map(|entry| entry.file_name().into_string().ok())
                    .filter(|name| logs::matches(part, name))
                    .collect();
                names.sort();
                next.extend(names.into_iter().map(|name| directory.join(name)));
            } else {
                next.push(directory.join(part));
            }
            if next.len() > FILES {
                break;
            }
        }
        candidates = next;
    }
    candidates
        .into_iter()
        .filter_map(|path| fs::canonicalize(path).ok())
        .filter(|path| {
            path.is_file()
                && path
                    .to_str()
                    .is_some_and(|resolved| logs::matches(pattern, resolved))
        })
        .take(FILES)
        .collect()
}

/// Opens the regular file that `path` names now. Never waits: not for the writer of a named pipe
/// and not for the holder of a lease. A link swapped in since [`expand`] looked is refused, in the
/// last part by the flag and in a folder by asking where the opened file is.
fn open(path: &Path) -> Option<File> {
    let flags = rustix::fs::OFlags::NONBLOCK | rustix::fs::OFlags::NOFOLLOW;
    let file = File::options()
        .read(true)
        .custom_flags(flags.bits().cast_signed())
        .open(path)
        .ok()?;
    (file.metadata().ok()?.is_file() && place(&file)? == path).then_some(file)
}

/// Where the opened file is.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn place(file: &File) -> Option<PathBuf> {
    fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())).ok()
}

#[cfg(target_vendor = "apple")]
fn place(file: &File) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStringExt;
    let path = rustix::fs::getpath(file).ok()?;
    Some(std::ffi::OsString::from_vec(path.into_bytes()).into())
}

/// The path as a line carries it: the hub takes no control characters and at most
/// [`TEXT_BYTES`], and refuses a whole batch for a name outside the pattern. A path that cannot
/// be shortened or cleaned into one that still matches goes by the pattern itself.
fn shown(pattern: &str, path: &str) -> String {
    let mut name: String = path
        .chars()
        .map(|character| {
            if character.is_control() {
                '?'
            } else {
                character
            }
        })
        .collect();
    if name.len() > TEXT_BYTES {
        let start = name.rfind('/').map_or(0, |at| at + 1);
        let head = name.floor_char_boundary(TEXT_BYTES - 64).max(start);
        let tail = name.ceil_char_boundary(name.len() - 48).max(head);
        name = format!("{}…{}", &name[..head], &name[tail..]);
    }
    if name.len() <= TEXT_BYTES && logs::matches(pattern, &name) {
        name
    } else {
        pattern.to_owned()
    }
}

/// Reads the complete lines of `path` from `start`, at most [`READ_BYTES`]; returns the offset
/// after the last line taken. A line longer than [`LINE_BYTES`] without a newline is taken as it
/// is, so one endless line cannot stop the file.
fn read(
    path: &Path,
    pattern: &str,
    start: u64,
    minimum: Level,
    lines: &mut Vec<Line>,
) -> Option<u64> {
    let mut file = open(path)?;
    file.seek(SeekFrom::Start(start)).ok()?;
    let mut bytes = Vec::new();
    file.take(READ_BYTES).read_to_end(&mut bytes).ok()?;
    let mut taken = 0;
    let name = shown(pattern, path.to_str()?);
    let time = now();
    while taken < bytes.len() {
        let rest = &bytes[taken..];
        let (line, used) = match rest.iter().position(|byte| *byte == b'\n') {
            Some(end) => (&rest[..end], end + 1),
            None if rest.len() > LINE_BYTES => (rest, rest.len()),
            None => break,
        };
        taken += used;
        let message = Line::clean(&String::from_utf8_lossy(line));
        if message.is_empty() {
            continue;
        }
        let level = level(&message).unwrap_or(Level::Info);
        if level < minimum {
            continue;
        }
        lines.push(Line {
            time,
            level,
            source: Source::File,
            name: name.clone(),
            path: Some(pattern.to_owned()),
            message,
            extra: BTreeMap::new(),
        });
    }
    Some(start + u64::try_from(taken).ok()?)
}

impl Tail for Files {
    fn fields(&self, _platform: Platform) -> Vec<FieldId> {
        Vec::new()
    }

    fn files(&self) -> bool {
        true
    }

    fn read(&mut self, policy: &Policy, lines: &mut Vec<Line>) {
        self.patterns
            .retain(|pattern, _| policy.paths.contains_key(pattern));
        for (pattern, minimum) in &policy.paths {
            if self.allowed.contains(pattern) {
                self.follow(pattern, *minimum, lines);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use uuid::Uuid;

    use super::*;

    fn directory() -> PathBuf {
        let directory = std::env::temp_dir().join(format!("hq-files-{}", Uuid::now_v7()));
        fs::create_dir_all(&directory).expect("directory");
        fs::canonicalize(directory).expect("resolved")
    }

    fn append(path: &Path, text: &str) {
        fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .expect("open")
            .write_all(text.as_bytes())
            .expect("write");
    }

    fn policy(pattern: &str, minimum: Level) -> Policy {
        Policy {
            paths: BTreeMap::from([(pattern.to_owned(), minimum)]),
            ..Policy::default()
        }
    }

    fn messages(lines: &[Line]) -> Vec<&str> {
        lines.iter().map(|line| line.message.as_str()).collect()
    }

    #[test]
    fn follows_files_through_rotation() {
        let root = directory();
        let pattern = format!("{}/*.log", root.display());
        let web = root.join("web.log");
        append(&web, "before sharing\n");
        let mut files = Files::new(BTreeSet::from([pattern.clone()]));
        let shared = policy(&pattern, Level::Info);
        let mut lines = Vec::new();
        files.read(&shared, &mut lines);
        assert!(lines.is_empty(), "existing files start at their end");

        append(&web, "GET / 200\nDEBUG cache miss\nERROR upstream\npartial");
        append(&root.join("new.log"), "new file\n");
        fs::write(root.join("other.txt"), "not a log\n").expect("write");
        files.read(&shared, &mut lines);
        assert_eq!(
            messages(&lines),
            ["new file", "GET / 200", "ERROR upstream"]
        );
        assert_eq!(lines[2].level, Level::Error);
        assert_eq!(lines[1].name, web.to_str().expect("path"));
        assert_eq!(lines[1].path.as_deref(), Some(pattern.as_str()));

        lines.clear();
        append(&web, " line\n");
        files.read(&shared, &mut lines);
        assert_eq!(messages(&lines), ["partial line"]);

        // Rotation: the file is replaced by a new, shorter one.
        lines.clear();
        fs::rename(&web, root.join("web.log.1")).expect("rotate");
        append(&web, "after rotation\n");
        files.read(&shared, &mut lines);
        assert_eq!(messages(&lines), ["after rotation"]);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn opens_neither_pipes_nor_links_swapped_in() {
        let root = directory();
        let pipe = root.join("pipe.log");
        let made = std::process::Command::new("mkfifo").arg(&pipe).status();
        assert!(made.expect("mkfifo").success());
        assert!(open(&pipe).is_none());
        append(&root.join("real.log"), "");
        std::os::unix::fs::symlink(root.join("real.log"), root.join("link.log")).expect("link");
        assert!(open(&root.join("link.log")).is_none());
        std::os::unix::fs::symlink(&root, root.join("folder")).expect("link");
        assert!(open(&root.join("folder/real.log")).is_none());
        assert!(open(&root.join("real.log")).is_some());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn a_name_the_hub_would_refuse_is_shown_so_that_it_still_matches() {
        let long = format!("/var/log/app/{}.log", "é".repeat(200));
        for path in [long.as_str(), "/var/log/app/a\nb.log"] {
            let name = shown("/var/log/app/*.log", path);
            assert!(name.len() <= TEXT_BYTES && !name.chars().any(char::is_control));
            assert!(logs::matches("/var/log/app/*.log", &name), "{name}");
        }
        let pattern = "/var/log/app/*error*.log";
        let cut = format!(
            "/var/log/app/{}error{}.log",
            "a".repeat(200),
            "b".repeat(100)
        );
        assert_eq!(shown(pattern, &cut), pattern);
    }

    #[test]
    fn reads_only_allowed_patterns_and_never_through_links_outside() {
        let root = directory();
        let outside = directory();
        fs::create_dir_all(root.join("app")).expect("directory");
        append(&outside.join("secret.log"), "");
        std::os::unix::fs::symlink(outside.join("secret.log"), root.join("app/link.log"))
            .expect("link");
        let pattern = format!("{}/app/*.log", root.display());
        let found = expand(&pattern);
        assert!(found.is_empty(), "{found:?}");

        let mut files = Files::new(BTreeSet::new());
        append(&root.join("app/real.log"), "");
        let mut lines = Vec::new();
        files.read(&policy(&pattern, Level::Debug), &mut lines);
        append(&root.join("app/real.log"), "hello\n");
        files.read(&policy(&pattern, Level::Debug), &mut lines);
        assert!(lines.is_empty(), "the config does not allow the pattern");
        let _ = fs::remove_dir_all(root);
        let _ = fs::remove_dir_all(outside);
    }
}

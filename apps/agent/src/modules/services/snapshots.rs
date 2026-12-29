//! A root-owned directory registers each opted-in UID. Each user can write only their own
//! snapshot, and the agent gets group read access to that snapshot.

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::time::{Duration, SystemTime};

use rustix::fs::{AtFlags, Dir, Mode, OFlags, fstat, open, openat, renameat, unlinkat};
use rustix::process::geteuid;

use crate::modules::services::{Service, health_check, query};

const DIRECTORY: &str = "var/lib/headquarter-agent-user-services";
const FILE: &str = "services.tsv";
const EXPORTER: &str = "headquarter-agent-user-services";
const MAX_USERS: usize = 32;
const MAX_SERVICES: usize = 64;
const MAX_BYTES: usize = 64 * 1024;
const FRESH: Duration = Duration::from_secs(5 * 60);
const OPEN_DIR: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

pub(super) struct Snapshot {
    pub complete: bool,
    pub services: Vec<Service>,
}

fn base(root: &Path, access: OFlags) -> rustix::io::Result<OwnedFd> {
    let fd = open(root.join(DIRECTORY), OPEN_DIR | access, Mode::empty())?;
    let info = fstat(&fd)?;
    if info.st_uid != 0 || info.st_mode & 0o022 != 0 {
        return Err(rustix::io::Errno::PERM);
    }
    Ok(fd)
}

fn directory(base: &OwnedFd, uid: u32) -> rustix::io::Result<OwnedFd> {
    let fd = openat(
        base,
        uid.to_string(),
        OPEN_DIR | OFlags::PATH,
        Mode::empty(),
    )?;
    let info = fstat(&fd)?;
    if info.st_uid != uid || info.st_mode & 0o022 != 0 {
        return Err(rustix::io::Errno::PERM);
    }
    Ok(fd)
}

/// Read the published file through a directory descriptor. Refuse symlinks, special files, and
/// files owned by a different user, and check the same open file for age and size.
fn read(dir: &OwnedFd, uid: u32) -> Option<Snapshot> {
    let flags =
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY;
    let file = File::from(openat(dir, FILE, flags, Mode::empty()).ok()?);
    let info = file.metadata().ok()?;
    if !info.is_file()
        || info.uid() != uid
        || info.mode() & 0o027 != 0
        || info.nlink() != 1
        || info.len() > MAX_BYTES as u64
        || SystemTime::now()
            .duration_since(info.modified().ok()?)
            .ok()?
            > FRESH
    {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() > MAX_BYTES {
        return None;
    }
    parse(&bytes)
}

/// A coverage header, one service per line, and a final marker. A truncated prefix
/// cannot prove coverage. Manager identity comes only from the registered directory.
fn parse(bytes: &[u8]) -> Option<Snapshot> {
    let payload = bytes.strip_suffix(b"\nend\n")?;
    let mut lines = std::str::from_utf8(payload).ok()?.lines();
    let complete = match lines.next()? {
        "complete" => true,
        "partial" => false,
        _ => return None,
    };
    let mut services = Vec::<Service>::new();
    for line in lines {
        let (name, rest) = line.split_once('\t')?;
        let (state, restarts) = rest.split_once('\t')?;
        let service = Service {
            name: name.to_owned(),
            state: state.to_owned(),
            restarts: restarts.parse().ok()?,
        };
        if services.len() == MAX_SERVICES
            || !service.valid()
            || !reportable(&service)
            || services.iter().any(|known| known.name == name)
        {
            return None;
        }
        services.push(service);
    }
    Some(Snapshot { complete, services })
}

fn reportable(service: &Service) -> bool {
    service.name != EXPORTER && !health_check(&service.name)
}

pub(super) fn read_users(root: &Path) -> Vec<(String, Option<Snapshot>)> {
    let base = match base(root, OFlags::RDONLY) {
        Ok(base) => base,
        Err(rustix::io::Errno::NOENT) => return Vec::new(),
        Err(_) => return vec![("users".to_owned(), None)],
    };
    let Ok(entries) = Dir::read_from(&base) else {
        return vec![("users".to_owned(), None)];
    };
    let mut users = Vec::new();
    for entry in entries {
        let Ok(entry) = entry else {
            users.push(("users".to_owned(), None));
            break;
        };
        let uid = entry.file_name().to_str().ok().and_then(|name| {
            let uid = name.parse::<u32>().ok()?;
            (uid != 0 && uid.to_string() == name).then_some(uid)
        });
        let Some(uid) = uid else { continue };
        if users.len() == MAX_USERS {
            users.push(("users".to_owned(), None));
            break;
        }
        let snapshot = directory(&base, uid).ok().and_then(|dir| read(&dir, uid));
        users.push((format!("user:{uid}"), snapshot));
    }
    users
}

/// Run in the opt-in user's own manager. Installation creates the per-UID destination.
pub fn refresh_user() -> Result<usize, String> {
    let uid = geteuid().as_raw();
    if uid == 0 {
        return Err("Run user-services as the opted-in user".to_owned());
    }
    let dir = base(Path::new("/"), OFlags::PATH)
        .and_then(|base| directory(&base, uid))
        .map_err(|error| {
            format!("User service export directory for UID {uid} is unavailable: {error}")
        })?;
    let mut services = query(true)?;
    services.retain(reportable);
    let complete = services.len() <= MAX_SERVICES;
    services.truncate(MAX_SERVICES);
    let mut text = String::from(if complete { "complete\n" } else { "partial\n" });
    for service in &services {
        text.push_str(&service.name);
        text.push('\t');
        text.push_str(&service.state);
        text.push('\t');
        text.push_str(&service.restarts.to_string());
        text.push('\n');
    }
    text.push_str("end\n");
    publish(&dir, text.as_bytes())
        .map_err(|error| format!("Could not publish user service status: {error}"))?;
    Ok(services.len())
}

fn publish(dir: &OwnedFd, bytes: &[u8]) -> std::io::Result<()> {
    let name = format!("services.{}.new", std::process::id());
    let flags = OFlags::WRONLY | OFlags::CLOEXEC | OFlags::CREATE | OFlags::EXCL;
    let mut file = File::from(openat(dir, &name, flags, Mode::RUSR | Mode::WUSR)?);
    let result = (|| {
        file.write_all(bytes)?;
        file.set_permissions(std::fs::Permissions::from_mode(0o640))?;
        renameat(dir, &name, dir, FILE)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = unlinkat(dir, &name, AtFlags::empty());
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;

    #[test]
    fn reads_only_a_fresh_bounded_snapshot_of_the_expected_owner() {
        let path = std::env::temp_dir().join(format!("hq-services-{}", uuid::Uuid::now_v7()));
        fs::create_dir(&path).unwrap();
        let dir = open(&path, OPEN_DIR, Mode::empty()).unwrap();
        let uid = geteuid().as_raw();
        let valid = b"complete\nweb\tfailed\t0\nend\n";
        let file = path.join(FILE);
        publish(&dir, valid).unwrap();
        assert_eq!(read(&dir, uid).unwrap().services[0].name, "web");
        assert!(read(&dir, uid + 1).is_none());
        let written = File::options().write(true).open(&file).unwrap();
        let now = SystemTime::now();
        written
            .set_modified(now - FRESH - Duration::from_secs(1))
            .unwrap();
        assert!(read(&dir, uid).is_none());
        written.set_modified(now + FRESH).unwrap();
        assert!(read(&dir, uid).is_none());

        fs::rename(&file, path.join("original")).unwrap();
        symlink("original", &file).unwrap();
        assert!(read(&dir, uid).is_none());
        publish(&dir, &vec![b'x'; MAX_BYTES + 1]).unwrap();
        assert_eq!(fs::read(path.join("original")).unwrap(), valid);
        assert!(read(&dir, uid).is_none());
        publish(&dir, b"complete\nweb\tfailed\t0\tsystem\nend\n").unwrap();
        assert!(read(&dir, uid).is_none());
        publish(&dir, b"complete\n../web\tfailed\t0\nend\n").unwrap();
        assert!(read(&dir, uid).is_none());
        publish(&dir, b"complete\nend\n").unwrap();
        assert!(read(&dir, uid).unwrap().services.is_empty());
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn limits_rows_and_rejects_duplicate_names() {
        assert!(parse(b"complete\nweb\tfailed\t0\nweb\tactive\t2\nend\n").is_none());
        let mut text = "partial\n".to_owned();
        for i in 0..MAX_SERVICES {
            text.push_str(&format!("web-{i}\tfailed\t0\n"));
        }
        let snapshot = parse(format!("{text}end\n").as_bytes()).unwrap();
        assert!(!snapshot.complete);
        assert_eq!(snapshot.services.len(), MAX_SERVICES);
        text.push_str("another\tfailed\t0\nend\n");
        assert!(parse(text.as_bytes()).is_none());
    }

    #[test]
    fn requires_a_single_terminated_final_marker() {
        assert!(parse(b"complete\n").is_none());
        assert!(parse(b"complete\nweb\tfailed\t0\n").is_none());
        assert!(parse(b"complete\nweb\tfailed\t0\nend").is_none());
        assert!(parse(b"complete\nend\nend\n").is_none());
    }
}

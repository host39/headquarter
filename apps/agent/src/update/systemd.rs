//! Linux update health. A status notification is independent of service startup, so the
//! agent can start offline. Only the unit's main process may report an authenticated poll.

use std::env;
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::{SocketAddr, UnixDatagram};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::update::{HealthCheck, Install};
use crate::{VERSION, process};

fn status(version: &str, pid: u32, invocation: &str) -> String {
    format!("Authenticated hub poll by {version} (pid {pid}, invocation {invocation})")
}

fn valid_invocation(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()) && id.bytes().any(|b| b != b'0')
}

/// Called only after the hub answered an authenticated poll with Active.
pub(super) fn notify() -> io::Result<()> {
    let Some(socket) = env::var_os("NOTIFY_SOCKET") else {
        return Ok(());
    };
    let invocation = env::var("INVOCATION_ID")
        .ok()
        .filter(|id| valid_invocation(id))
        .ok_or_else(|| io::Error::other("missing systemd invocation ID"))?;
    send(&socket, std::process::id(), &invocation)
}

fn send(socket: &OsStr, pid: u32, invocation: &str) -> io::Result<()> {
    let address = match socket.as_bytes().strip_prefix(b"@") {
        Some(name) => SocketAddr::from_abstract_name(name)?,
        None => SocketAddr::from_pathname(socket)?,
    };
    let datagram = UnixDatagram::unbound()?;
    datagram.set_nonblocking(true)?;
    let message = format!("STATUS={}", status(VERSION, pid, invocation));
    datagram.send_to_addr(message.as_bytes(), &address)?;
    Ok(())
}

pub(super) fn show() -> Result<String, String> {
    process::run(
        "systemctl",
        &[
            "--system",
            "show",
            "--no-pager",
            "--full",
            "--all",
            "--property=ActiveState,SubState,MainPID,InvocationID,NotifyAccess,StatusText",
            "headquarter-agent.service",
        ],
        Duration::from_secs(3),
    )
}

#[derive(PartialEq, Eq)]
struct Running<'a> {
    invocation: &'a str,
    pid: u32,
    main_only: bool,
    status: &'a str,
}

fn running(output: &str) -> Option<Running<'_>> {
    let field = |key: &str| {
        let mut values = output.lines().filter_map(|line| line.strip_prefix(key));
        let value = values.next()?;
        values.next().is_none().then_some(value)
    };
    let invocation = field("InvocationID=")?;
    let pid = field("MainPID=")?.parse().ok()?;
    if pid == 0
        || !valid_invocation(invocation)
        || field("ActiveState=")? != "active"
        || field("SubState=")? != "running"
    {
        return None;
    }
    Some(Running {
        invocation,
        pid,
        main_only: field("NotifyAccess=") == Some("main"),
        status: field("StatusText=").unwrap_or_default(),
    })
}

fn same_file(binary: &Path, executable: &Path) -> bool {
    let (Ok(installed), Ok(running)) = (fs::metadata(binary), fs::metadata(executable)) else {
        return false;
    };
    installed.is_file() && installed.dev() == running.dev() && installed.ino() == running.ino()
}

/// Capture the old invocation before replacing anything. A Debian postinst reloads the
/// packaged unit and restarts it. Tarball updates replace just the binary.
pub(super) fn watch(
    install: &Install,
    read: impl Fn() -> Result<String, String> + 'static,
    executable: impl Fn(u32) -> PathBuf + 'static,
) -> Result<HealthCheck, String> {
    const UNAVAILABLE: &str = "cannot verify the running headquarter-agent.service with systemd";
    let binary = match install {
        Install::Deb { .. } => PathBuf::from("/usr/bin/headquarter-agent"),
        Install::File { binary } => binary.clone(),
        _ => return Ok(HealthCheck::Marker),
    };
    let output = read().map_err(|_| UNAVAILABLE)?;
    let before = running(&output).ok_or(UNAVAILABLE)?;
    if matches!(install, Install::File { .. }) && !before.main_only {
        return Err(
            "refresh the packaged headquarter-agent.service with NotifyAccess=main and run \
             systemctl daemon-reload before updating"
                .to_owned(),
        );
    }
    let previous = before.invocation.to_owned();
    Ok(HealthCheck::Service(Box::new(move |version| {
        let Ok(output) = read() else {
            return false;
        };
        let Some(unit) = running(&output) else {
            return false;
        };
        // Recheck the manager after /proc so a restart during the lookup cannot combine
        // a previous invocation's status with the next process's executable.
        unit.main_only
            && unit.invocation != previous
            && unit.status == status(version, unit.pid, unit.invocation)
            && same_file(&binary, &executable(unit.pid))
            && read().is_ok_and(|second| running(&second) == Some(unit))
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::cell::RefCell;

    use uuid::Uuid;

    const OLD: &str = "11111111111111111111111111111111";
    const NEW: &str = "22222222222222222222222222222222";

    fn unit(invocation: &str, pid: u32, text: &str) -> String {
        format!(
            "ActiveState=active\nSubState=running\nMainPID={pid}\nInvocationID={invocation}\n\
             NotifyAccess=main\nStatusText={text}\n"
        )
    }

    #[test]
    fn sends_only_status_to_the_manager() {
        let name = format!("hq-notify-{}", Uuid::now_v7());
        let addr = SocketAddr::from_abstract_name(name.as_bytes()).expect("address");
        let socket = UnixDatagram::bind_addr(&addr).expect("receiver");
        socket.set_nonblocking(true).expect("nonblocking");
        send(OsStr::new(&format!("@{name}")), 42, NEW).expect("send");
        let mut bytes = [0; 256];
        let count = socket.recv(&mut bytes).expect("notification");
        assert_eq!(
            &bytes[..count],
            format!("STATUS={}", status(VERSION, 42, NEW)).as_bytes()
        );
    }

    #[test]
    fn accepts_only_a_stable_new_main_process_with_its_own_poll() {
        let directory = env::temp_dir().join(format!("hq-health-{}", Uuid::now_v7()));
        fs::create_dir(&directory).expect("directory");
        let binary = directory.join("agent");
        fs::write(&binary, b"installed").expect("installed");
        fs::hard_link(&binary, directory.join("42")).expect("same file");
        fs::write(directory.join("43"), b"other program").expect("other");
        let install = Install::File { binary };
        let old = unit(OLD, 41, "");
        let new = unit(NEW, 42, &status("0.1.0", 42, NEW));
        let confirmed = |after: String, recheck: String| {
            let replies = RefCell::new([old.clone(), after, recheck].into_iter());
            let root = directory.clone();
            let check = watch(
                &install,
                move || {
                    replies
                        .borrow_mut()
                        .next()
                        .ok_or_else(|| "no unit".to_owned())
                },
                move |pid| root.join(pid.to_string()),
            )
            .expect("preflight");
            let HealthCheck::Service(check) = check else {
                panic!("systemd required")
            };
            check("0.1.0")
        };
        assert!(confirmed(new.clone(), new.clone()));
        assert!(!confirmed(new.clone(), old.clone()));
        for invalid in [
            unit(OLD, 42, &status("0.1.0", 42, OLD)),
            unit(NEW, 42, &status("0.1.0", 42, OLD)),
            unit(NEW, 42, &status("0.1.0", 41, NEW)),
            unit(NEW, 42, &status("0.1.01", 42, NEW)),
            unit(NEW, 43, &status("0.1.0", 43, NEW)),
            unit(NEW, 42, ""),
            new.replace("NotifyAccess=main", "NotifyAccess=all"),
            new.replace("SubState=running", "SubState=dead"),
            new.replace("ActiveState=active", "ActiveState=inactive"),
            format!("{new}MainPID=42\n"),
            String::new(),
        ] {
            assert!(!confirmed(invalid.clone(), invalid));
        }
        fs::remove_dir_all(directory).expect("cleanup");
    }

    #[test]
    fn a_debian_package_can_refresh_the_unit_and_openwrt_uses_its_marker() {
        let deb = Install::Deb {
            arch: "amd64".to_owned(),
        };
        let old = || Ok(unit(OLD, 41, "").replace("NotifyAccess=main", "NotifyAccess=none"));
        let check = watch(&deb, old, |_| unreachable!()).expect("package refreshes unit");
        let HealthCheck::Service(check) = check else {
            panic!("systemd required")
        };
        assert!(!check("0.1.0"));
        let apk = Install::Apk {
            arch: "x86_64".to_owned(),
        };
        assert!(matches!(
            watch(&apk, || unreachable!(), |_| unreachable!()),
            Ok(HealthCheck::Marker)
        ));
    }
}

//! The status of the ZTNET network component (`net.tailnet`, #105): when ZTNET installs the agent
//! beside the official Tailscale daemon (ADR-006), the agent reports whether the device is on the
//! private network.
//!
//! Read from the daemon's LocalAPI on its Unix socket with one `GET /localapi/v0/status?peers=false`,
//! which any local user may send. `peers=false` keeps the rest of the network out of the answer, so
//! no other device is ever read. Nothing is written, no process is started, and the node key never
//! leaves the daemon: the status answer holds only the public key, which is not kept.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use headquarter_protocol::{FieldId, Platform, Value};
use serde::Deserialize;

use crate::http::read_response;
use crate::modules::Collector;
use crate::system::clean;

/// Where the daemon listens: `/var/run/tailscale/tailscaled.sock` on Linux and OpenWrt
/// (`tailscale.com/paths`), and `/run` for systems where `/var/run` is not a link to it.
const SOCKETS: &[&str] = &[
    "var/run/tailscale/tailscaled.sock",
    "run/tailscale/tailscaled.sock",
];

/// Where the daemon is installed by the official packages and OpenWrt's `tailscale` package.
const DAEMONS: &[&str] = &["usr/sbin/tailscaled", "usr/bin/tailscaled"];

/// The status request: the Host the LocalAPI accepts, no Origin or Referer.
const REQUEST: &str = "GET /localapi/v0/status?peers=false HTTP/1.1\r\nHost: local-tailscaled.sock\r\nAccept: application/json\r\nConnection: close\r\n\r\n";

/// A hung daemon cannot hold the agent's thread longer than this.
const TIMEOUT: Duration = Duration::from_secs(5);

/// Largest answer read. Without peers the status is a few KiB.
const ANSWER_BYTES: usize = 256 * 1024;

/// Health warnings kept, in the daemon's order.
const WARNINGS: usize = 4;

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Status {
    #[serde(default)]
    version: String,
    #[serde(default)]
    backend_state: String,
    #[serde(rename = "Self")]
    node: Option<Node>,
    exit_node_status: Option<Exit>,
    #[serde(default)]
    health: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Node {
    #[serde(rename = "DNSName", default)]
    dns_name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Exit {
    #[serde(default)]
    online: bool,
    #[serde(rename = "TailscaleIPs", default)]
    tailscale_ips: Vec<String>,
}

pub struct Tailnet {
    root: PathBuf,
    /// The last read failed, so the next failure is not logged again.
    failing: bool,
}

impl Tailnet {
    /// Reads under `root`, normally `/`.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            failing: false,
        }
    }

    /// The first socket that exists, else the default one.
    fn socket(&self) -> PathBuf {
        SOCKETS
            .iter()
            .map(|socket| self.root.join(socket))
            .find(|path| path.exists())
            .unwrap_or_else(|| self.root.join(SOCKETS[0]))
    }

    /// Whether the daemon is on this machine: its socket or its binary exists. The daemon may
    /// start after the agent, so an installed daemon without a socket yet still counts.
    fn installed(&self) -> bool {
        SOCKETS
            .iter()
            .chain(DAEMONS)
            .any(|path| self.root.join(path).exists())
    }

    fn read(&self) -> Result<BTreeMap<String, String>, String> {
        let socket = self.socket();
        let status = status(&socket).map_err(|error| format!("{}: {error}", socket.display()))?;
        row(status).ok_or_else(|| format!("{}: no state in the answer", socket.display()))
    }
}

/// The daemon's status answer.
fn status(socket: &Path) -> io::Result<Status> {
    let mut stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    stream.write_all(REQUEST.as_bytes())?;
    stream.flush()?;
    let response = read_response(&mut BufReader::new(stream), ANSWER_BYTES)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "no answer"))?;
    if response.status != 200 {
        return Err(io::Error::other(format!("status {}", response.status)));
    }
    serde_json::from_slice(&response.body)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

/// The status as one record: `state` always, the other columns when the daemon has them.
fn row(status: Status) -> Option<BTreeMap<String, String>> {
    let mut row = BTreeMap::from([("state".to_owned(), clean(&status.backend_state)?)]);
    let version = status.version.split('-').next().unwrap_or_default();
    let name = status
        .node
        .map(|node| node.dns_name.trim_end_matches('.').to_owned())
        .unwrap_or_default();
    let (exit, exit_state) = match status.exit_node_status {
        Some(exit) => (
            exit.tailscale_ips
                .first()
                .map(|ip| ip.split('/').next().unwrap_or_default().to_owned())
                .unwrap_or_default(),
            (if exit.online { "Online" } else { "Offline" }).to_owned(),
        ),
        None => (String::new(), String::new()),
    };
    let health = status
        .health
        .unwrap_or_default()
        .iter()
        .take(WARNINGS)
        .map(|warning| warning.replace(char::is_control, " "))
        .collect::<Vec<_>>()
        .join("; ");
    let cells = [
        ("name", name),
        ("version", version.to_owned()),
        ("exit", exit),
        ("exit_state", exit_state),
        ("health", health),
    ];
    for (column, cell) in cells {
        if let Some(cell) = clean(&cell) {
            row.insert(column.to_owned(), cell);
        }
    }
    Some(row)
}

impl Collector for Tailnet {
    fn fields(&self, _platform: Platform) -> Vec<FieldId> {
        vec![FieldId::Tailnet]
    }

    fn unavailable(&self, _platform: Platform) -> Vec<FieldId> {
        if self.installed() {
            Vec::new()
        } else {
            vec![FieldId::Tailnet]
        }
    }

    fn collect(&mut self, wanted: &BTreeSet<FieldId>, values: &mut BTreeMap<FieldId, Value>) {
        if !wanted.contains(&FieldId::Tailnet) || !self.installed() {
            return;
        }
        match self.read() {
            Ok(row) => {
                self.failing = false;
                values.insert(FieldId::Tailnet, Value::Records(vec![row]));
            }
            Err(error) => {
                if !self.failing {
                    tracing::warn!(error = %error, "agent.tailnet.unreadable");
                }
                self.failing = true;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::BufRead;
    use std::os::unix::net::UnixListener;
    use std::sync::{Arc, Mutex};
    use std::thread;

    use uuid::Uuid;

    use super::*;

    /// A fake daemon on `socket` that answers every request with `body` and records the request
    /// head it saw.
    fn fake(socket: &Path, body: &'static str) -> Arc<Mutex<Vec<String>>> {
        fs::create_dir_all(socket.parent().expect("parent")).expect("directory");
        let listener = UnixListener::bind(socket).expect("bind");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let heads = seen.clone();
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let mut reader = BufReader::new(stream.try_clone().expect("clone"));
                let mut head = Vec::new();
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).expect("line");
                    if line.trim().is_empty() {
                        break;
                    }
                    head.push(line.trim().to_owned());
                }
                heads.lock().expect("lock").extend(head);
                // Chunked, as Go's server answers a body over its buffer.
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(reply.as_bytes());
            }
        });
        seen
    }

    fn root() -> PathBuf {
        let root = std::env::temp_dir().join(format!("hq-tailnet-{}", Uuid::now_v7()));
        fs::create_dir_all(&root).expect("root");
        root
    }

    fn collect(tailnet: &mut Tailnet) -> Option<Value> {
        let mut values = BTreeMap::new();
        tailnet.collect(&BTreeSet::from([FieldId::Tailnet]), &mut values);
        values.remove(&FieldId::Tailnet)
    }

    fn record(cells: &[(&str, &str)]) -> BTreeMap<String, String> {
        cells
            .iter()
            .map(|(column, cell)| ((*column).to_owned(), (*cell).to_owned()))
            .collect()
    }

    const RUNNING: &str = r#"{
        "Version": "1.106.7-tcadacfb-g1234",
        "TUN": true,
        "BackendState": "Running",
        "TailscaleIPs": ["100.101.102.103", "fd7a:115c:a1e0::1"],
        "Self": {"ID": "n1", "PublicKey": "nodekey:abc", "HostName": "lab", "DNSName": "lab.example.ts.net.", "Online": true},
        "ExitNodeStatus": {"ID": "n2", "Online": false, "TailscaleIPs": ["100.64.0.9/32", "fd7a:115c:a1e0::9/128"]},
        "Health": ["Tailscale could not connect\nto the relay", "second", "third", "fourth", "fifth"],
        "CurrentTailnet": {"Name": "someone@example.com", "MagicDNSSuffix": "example.ts.net"}
    }"#;

    #[test]
    fn reports_the_daemon_status_without_peers_or_the_tailnet_name() {
        let root = root();
        let seen = fake(&root.join(SOCKETS[0]), RUNNING);
        let mut tailnet = Tailnet::new(&root);
        assert!(tailnet.unavailable(Platform::Linux).is_empty());
        let health = "Tailscale could not connect to the relay; second; third; fourth";
        assert_eq!(
            collect(&mut tailnet),
            Some(Value::Records(vec![record(&[
                ("state", "Running"),
                ("name", "lab.example.ts.net"),
                ("version", "1.106.7"),
                ("exit", "100.64.0.9"),
                ("exit_state", "Offline"),
                ("health", health),
            ])]))
        );
        let heads = seen.lock().expect("lock").clone();
        assert_eq!(heads[0], "GET /localapi/v0/status?peers=false HTTP/1.1");
        assert!(heads.contains(&"Host: local-tailscaled.sock".to_owned()));
        assert!(!heads.iter().any(|line| line.starts_with("Origin")));
        fs::remove_dir_all(root).expect("cleanup");
    }

    #[test]
    fn a_logged_out_daemon_reports_only_its_state() {
        let root = root();
        fake(
            &root.join(SOCKETS[1]),
            r#"{"Version": "1.106.7", "BackendState": "NeedsLogin", "Self": null, "Health": null}"#,
        );
        let mut tailnet = Tailnet::new(&root);
        assert_eq!(
            collect(&mut tailnet),
            Some(Value::Records(vec![record(&[
                ("state", "NeedsLogin"),
                ("version", "1.106.7"),
            ])]))
        );
        fs::remove_dir_all(root).expect("cleanup");
    }

    #[test]
    fn a_machine_without_the_daemon_has_no_source() {
        let root = root();
        let mut tailnet = Tailnet::new(&root);
        assert_eq!(
            tailnet.unavailable(Platform::OpenWrt),
            vec![FieldId::Tailnet]
        );
        assert_eq!(collect(&mut tailnet), None);
        fs::remove_dir_all(root).expect("cleanup");
    }

    #[test]
    fn an_installed_daemon_that_does_not_answer_leaves_the_value_out() {
        let root = root();
        fs::create_dir_all(root.join("usr/sbin")).expect("directory");
        fs::write(root.join(DAEMONS[0]), "").expect("daemon");
        let mut tailnet = Tailnet::new(&root);
        assert!(tailnet.unavailable(Platform::Linux).is_empty());
        assert_eq!(collect(&mut tailnet), None);
        assert!(tailnet.failing);
        fs::remove_dir_all(root).expect("cleanup");
    }
}

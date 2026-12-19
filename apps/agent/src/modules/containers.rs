//! Containers of Docker and Podman (#37): name, image, state, restart count, and the app the
//! container serves. Read through the Docker Engine API, which Podman also serves, over a Unix
//! socket or a loopback TCP port, preferably a read-only socket proxy rather than the engine's
//! own socket (see the agent README, "Containers").
//!
//! Only `GET` requests are sent: `/version` once per endpoint to tell Docker from Podman,
//! `/containers/json?all=1` for the list and `/containers/{id}/json` for each restart count.
//! Nothing else of an answer is kept: an inspect answer also holds the container's environment,
//! which is parsed past and never stored or sent.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufReader, Read, Write};
use std::net::TcpStream;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use headquarter_protocol::limits::VALUE_ITEMS;
use headquarter_protocol::{FieldId, Platform, Value};
use serde::Deserialize;

use crate::config::Endpoint;
use crate::http::read_response;
use crate::modules::Collector;
use crate::system::clean;

/// Sockets looked for under the root when the config names no endpoint: Docker's, then rootful
/// Podman's (`podman.socket`).
const SOCKETS: &[&str] = &["run/docker.sock", "run/podman/podman.sock"];

/// A slow or hung engine cannot hold the agent's thread longer than this per request.
const TIMEOUT: Duration = Duration::from_secs(5);

/// Largest answer read: the list of up to [`VALUE_ITEMS`] containers, or one inspect answer.
const ANSWER_BYTES: usize = 4 * 1024 * 1024;

/// The label an owner sets on a container to name the app it serves.
const APP_LABEL: &str = "headquarter.app";

/// The OCI label host39 images carry with their repository.
const SOURCE_LABEL: &str = "org.opencontainers.image.source";
const HOST39: &str = "github.com/host39/";

impl Endpoint {
    fn connect(&self) -> io::Result<Box<dyn Stream>> {
        match self {
            Self::Unix(path) => {
                let stream = UnixStream::connect(path)?;
                stream.set_read_timeout(Some(TIMEOUT))?;
                stream.set_write_timeout(Some(TIMEOUT))?;
                Ok(Box::new(stream))
            }
            Self::Tcp(address) => {
                let stream = TcpStream::connect_timeout(address, TIMEOUT)?;
                stream.set_read_timeout(Some(TIMEOUT))?;
                stream.set_write_timeout(Some(TIMEOUT))?;
                Ok(Box::new(stream))
            }
        }
    }

    /// The body of a `200` answer to `GET path`, on a connection of its own.
    fn get(&self, path: &str) -> io::Result<Vec<u8>> {
        let mut stream = self.connect()?;
        write!(
            stream,
            "GET {path} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
        )?;
        stream.flush()?;
        let response = read_response(&mut BufReader::new(stream), ANSWER_BYTES)?
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "no answer"))?;
        if response.status != 200 {
            return Err(io::Error::other(format!("status {}", response.status)));
        }
        Ok(response.body)
    }

    fn get_json<T: for<'de> Deserialize<'de>>(&self, path: &str) -> io::Result<T> {
        serde_json::from_slice(&self.get(path)?)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    }
}

trait Stream: Read + Write {}
impl<T: Read + Write> Stream for T {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Engine {
    Docker,
    Podman,
}

impl Engine {
    const fn name(self) -> &'static str {
        match self {
            Self::Docker => "docker",
            Self::Podman => "podman",
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Version {
    #[serde(default)]
    components: Vec<Component>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Component {
    name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Listed {
    id: String,
    #[serde(default)]
    names: Vec<String>,
    #[serde(default)]
    image: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    labels: Option<BTreeMap<String, String>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Inspected {
    restart_count: u64,
}

pub struct Containers {
    /// Each endpoint with its engine once known.
    endpoints: Vec<(Endpoint, Option<Engine>)>,
    /// The last collection failed, so the next failure is not logged again.
    failing: bool,
}

impl Containers {
    /// Reads from `configured` endpoints, or when the config names none, from the default
    /// sockets that exist under `root` (normally `/`).
    pub fn new(root: &Path, configured: Option<&[Endpoint]>) -> Self {
        let endpoints = match configured {
            Some(endpoints) => endpoints.to_vec(),
            None => SOCKETS
                .iter()
                .map(|socket| root.join(socket))
                .filter(|path| path.exists())
                .map(Endpoint::Unix)
                .collect(),
        };
        Self {
            endpoints: endpoints
                .into_iter()
                .map(|endpoint| (endpoint, None))
                .collect(),
            failing: false,
        }
    }

    /// One row per container of every endpoint, sorted by engine and name; an error when any
    /// endpoint cannot be read, so a partial list never stands in for the whole.
    fn read(&mut self) -> Result<Vec<BTreeMap<String, String>>, String> {
        let mut rows = Vec::new();
        for (endpoint, engine) in &mut self.endpoints {
            let found = match *engine {
                Some(found) => found,
                None => {
                    let version: Version = endpoint
                        .get_json("/version")
                        .map_err(|error| format!("{endpoint}: {error}"))?;
                    let podman = version
                        .components
                        .iter()
                        .any(|component| component.name.to_ascii_lowercase().contains("podman"));
                    *engine.insert(if podman {
                        Engine::Podman
                    } else {
                        Engine::Docker
                    })
                }
            };
            let listed: Vec<Listed> = endpoint
                .get_json("/containers/json?all=1")
                .map_err(|error| format!("{endpoint}: {error}"))?;
            rows.extend(
                listed
                    .into_iter()
                    .take(VALUE_ITEMS)
                    .map(|container| row(endpoint, found, container)),
            );
        }
        rows.sort_by(|a, b| (&a["engine"], a.get("name")).cmp(&(&b["engine"], b.get("name"))));
        rows.truncate(VALUE_ITEMS);
        Ok(rows)
    }
}

/// A container as a record; a cell that is not valid message text is left out.
fn row(endpoint: &Endpoint, engine: Engine, container: Listed) -> BTreeMap<String, String> {
    let mut row = BTreeMap::from([("engine".to_owned(), engine.name().to_owned())]);
    let name = container
        .names
        .first()
        .map(|name| name.trim_start_matches('/'));
    let labels = container.labels.unwrap_or_default();
    let cells = [
        ("name", name.and_then(clean)),
        ("image", clean(&container.image)),
        ("state", clean(&container.state)),
        ("restarts", restarts(endpoint, &container.id)),
        ("app", app(&labels)),
    ];
    for (column, cell) in cells {
        if let Some(cell) = cell {
            row.insert(column.to_owned(), cell);
        }
    }
    row
}

/// The restart count from the container's inspect answer; left out when the container went away
/// between the list and the inspect, or its id is not an id.
fn restarts(endpoint: &Endpoint, id: &str) -> Option<String> {
    if id.is_empty() || !id.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
        return None;
    }
    let inspected: Inspected = endpoint.get_json(&format!("/containers/{id}/json")).ok()?;
    Some(inspected.restart_count.to_string())
}

/// The app the container serves: the owner's `headquarter.app` label, else the host39
/// repository its image is built from.
fn app(labels: &BTreeMap<String, String>) -> Option<String> {
    if let Some(app) = labels.get(APP_LABEL).and_then(|app| clean(app)) {
        return Some(app);
    }
    let source = labels.get(SOURCE_LABEL)?;
    let (_, rest) = source.split_once(HOST39)?;
    let repository = rest.split(['/', '#', '?']).next()?;
    clean(repository.trim_end_matches(".git"))
}

impl Collector for Containers {
    fn fields(&self, _platform: Platform) -> Vec<FieldId> {
        vec![FieldId::Containers]
    }

    fn unavailable(&self, _platform: Platform) -> Vec<FieldId> {
        if self.endpoints.is_empty() {
            vec![FieldId::Containers]
        } else {
            Vec::new()
        }
    }

    fn collect(&mut self, wanted: &BTreeSet<FieldId>, values: &mut BTreeMap<FieldId, Value>) {
        if !wanted.contains(&FieldId::Containers) || self.endpoints.is_empty() {
            return;
        }
        match self.read() {
            Ok(rows) => {
                self.failing = false;
                values.insert(FieldId::Containers, Value::Records(rows));
            }
            Err(error) => {
                if !self.failing {
                    tracing::warn!(error = %error, "agent.containers.unreadable");
                }
                self.failing = true;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use std::thread;

    use headquarter_protocol::FieldId;
    use uuid::Uuid;

    use super::*;

    /// A fake engine on a Unix socket under `root`: answers each request path from `answers`,
    /// 404 otherwise, and records the request lines it saw.
    struct Fake {
        requests: Arc<Mutex<Vec<String>>>,
    }

    impl Fake {
        fn start(socket: &Path, answers: Vec<(&'static str, String)>) -> Self {
            fs::create_dir_all(socket.parent().expect("parent")).expect("directory");
            let listener = UnixListener::bind(socket).expect("bind");
            let requests = Arc::new(Mutex::new(Vec::new()));
            let seen = requests.clone();
            thread::spawn(move || {
                for stream in listener.incoming() {
                    let Ok(mut stream) = stream else { return };
                    let mut reader = BufReader::new(stream.try_clone().expect("clone"));
                    let mut line = String::new();
                    std::io::BufRead::read_line(&mut reader, &mut line).expect("request");
                    loop {
                        let mut header = String::new();
                        std::io::BufRead::read_line(&mut reader, &mut header).expect("header");
                        if header.trim().is_empty() {
                            break;
                        }
                    }
                    let path = line
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or_default()
                        .to_owned();
                    seen.lock().expect("lock").push(line.trim().to_owned());
                    let answer = answers
                        .iter()
                        .find(|(answered, _)| *answered == path)
                        .map(|(_, body)| body.clone());
                    let reply = match answer {
                        Some(body) => format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        ),
                        None => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_owned(),
                    };
                    let _ = stream.write_all(reply.as_bytes());
                }
            });
            Self { requests }
        }

        fn requests(&self) -> Vec<String> {
            self.requests.lock().expect("lock").clone()
        }
    }

    fn root() -> PathBuf {
        let root = std::env::temp_dir().join(format!("hq-containers-{}", Uuid::now_v7()));
        fs::create_dir_all(&root).expect("root");
        root
    }

    fn collect(containers: &mut Containers) -> Option<Value> {
        let mut values = BTreeMap::new();
        containers.collect(&BTreeSet::from([FieldId::Containers]), &mut values);
        values.remove(&FieldId::Containers)
    }

    fn record(cells: &[(&str, &str)]) -> BTreeMap<String, String> {
        cells
            .iter()
            .map(|(column, cell)| ((*column).to_owned(), (*cell).to_owned()))
            .collect()
    }

    const DOCKER_VERSION: &str = r#"{"Platform":{"Name":"Docker Engine - Community"},"Components":[{"Name":"Engine","Version":"29.1.3"}],"Version":"29.1.3"}"#;

    #[test]
    fn reports_docker_containers_with_restarts_and_apps() {
        let root = root();
        let list = r#"[
            {"Id":"aaa111","Names":["/web"],"Image":"ghcr.io/host39/taskies:0.3","State":"running",
             "Status":"Up 3 hours","Labels":{"org.opencontainers.image.source":"https://github.com/host39/taskies"}},
            {"Id":"bbb222","Names":["/db"],"Image":"postgres:18","State":"exited",
             "Labels":{"headquarter.app":"Wiki","com.example.secret":"x"}},
            {"Id":"ccc333","Names":["/gone"],"Image":"busybox","State":"restarting","Labels":null}
        ]"#;
        let fake = Fake::start(
            &root.join("run/docker.sock"),
            vec![
                ("/version", DOCKER_VERSION.to_owned()),
                ("/containers/json?all=1", list.to_owned()),
                (
                    "/containers/aaa111/json",
                    r#"{"RestartCount":0,"Config":{"Env":["PASSWORD=hunter2"]}}"#.to_owned(),
                ),
                (
                    "/containers/bbb222/json",
                    r#"{"RestartCount":4}"#.to_owned(),
                ),
            ],
        );
        let mut containers = Containers::new(&root, None);
        assert!(containers.unavailable(Platform::Linux).is_empty());
        let expected = Value::Records(vec![
            record(&[
                ("engine", "docker"),
                ("name", "db"),
                ("image", "postgres:18"),
                ("state", "exited"),
                ("restarts", "4"),
                ("app", "Wiki"),
            ]),
            // Removed between the list and the inspect: no restart count, the rest stays.
            record(&[
                ("engine", "docker"),
                ("name", "gone"),
                ("image", "busybox"),
                ("state", "restarting"),
            ]),
            record(&[
                ("engine", "docker"),
                ("name", "web"),
                ("image", "ghcr.io/host39/taskies:0.3"),
                ("state", "running"),
                ("restarts", "0"),
                ("app", "taskies"),
            ]),
        ]);
        let value = collect(&mut containers).expect("containers");
        assert_eq!(value, expected);
        assert!(value.check(FieldId::Containers).is_ok());

        // The engine is asked once, and only GET is ever sent.
        assert_eq!(collect(&mut containers), Some(expected));
        let requests = fake.requests();
        assert_eq!(
            requests
                .iter()
                .filter(|line| line.contains("/version"))
                .count(),
            1
        );
        assert!(requests.iter().all(|line| line.starts_with("GET ")));
        fs::remove_dir_all(&root).expect("cleanup");
    }

    #[test]
    fn tells_podman_apart_and_reports_no_containers_as_an_empty_list() {
        let root = root();
        let _fake = Fake::start(
            &root.join("run/podman/podman.sock"),
            vec![
                (
                    "/version",
                    r#"{"Components":[{"Name":"Podman Engine","Version":"5.7.0"}]}"#.to_owned(),
                ),
                ("/containers/json?all=1", "[]".to_owned()),
            ],
        );
        let mut containers = Containers::new(&root, None);
        assert_eq!(collect(&mut containers), Some(Value::Records(Vec::new())));
        assert_eq!(containers.endpoints[0].1, Some(Engine::Podman));
        fs::remove_dir_all(&root).expect("cleanup");
    }

    #[test]
    fn a_machine_without_a_runtime_reports_nothing() {
        let root = root();
        let mut containers = Containers::new(&root, None);
        assert_eq!(
            containers.unavailable(Platform::Linux),
            vec![FieldId::Containers]
        );
        assert_eq!(collect(&mut containers), None);
        // A configured empty list turns the default sockets off too.
        let mut none = Containers::new(&root, Some(&[]));
        assert_eq!(none.unavailable(Platform::Linux), vec![FieldId::Containers]);
        assert_eq!(collect(&mut none), None);
        fs::remove_dir_all(&root).expect("cleanup");
    }

    #[test]
    fn an_unreachable_endpoint_leaves_the_value_out() {
        let root = root();
        let missing = Endpoint::Unix(root.join("proxy.sock"));
        let mut containers = Containers::new(&root, Some(&[missing]));
        assert!(containers.unavailable(Platform::Linux).is_empty());
        assert_eq!(collect(&mut containers), None);
        fs::remove_dir_all(&root).expect("cleanup");
    }

    #[test]
    fn parses_endpoints() {
        assert_eq!(
            Endpoint::parse("/run/headquarter-agent/docker.sock"),
            Ok(Endpoint::Unix(PathBuf::from(
                "/run/headquarter-agent/docker.sock"
            )))
        );
        assert_eq!(
            Endpoint::parse("127.0.0.1:2375"),
            Ok(Endpoint::Tcp("127.0.0.1:2375".parse().expect("address")))
        );
        assert!(Endpoint::parse("[::1]:2375").is_ok());
        for refused in [
            "192.168.1.5:2375",
            "docker.sock",
            "tcp://127.0.0.1:2375",
            "",
        ] {
            assert!(Endpoint::parse(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn finds_the_app_of_a_container() {
        let labels = |pairs: &[(&str, &str)]| -> BTreeMap<String, String> {
            pairs
                .iter()
                .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                .collect()
        };
        assert_eq!(
            app(&labels(&[(
                SOURCE_LABEL,
                "https://github.com/host39/copilot.git"
            )])),
            Some("copilot".to_owned())
        );
        assert_eq!(
            app(&labels(&[
                (SOURCE_LABEL, "https://github.com/host39/copilot"),
                (APP_LABEL, "Chat"),
            ])),
            Some("Chat".to_owned())
        );
        assert_eq!(
            app(&labels(&[(SOURCE_LABEL, "https://github.com/other/app")])),
            None
        );
        assert_eq!(app(&labels(&[(APP_LABEL, " ")])), None);
    }
}

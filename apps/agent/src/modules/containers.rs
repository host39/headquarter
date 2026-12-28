//! Containers of Docker and Podman (#37): name, image, state, health, restart count, and the app
//! the container serves. Read through the Docker Engine API, which Podman also serves, over a Unix
//! socket or a loopback TCP port, preferably a read-only socket proxy rather than the engine's
//! own socket (see the agent README, "Containers").
//!
//! Only `GET` requests are sent: `/version` once per endpoint to tell Docker from Podman, then the
//! list. Docker's (`/containers/json?all=1`) has no restart counts, so each comes from
//! `/containers/{id}/json`. Podman's comes from its own API ([`PODMAN_LIST`]), which has the
//! restart counts and the health that its Docker-compatible list leaves out.
//! Nothing else of an answer is kept: an inspect answer also holds the container's environment,
//! which is parsed past and never stored or sent.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufReader, Read, Write};
use std::net::TcpStream;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

#[cfg(feature = "logs")]
use headquarter_protocol::limits::LOG_LINES;
use headquarter_protocol::limits::VALUE_ITEMS;
use headquarter_protocol::{FieldId, Platform, Value};
#[cfg(feature = "logs")]
use headquarter_protocol::{Level, Line, Policy, Source};
use serde::Deserialize;

use crate::config::Endpoint;
use crate::http::read_response;
use crate::modules::Collector;
#[cfg(feature = "logs")]
use crate::modules::{Tail, level};
use crate::system::clean;
#[cfg(feature = "logs")]
use crate::system::now;

/// Sockets looked for under the root when the config names no endpoint: Docker's, then rootful
/// Podman's (`podman.socket`).
const SOCKETS: &[&str] = &["run/docker.sock", "run/podman/podman.sock"];

/// A slow or hung engine cannot hold the agent's thread longer than this per request.
const TIMEOUT: Duration = Duration::from_secs(5);

/// Largest answer read: the list of up to [`VALUE_ITEMS`] containers, or one inspect answer.
const ANSWER_BYTES: usize = 4 * 1024 * 1024;

/// Docker's list of all containers, which Podman answers too, without health.
const LIST: &str = "/containers/json?all=1";

/// Podman's own list. Podman refuses only versions below its oldest supported one (4.0.0).
const PODMAN_LIST: &str = "/v5.0.0/libpod/containers/json?all=1";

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

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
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
    /// Docker: a text such as `Up 3 hours (healthy)`. Podman's own list: the health alone.
    #[serde(default)]
    status: String,
    /// Only in Podman's own list.
    restarts: Option<u64>,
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
                None => *engine.insert(detect(endpoint)?),
            };
            let list = match found {
                Engine::Docker => LIST,
                Engine::Podman => PODMAN_LIST,
            };
            let listed: Vec<Listed> = endpoint
                .get_json(list)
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

/// Whether the endpoint is Docker or Podman, from its `/version` answer.
fn detect(endpoint: &Endpoint) -> Result<Engine, String> {
    let version: Version = endpoint
        .get_json("/version")
        .map_err(|error| format!("{endpoint}: {error}"))?;
    let podman = version
        .components
        .iter()
        .any(|component| component.name.to_ascii_lowercase().contains("podman"));
    Ok(if podman {
        Engine::Podman
    } else {
        Engine::Docker
    })
}

/// A container as a record; a cell that is not valid message text is left out.
fn row(endpoint: &Endpoint, engine: Engine, container: Listed) -> BTreeMap<String, String> {
    let mut row = BTreeMap::from([("engine".to_owned(), engine.name().to_owned())]);
    let name = container
        .names
        .first()
        .map(|name| name.trim_start_matches('/'));
    let labels = container.labels.unwrap_or_default();
    let (state, health, restarts) = match engine {
        Engine::Docker => (
            container.state.as_str(),
            health(&container.status),
            restarts(endpoint, &container.id),
        ),
        Engine::Podman => (
            // Podman's names for what Docker calls created and exited.
            match container.state.as_str() {
                "configured" | "initialized" => "created",
                "stopped" => "exited",
                state => state,
            },
            check(&container.status),
            container.restarts.map(|count| count.to_string()),
        ),
    };
    let cells = [
        ("name", name.and_then(clean)),
        ("image", clean(&container.image)),
        ("state", clean(state)),
        ("health", health.map(str::to_owned)),
        ("restarts", restarts),
        ("app", app(&labels)),
    ];
    for (column, cell) in cells {
        if let Some(cell) = cell {
            row.insert(column.to_owned(), cell);
        }
    }
    row
}

/// The result of the container's health check from Docker's status text, which the list holds and
/// the container proxy passes; `None` for a container without one or that does not run.
fn health(status: &str) -> Option<&'static str> {
    let (_, result) = status.strip_suffix(')')?.rsplit_once('(')?;
    check(result)
}

/// The result of a health check as either engine names it.
fn check(result: &str) -> Option<&'static str> {
    match result {
        "healthy" => Some("healthy"),
        "unhealthy" => Some("unhealthy"),
        "health: starting" | "starting" => Some("starting"),
        _ => None,
    }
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

/// The logs of running containers (`logs.docker`, `logs.podman`, #36) through
/// `GET /containers/{id}/logs` with timestamps, from the second each engine's logs were shared or
/// after the newest line sent. Lines carry the container's name and, as `app`, the app it serves
/// (#99). A line's level is the one it names (`ERROR`, `warn`), otherwise `info` from standard
/// output and `warning` from standard error.
#[cfg(feature = "logs")]
pub struct ContainerLogs {
    endpoints: Vec<(Endpoint, Option<Engine>)>,
    /// For each engine whose logs are shared, the Unix second sharing began.
    shared: BTreeMap<&'static str, u64>,
    /// For each container id, how far its log was read.
    newest: BTreeMap<String, Newest>,
    /// Reads that had to leave older lines out.
    skipped: u64,
    failing: bool,
}

/// The time of the newest line read in nanoseconds, and how many lines carried it: Podman gives
/// times in whole seconds, so more lines of the same second can follow.
#[cfg(feature = "logs")]
#[derive(Clone, Copy)]
struct Newest {
    nanos: u128,
    lines: usize,
}

#[cfg(feature = "logs")]
impl ContainerLogs {
    /// The engines of `configured` endpoints, or of the default sockets under `root`, asked once
    /// at start whether they are Docker or Podman.
    pub fn new(root: &Path, configured: Option<&[Endpoint]>) -> Self {
        let endpoints = Containers::new(root, configured)
            .endpoints
            .into_iter()
            .map(|(endpoint, _)| {
                let engine = detect(&endpoint).ok();
                (endpoint, engine)
            })
            .collect();
        Self::with(endpoints)
    }

    fn with(endpoints: Vec<(Endpoint, Option<Engine>)>) -> Self {
        Self {
            endpoints,
            shared: BTreeMap::new(),
            newest: BTreeMap::new(),
            skipped: 0,
            failing: false,
        }
    }

    /// Reads the new lines of every running container of the shared engines. An endpoint that
    /// does not answer holds no other one back; the first error is returned at the end.
    fn follow(&mut self, policy: &Policy, lines: &mut Vec<Line>) -> Result<(), String> {
        let mut known = BTreeSet::new();
        let mut result = Ok(());
        for index in 0..self.endpoints.len() {
            if let Err(error) = self.follow_endpoint(index, policy, lines, &mut known) {
                result = result.and(Err(error));
            }
        }
        // While an endpoint does not answer, its containers are not known to be gone.
        if result.is_ok() {
            self.newest.retain(|id, _| known.contains(id));
        }
        result
    }

    /// Reads one endpoint and adds the ids of its containers, stopped ones too, to `known`.
    fn follow_endpoint(
        &mut self,
        index: usize,
        policy: &Policy,
        lines: &mut Vec<Line>,
        known: &mut BTreeSet<String>,
    ) -> Result<(), String> {
        let (endpoint, engine) = &mut self.endpoints[index];
        let found = match *engine {
            Some(found) => found,
            None => *engine.insert(detect(endpoint)?),
        };
        let field = field(found);
        let Some(since) = self.shared.get(found.name()).copied() else {
            return Ok(());
        };
        let minimum = policy.level(field);
        let listed: Vec<Listed> = endpoint
            .get_json(LIST)
            .map_err(|error| format!("{endpoint}: {error}"))?;
        known.extend(listed.iter().map(|container| container.id.clone()));
        let running = listed
            .into_iter()
            .filter(|container| !matches!(container.state.as_str(), "created" | "exited" | "dead"));
        for container in running.take(VALUE_ITEMS) {
            if container.id.is_empty()
                || !container
                    .id
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric())
            {
                continue;
            }
            let after = self.newest.get(&container.id).copied();
            let from = after.map_or(since, |newest| {
                u64::try_from(newest.nanos / 1_000_000_000).unwrap_or(since)
            });
            // Fewer lines when the answer is too long, so large ones cannot hold back
            // everything after them. A container that stopped between the list and this
            // request is skipped.
            let Some((body, asked)) = [LOG_LINES, LOG_LINES / 8, LOG_LINES / 64, 1]
                    .into_iter()
                    .find_map(|tail| {
                        let path = format!(
                            "/containers/{}/logs?stdout=1&stderr=1&timestamps=1&since={from}&tail={tail}",
                            container.id
                        );
                        endpoint.get(&path).ok().map(|body| (body, tail))
                    })
                else {
                    continue;
                };
            let name = container
                .names
                .first()
                .map(|name| name.trim_start_matches('/'))
                .and_then(clean)
                .unwrap_or_else(|| container.id.chars().take(12).collect());
            let app = app(&container.labels.unwrap_or_default());
            let mut newest = after;
            // Lines of the newest second or instant that the last read already took.
            let mut read = 0;
            let frames = frames(&body);
            // As many as were asked for since the last read: older ones were cut off.
            let cut = asked < LOG_LINES || (after.is_some() && frames.len() >= asked);
            for (stderr, text) in frames {
                let Some((stamp, message)) = text.split_once(' ') else {
                    continue;
                };
                let Some(nanos) = timestamp(stamp) else {
                    continue;
                };
                if let Some(after) = after {
                    if nanos < after.nanos {
                        continue;
                    }
                    if nanos == after.nanos && read < after.lines {
                        read += 1;
                        continue;
                    }
                }
                newest = match newest {
                    Some(newest) if nanos < newest.nanos => Some(newest),
                    Some(newest) if nanos == newest.nanos => Some(Newest {
                        nanos,
                        lines: newest.lines + 1,
                    }),
                    _ => Some(Newest { nanos, lines: 1 }),
                };
                let message = Line::clean(message);
                if message.is_empty() {
                    continue;
                }
                let level =
                    level(&message).unwrap_or(if stderr { Level::Warning } else { Level::Info });
                if level < minimum {
                    continue;
                }
                let mut extra = BTreeMap::new();
                if let Some(app) = &app {
                    extra.insert("app".to_owned(), app.clone());
                }
                lines.push(Line {
                    time: u64::try_from(nanos / 1_000_000).unwrap_or(u64::MAX),
                    level,
                    source: match found {
                        Engine::Docker => Source::Docker,
                        Engine::Podman => Source::Podman,
                    },
                    name: name.clone(),
                    path: None,
                    message,
                    extra,
                });
            }
            if cut {
                self.skipped += 1;
            }
            if let Some(newest) = newest {
                self.newest.insert(container.id, newest);
            }
        }
        Ok(())
    }
}

#[cfg(feature = "logs")]
const fn field(engine: Engine) -> FieldId {
    match engine {
        Engine::Docker => FieldId::DockerLogs,
        Engine::Podman => FieldId::PodmanLogs,
    }
}

/// The lines of a logs answer with whether each came from standard error. Without a terminal
/// the engine frames its output: one byte for the stream, three zero bytes, a big-endian length.
#[cfg(feature = "logs")]
fn frames(body: &[u8]) -> Vec<(bool, String)> {
    let framed = body.len() >= 8 && body[0] <= 2 && body[1..4] == [0, 0, 0];
    let mut chunks: Vec<(bool, &[u8])> = Vec::new();
    if framed {
        let mut rest = body;
        while rest.len() >= 8 {
            let length = u32::from_be_bytes([rest[4], rest[5], rest[6], rest[7]]) as usize;
            let end = (8 + length).min(rest.len());
            chunks.push((rest[0] == 2, &rest[8..end]));
            rest = &rest[end..];
        }
    } else {
        chunks.push((false, body));
    }
    chunks
        .into_iter()
        .flat_map(|(stderr, bytes)| {
            String::from_utf8_lossy(bytes)
                .lines()
                .map(|line| (stderr, line.to_owned()))
                .collect::<Vec<_>>()
        })
        .collect()
}

/// An RFC 3339 time such as `2026-12-19T12:00:00.123456789Z` in nanoseconds since 1970.
#[cfg(feature = "logs")]
fn timestamp(text: &str) -> Option<u128> {
    let number = |range: std::ops::Range<usize>| -> Option<i64> {
        let part = text.get(range)?;
        part.bytes()
            .all(|byte| byte.is_ascii_digit())
            .then(|| part.parse().ok())?
    };
    let (year, month, day) = (number(0..4)?, number(5..7)?, number(8..10)?);
    let (hour, minute, second) = (number(11..13)?, number(14..16)?, number(17..19)?);
    if text.get(4..5) != Some("-") || text.get(10..11) != Some("T") || !(1..=12).contains(&month) {
        return None;
    }
    let mut rest = text.get(19..)?;
    let mut nanos: i64 = 0;
    if let Some(fraction) = rest.strip_prefix('.') {
        let digits = fraction.bytes().take_while(u8::is_ascii_digit).count();
        let padded = format!("{:0<9}", fraction.get(..digits.min(9))?);
        nanos = padded.parse().ok()?;
        rest = &fraction[digits..];
    }
    let offset = match rest {
        "Z" | "z" => 0,
        zone => {
            let sign = match zone.get(..1)? {
                "+" => 1,
                "-" => -1,
                _ => return None,
            };
            let hours: i64 = zone.get(1..3)?.parse().ok()?;
            let minutes: i64 = zone.get(4..6)?.parse().ok()?;
            sign * (hours * 3600 + minutes * 60)
        }
    };
    // Days from the civil date (Howard Hinnant's algorithm).
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let of_era = year - era * 400;
    let of_year = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let of_cycle = of_era * 365 + of_era / 4 - of_era / 100 + of_year;
    let days = era * 146_097 + of_cycle - 719_468;
    let seconds = days * 86_400 + hour * 3600 + minute * 60 + second - offset;
    u128::try_from(i128::from(seconds) * 1_000_000_000 + i128::from(nanos)).ok()
}

#[cfg(feature = "logs")]
impl Tail for ContainerLogs {
    fn fields(&self, _platform: Platform) -> Vec<FieldId> {
        vec![FieldId::DockerLogs, FieldId::PodmanLogs]
    }

    /// An engine no endpoint serves; both while an endpoint did not answer at start.
    fn unavailable(&self, _platform: Platform) -> Vec<FieldId> {
        let known: Option<BTreeSet<Engine>> =
            self.endpoints.iter().map(|(_, engine)| *engine).collect();
        let Some(known) = known.filter(|_| !self.endpoints.is_empty()) else {
            return if self.endpoints.is_empty() {
                vec![FieldId::DockerLogs, FieldId::PodmanLogs]
            } else {
                Vec::new()
            };
        };
        [Engine::Docker, Engine::Podman]
            .into_iter()
            .filter(|engine| !known.contains(engine))
            .map(field)
            .collect()
    }

    fn skipped(&mut self) -> u64 {
        std::mem::take(&mut self.skipped)
    }

    fn read(&mut self, policy: &Policy, lines: &mut Vec<Line>) {
        let start = now() / 1000;
        for engine in [Engine::Docker, Engine::Podman] {
            if policy.fields.contains(&field(engine)) {
                self.shared.entry(engine.name()).or_insert(start);
            } else {
                self.shared.remove(engine.name());
            }
        }
        if self.shared.is_empty() || self.endpoints.is_empty() {
            self.newest.clear();
            return;
        }
        match self.follow(policy, lines) {
            Ok(()) => self.failing = false,
            Err(error) => {
                if !self.failing {
                    tracing::warn!(error = %error, "agent.logs.containers-unreadable");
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

    /// A fake engine on a Unix socket under `root`: answers each request path from `answers` (an
    /// answer without a query also answers that path with any query), 404 otherwise, and records the request lines it saw.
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
                        .find(|(answered, _)| {
                            path == *answered || path.starts_with(&format!("{answered}?"))
                        })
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
             "Status":"Up 3 hours (unhealthy)","Labels":{"org.opencontainers.image.source":"https://github.com/host39/taskies"}},
            {"Id":"bbb222","Names":["/db"],"Image":"postgres:18","State":"exited",
             "Status":"Exited (137) 2 minutes ago","Labels":{"headquarter.app":"Wiki","com.example.secret":"x"}},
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
                ("health", "unhealthy"),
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
                (PODMAN_LIST, "[]".to_owned()),
            ],
        );
        let mut containers = Containers::new(&root, None);
        assert_eq!(collect(&mut containers), Some(Value::Records(Vec::new())));
        assert_eq!(containers.endpoints[0].1, Some(Engine::Podman));
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// Two Podman endpoints, rootful and rootless, answering as Podman 5.4.2 does.
    #[test]
    fn reads_health_and_restarts_of_rootful_and_rootless_podman_from_its_own_list() {
        const VERSION: &str =
            r#"{"Components":[{"Name":"Podman Engine","Version":"5.4.2"},{"Name":"Conmon"}]}"#;
        let root = root();
        let (rootful, rootless) = (root.join("0/podman.sock"), root.join("1500/podman.sock"));
        let fake = Fake::start(
            &rootful,
            vec![
                ("/version", VERSION.to_owned()),
                (
                    PODMAN_LIST,
                    r#"[{"Id":"aaa111","Names":["proxy"],"Image":"docker.io/library/nginx:1",
                         "State":"running","Status":"unhealthy","Restarts":2,
                         "Labels":{"PODMAN_SYSTEMD_UNIT":"proxy.service"}},
                        {"Id":"bbb222","Names":["old"],"Image":"docker.io/library/nginx:1",
                         "State":"stopped","Status":"","Restarts":0,"Labels":null}]"#
                        .to_owned(),
                ),
            ],
        );
        let _user = Fake::start(
            &rootless,
            vec![
                ("/version", VERSION.to_owned()),
                (
                    PODMAN_LIST,
                    r#"[{"Id":"ccc333","Names":["wiki"],"Image":"docker.io/library/wiki:1",
                         "State":"running","Status":"healthy","Restarts":0,
                         "Labels":{"headquarter.app":"wiki"}}]"#
                        .to_owned(),
                ),
            ],
        );
        let endpoints = [Endpoint::Unix(rootful), Endpoint::Unix(rootless)];
        let value = collect(&mut Containers::new(&root, Some(&endpoints))).expect("containers");
        assert!(value.check(FieldId::Containers).is_ok());
        assert_eq!(
            value,
            Value::Records(vec![
                record(&[
                    ("engine", "podman"),
                    ("name", "old"),
                    ("image", "docker.io/library/nginx:1"),
                    ("state", "exited"),
                    ("restarts", "0"),
                ]),
                record(&[
                    ("engine", "podman"),
                    ("name", "proxy"),
                    ("image", "docker.io/library/nginx:1"),
                    ("state", "running"),
                    ("health", "unhealthy"),
                    ("restarts", "2"),
                ]),
                record(&[
                    ("engine", "podman"),
                    ("name", "wiki"),
                    ("image", "docker.io/library/wiki:1"),
                    ("state", "running"),
                    ("health", "healthy"),
                    ("restarts", "0"),
                    ("app", "wiki"),
                ]),
            ])
        );
        // Nothing is inspected: the proxy refuses that request.
        assert_eq!(fake.requests().len(), 2);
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
    fn reads_the_health_check_from_the_status() {
        assert_eq!(health("Up 5 minutes (healthy)"), Some("healthy"));
        assert_eq!(health("Up 2 seconds (health: starting)"), Some("starting"));
        for without in ["Up 5 minutes", "Up 5 minutes (Paused)", "Exited (0)", ""] {
            assert_eq!(health(without), None, "{without}");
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

    #[cfg(feature = "logs")]
    fn frame(stream: u8, text: &str) -> String {
        let length = u8::try_from(text.len()).expect("short");
        assert!(length < 0x80);
        format!(
            "{}\0\0\0\0\0\0{}{text}",
            char::from(stream),
            char::from(length)
        )
    }

    #[cfg(feature = "logs")]
    #[test]
    fn reads_container_logs_after_the_newest_line() {
        let root = root();
        let list = r#"[{"Id":"aaa111","Names":["/web"],"Labels":{"headquarter.app":"Wiki"}}]"#;
        let body = [
            frame(1, "2026-12-19T12:00:00.5Z GET / 200\n"),
            frame(2, "2026-12-19T12:00:01Z slow upstream\n"),
            frame(1, "2026-12-19T12:00:02.25Z DEBUG cache\n"),
        ]
        .concat();
        let fake = Fake::start(
            &root.join("run/docker.sock"),
            vec![
                ("/version", DOCKER_VERSION.to_owned()),
                ("/containers/json", list.to_owned()),
                ("/containers/aaa111/logs", body),
            ],
        );
        let mut logs = ContainerLogs::new(&root, None);
        assert_eq!(logs.unavailable(Platform::Linux), [FieldId::PodmanLogs]);
        let policy = Policy {
            fields: [FieldId::DockerLogs].into(),
            ..Policy::default()
        };
        let mut lines = Vec::new();
        logs.read(&policy, &mut lines);
        let found: Vec<(&str, Level, u64)> = lines
            .iter()
            .map(|line| (line.message.as_str(), line.level, line.time))
            .collect();
        assert_eq!(
            found,
            [
                ("GET / 200", Level::Info, 1_797_681_600_500),
                ("slow upstream", Level::Warning, 1_797_681_601_000),
            ]
        );
        assert_eq!(
            (lines[0].name.as_str(), lines[0].source),
            ("web", Source::Docker)
        );
        assert_eq!(lines[0].extra["app"], "Wiki");
        // The same answer again: everything is at or before the newest line sent.
        lines.clear();
        logs.read(&policy, &mut lines);
        assert!(lines.is_empty(), "{lines:?}");
        let requests = fake.requests();
        let last = requests.last().expect("request");
        assert!(last.contains("since=1797681602&"), "{last}");
        // Off: nothing is asked.
        let count = fake.requests().len();
        logs.read(&Policy::default(), &mut lines);
        assert_eq!(fake.requests().len(), count);
        fs::remove_dir_all(&root).expect("cleanup");
    }

    #[cfg(feature = "logs")]
    #[test]
    fn later_lines_of_the_same_second_are_new_and_a_dead_endpoint_holds_none_back() {
        let root = root();
        let answers = |body: String| {
            vec![
                (
                    "/version",
                    r#"{"Components":[{"Name":"Podman Engine"}]}"#.to_owned(),
                ),
                (
                    "/containers/json",
                    r#"[{"Id":"aaa111","Names":["/web"],"State":"running"},
                        {"Id":"bbb222","Names":["/done"],"State":"exited"}]"#
                        .to_owned(),
                ),
                ("/containers/aaa111/logs", body),
            ]
        };
        let line = |text: &str| frame(1, &format!("2026-12-19T12:00:01Z {text}\n"));
        let (first, second) = (root.join("first.sock"), root.join("second.sock"));
        let _first = Fake::start(&first, answers([line("same"), line("same")].concat()));
        let later = Fake::start(
            &second,
            answers([line("same"), line("same"), line("same"), line("new")].concat()),
        );
        let dead = (Endpoint::Unix(root.join("dead.sock")), Some(Engine::Podman));
        let mut logs =
            ContainerLogs::with(vec![dead, (Endpoint::Unix(first), Some(Engine::Podman))]);
        let policy = Policy {
            fields: [FieldId::PodmanLogs].into(),
            ..Policy::default()
        };
        let read = |logs: &mut ContainerLogs| -> Vec<String> {
            let mut lines = Vec::new();
            logs.read(&policy, &mut lines);
            lines.into_iter().map(|line| line.message).collect()
        };
        assert_eq!(read(&mut logs), ["same", "same"]);
        assert!(logs.failing);
        // The next read of the same container, with two more lines of that second.
        logs.endpoints[1].0 = Endpoint::Unix(second);
        assert_eq!(read(&mut logs), ["same", "new"]);
        assert!(read(&mut logs).is_empty());
        assert!(later.requests().iter().all(|line| !line.contains("bbb222")));
        fs::remove_dir_all(&root).expect("cleanup");
    }

    #[cfg(feature = "logs")]
    #[test]
    fn parses_engine_times_and_unframed_output() {
        assert_eq!(timestamp("1970-01-01T00:00:01Z"), Some(1_000_000_000));
        assert_eq!(
            timestamp("2026-12-19T12:00:00.123456789Z"),
            Some(1_797_681_600_123_456_789)
        );
        assert_eq!(
            timestamp("2026-12-19T13:30:00.1+01:30"),
            Some(1_797_681_600_100_000_000)
        );
        assert_eq!(timestamp("yesterday"), None);
        assert_eq!(
            frames(b"2026-12-19T12:00:00Z a\n2026-12-19T12:00:01Z b\n"),
            [
                (false, "2026-12-19T12:00:00Z a".to_owned()),
                (false, "2026-12-19T12:00:01Z b".to_owned()),
            ]
        );
    }
}

//! The hub's log store on VictoriaLogs ([ADR-011]): the core's [`LogStore`] over VictoriaLogs'
//! HTTP API, plain HTTP with a password on a compose network of the hub and the log store.
//!
//! - Lines go to `/insert/jsonline` with `device` and `source` as stream fields, so every device
//!   and source is its own stream; `name`, `level`, `path` and the extra fields are plain fields.
//! - Reads use LogsQL at `/select/logsql/query`. Every value from a person or a device is quoted,
//!   so it cannot change the query.
//! - Deletions are VictoriaLogs tasks (`/delete/run_task`, `/delete/active_tasks`), which need the
//!   service's `-delete.enable` flag.
//! - The storage size is the sum of `vl_data_size_bytes` on `/metrics`; a device's part of it is
//!   the sum of its streams' blocks (`block_stats`).
//!
//! [ADR-011]: https://github.com/host39/headquarter/blob/main/docs/adr/011-metric-and-log-storage.md

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use bytes::Bytes;
use headquarter_core::{
    APP_FIELD, DomainError, DomainResult, LogCounts, LogFilter, LogKey, LogQuery, LogSelector,
    LogStore, LogTarget, StoredLine, parse_rfc3339,
};
use headquarter_protocol::{Level, Source};
use http_body_util::{BodyExt, Full, Limited};
use hyper::header::HeaderValue;
use hyper::{Method, Request, Uri};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use jiff::Timestamp;
use url::Url;
use url::form_urlencoded::Serializer;
use uuid::Uuid;

/// The user the hub signs in to VictoriaLogs as (`httpAuth.username`).
pub const USER: &str = "headquarter";

/// Time one request may take: below the 30 seconds a request to the hub gets, so the caller learns
/// that the log store failed.
const TIMEOUT: Duration = Duration::from_secs(20);

/// Largest answer read: a query of 1,000 lines of 4 KiB with their fields fits.
const ANSWER_BYTES: usize = 16 * 1024 * 1024;

/// Fields VictoriaLogs adds or the hub stores itself; the rest of a line are its extra fields.
const OWN: &[&str] = &[
    "_time",
    "_msg",
    "_stream",
    "_stream_id",
    "device",
    "source",
    "name",
    "level",
    "path",
];

/// Why a VictoriaLogs address is unusable.
#[derive(Debug, thiserror::Error)]
#[error("victorialogs.address.invalid {0}")]
pub struct AddressError(String);

/// VictoriaLogs at one address.
#[derive(Clone)]
pub struct VictoriaLogs {
    base: String,
    /// The `Authorization` header of every request, marked sensitive so it is never printed.
    authorization: HeaderValue,
    client: Client<HttpConnector, Full<Bytes>>,
}

impl VictoriaLogs {
    /// The store at `address`, such as `http://victorialogs:9428`, signed in to as [`USER`] with
    /// `password`. Plain HTTP only: the service stays on the compose network. The address carries
    /// no credentials, since the server logs it.
    pub fn new(address: &str, password: &str) -> Result<Self, AddressError> {
        let url = Url::parse(address)
            .map_err(|error| AddressError(format!("the address is not a URL: {error}")))?;
        if !url.username().is_empty() || url.password().is_some() {
            return Err(AddressError(
                "the address must not hold a user or a password".to_owned(),
            ));
        }
        if url.scheme() != "http" || url.host_str().is_none() || url.query().is_some() {
            return Err(AddressError(format!(
                "{address} must be http://host:port, on the compose network"
            )));
        }
        let basic = BASE64.encode(format!("{USER}:{password}"));
        let mut authorization = HeaderValue::from_str(&format!("Basic {basic}"))
            .map_err(|error| AddressError(format!("the password is unusable: {error}")))?;
        authorization.set_sensitive(true);
        let mut connector = HttpConnector::new();
        connector.set_connect_timeout(Some(Duration::from_secs(5)));
        Ok(Self {
            base: url.as_str().trim_end_matches('/').to_owned(),
            authorization,
            client: Client::builder(TokioExecutor::new()).build(connector),
        })
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        content_type: &str,
        body: Vec<u8>,
        key: &'static str,
    ) -> DomainResult<Bytes> {
        let uri: Uri = format!("{}{path}", self.base)
            .parse()
            .map_err(|error| DomainError::internal(key, error))?;
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header(hyper::header::CONTENT_TYPE, content_type)
            .header(hyper::header::AUTHORIZATION, self.authorization.clone())
            .body(Full::new(Bytes::from(body)))
            .map_err(|error| DomainError::internal(key, error))?;
        let response = tokio::time::timeout(TIMEOUT, async {
            let response = self
                .client
                .request(request)
                .await
                .map_err(|error| DomainError::internal(key, error))?;
            let status = response.status();
            let body = Limited::new(response.into_body(), ANSWER_BYTES)
                .collect()
                .await
                .map_err(|error| DomainError::internal(key, error))?
                .to_bytes();
            Ok::<_, DomainError>((status, body))
        })
        .await
        .map_err(|_| DomainError::internal(key, "timed out"))??;
        match response {
            (status, body) if status.is_success() => Ok(body),
            (status, body) => Err(DomainError::internal(
                key,
                format!(
                    "{status}: {}",
                    String::from_utf8_lossy(&body[..body.len().min(512)])
                ),
            )),
        }
    }

    async fn select(
        &self,
        query: &str,
        limit: Option<u32>,
    ) -> DomainResult<Vec<serde_json::Value>> {
        const KEY: &str = "victorialogs.query.failed";
        let form = {
            let mut form = Serializer::new(String::new());
            form.append_pair("query", query);
            if let Some(limit) = limit {
                form.append_pair("limit", &limit.to_string());
            }
            form.finish()
        };
        let body = self
            .call(
                Method::POST,
                "/select/logsql/query",
                "application/x-www-form-urlencoded",
                form.into_bytes(),
                KEY,
            )
            .await?;
        body.split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| {
                serde_json::from_slice(line).map_err(|error| DomainError::internal(KEY, error))
            })
            .collect()
    }
}

#[async_trait]
impl LogStore for VictoriaLogs {
    async fn insert(&self, lines: &[StoredLine]) -> DomainResult<()> {
        const KEY: &str = "victorialogs.insert.failed";
        let mut body = Vec::with_capacity(lines.len() * 256);
        for line in lines {
            serde_json::to_writer(&mut body, &document(line))
                .map_err(|error| DomainError::internal(KEY, error))?;
            body.push(b'\n');
        }
        self.call(
            Method::POST,
            "/insert/jsonline?_stream_fields=device,source&_msg_field=_msg&_time_field=_time",
            "application/stream+json",
            body,
            KEY,
        )
        .await?;
        Ok(())
    }

    async fn query(&self, query: &LogQuery) -> DomainResult<Vec<StoredLine>> {
        let mut lines: Vec<StoredLine> = self
            .select(&search(query), Some(query.limit))
            .await?
            .into_iter()
            .filter_map(line)
            .collect();
        lines.sort_by_key(|line| std::cmp::Reverse(line.time));
        Ok(lines)
    }

    async fn volume(
        &self,
        query: &LogQuery,
        step: u32,
    ) -> DomainResult<BTreeMap<Timestamp, LogCounts>> {
        let counts = format!(
            "{} | stats by (_time:{step}s, level) count() as lines",
            search(query)
        );
        let mut volume: BTreeMap<Timestamp, LogCounts> = BTreeMap::new();
        for row in self.select(&counts, None).await? {
            let text = |key: &str| row.get(key).and_then(serde_json::Value::as_str);
            if let Some(time) = text("_time").and_then(parse_rfc3339)
                && let Some(level) = text("level").and_then(Level::parse)
                && let Some(lines) = text("lines").and_then(|lines| lines.parse().ok())
            {
                volume.entry(time).or_default().add(level, lines);
            }
        }
        Ok(volume)
    }

    async fn delete(&self, filter: &LogFilter) -> DomainResult<String> {
        const KEY: &str = "victorialogs.delete.failed";
        // In the body: a filter over many devices and paths does not fit in an address.
        let form = Serializer::new(String::new())
            .append_pair("filter", &logsql(filter))
            .finish();
        let body = self
            .call(
                Method::POST,
                "/delete/run_task",
                "application/x-www-form-urlencoded",
                form.into_bytes(),
                KEY,
            )
            .await?;
        let answer: serde_json::Value =
            serde_json::from_slice(&body).map_err(|error| DomainError::internal(KEY, error))?;
        answer
            .get("task_id")
            .and_then(|task| match task {
                serde_json::Value::String(task) => Some(task.clone()),
                serde_json::Value::Number(task) => Some(task.to_string()),
                _ => None,
            })
            .ok_or_else(|| DomainError::internal(KEY, "no task_id in the answer"))
    }

    async fn running(&self) -> DomainResult<BTreeSet<String>> {
        const KEY: &str = "victorialogs.tasks.failed";
        let body = self
            .call(
                Method::GET,
                "/delete/active_tasks",
                "text/plain",
                Vec::new(),
                KEY,
            )
            .await?;
        let tasks: serde_json::Value =
            serde_json::from_slice(&body).map_err(|error| DomainError::internal(KEY, error))?;
        Ok(tasks
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|task| match task.get("task_id")? {
                serde_json::Value::String(task) => Some(task.clone()),
                serde_json::Value::Number(task) => Some(task.to_string()),
                _ => None,
            })
            .collect())
    }

    async fn size(&self) -> DomainResult<u64> {
        const KEY: &str = "victorialogs.size.failed";
        let body = self
            .call(Method::GET, "/metrics", "text/plain", Vec::new(), KEY)
            .await?;
        Ok(data_size(&String::from_utf8_lossy(&body)))
    }

    async fn device_size(&self, device: Uuid) -> DomainResult<u64> {
        let blocks = format!(
            "{} | block_stats | stats sum(values_bytes, bloom_bytes, dict_bytes) as bytes",
            stream(device)
        );
        let rows = self.select(&blocks, None).await?;
        // VictoriaLogs answers "NaN" for a device without lines.
        Ok(rows
            .first()
            .and_then(|row| row.get("bytes")?.as_str()?.parse().ok())
            .unwrap_or_default())
    }

    async fn hourly_bytes(&self, device: Uuid) -> DomainResult<BTreeMap<Timestamp, u64>> {
        let lines = format!(
            "{} | stats by (_time:1h) sum_len(*) as bytes",
            stream(device)
        );
        let rows = self.select(&lines, None).await?;
        Ok(rows
            .iter()
            .filter_map(|row| {
                let hour = parse_rfc3339(row.get("_time")?.as_str()?)?;
                Some((hour, row.get("bytes")?.as_str()?.parse().ok()?))
            })
            .collect())
    }
}

/// The JSON document of one line.
fn document(line: &StoredLine) -> serde_json::Value {
    let mut document = serde_json::Map::new();
    for (key, value) in &line.extra {
        document.insert(key.clone(), value.clone().into());
    }
    document.insert("_time".to_owned(), format!("{:.3}", line.time).into());
    document.insert("_msg".to_owned(), line.message.clone().into());
    document.insert("device".to_owned(), line.device.to_string().into());
    document.insert("source".to_owned(), line.source.id().into());
    document.insert("name".to_owned(), line.name.clone().into());
    document.insert("level".to_owned(), line.level.id().into());
    if let Some(path) = &line.path {
        document.insert("path".to_owned(), path.clone().into());
    }
    serde_json::Value::Object(document)
}

/// A stored line from a query answer; `None` for one this hub did not write.
fn line(row: serde_json::Value) -> Option<StoredLine> {
    let row = row.as_object()?;
    let text = |key: &str| row.get(key).and_then(serde_json::Value::as_str);
    Some(StoredLine {
        time: parse_rfc3339(text("_time")?)?,
        device: Uuid::parse_str(text("device")?).ok()?,
        level: Level::parse(text("level")?)?,
        source: Source::parse(text("source")?)?,
        name: text("name").unwrap_or_default().to_owned(),
        path: text("path")
            .filter(|path| !path.is_empty())
            .map(str::to_owned),
        message: text("_msg").unwrap_or_default().to_owned(),
        extra: row
            .iter()
            .filter(|(key, _)| !OWN.contains(&key.as_str()))
            .filter_map(|(key, value)| Some((key.clone(), value.as_str()?.to_owned())))
            .filter(|(_, value)| !value.is_empty())
            .collect::<BTreeMap<_, _>>(),
    })
}

/// The LogsQL of a read.
fn search(query: &LogQuery) -> String {
    let mut parts = vec![
        format!("_time:[{}, {})", time(query.from), time(query.to)),
        format!(
            "({})",
            query
                .targets
                .iter()
                .map(target)
                .collect::<Vec<_>>()
                .join(" OR ")
        ),
    ];
    if query.minimum > Level::Debug {
        let levels: Vec<String> = Level::ALL
            .iter()
            .filter(|level| **level >= query.minimum)
            .map(|level| quote(level.id()))
            .collect();
        parts.push(format!("level:in({})", levels.join(", ")));
    }
    if let Some(search) = &query.search {
        parts.push(format!("i({})", quote(search)));
    }
    if let Some(app) = &query.app {
        let mut either = vec![format!("{APP_FIELD}:={}", quote(&app.key))];
        if let Some(container) = &app.container {
            let mut lines = key(&container.key);
            if let Some(name) = &container.name {
                lines = format!("({lines} name:={})", quote(name));
            }
            either.push(lines);
        }
        parts.push(format!("({})", either.join(" OR ")));
    }
    parts.join(" ")
}

fn target(target: &LogTarget) -> String {
    let since = target
        .since
        .map_or_else(String::new, |since| format!(" _time:>={}", time(since)));
    format!(
        "({} ({}){since})",
        stream(target.device),
        target.keys.iter().map(key).collect::<Vec<_>>().join(" OR ")
    )
}

/// The LogsQL filter of a deletion.
fn logsql(filter: &LogFilter) -> String {
    let mut parts = Vec::new();
    if let Some(before) = filter.before {
        parts.push(format!("_time:<{}", time(before)));
    }
    if let Some(selectors) = &filter.selectors {
        parts.push(format!(
            "({})",
            selectors
                .iter()
                .map(selector)
                .collect::<Vec<_>>()
                .join(" OR ")
        ));
    }
    if parts.is_empty() {
        "*".to_owned()
    } else {
        parts.join(" ")
    }
}

fn selector(selector: &LogSelector) -> String {
    let mut parts = vec![stream(selector.device)];
    if !selector.keys.is_empty() {
        parts.push(format!(
            "({})",
            selector
                .keys
                .iter()
                .map(key)
                .collect::<Vec<_>>()
                .join(" OR ")
        ));
    }
    if let Some(name) = &selector.name {
        parts.push(format!("name:={}", quote(name)));
    }
    parts.extend(selector.except.iter().map(|except| match &except.name {
        Some(name) => format!("-({} name:={})", key(&except.key), quote(name)),
        None => format!("-{}", key(&except.key)),
    }));
    format!("({})", parts.join(" "))
}

/// The LogsQL stream filter of one device.
fn stream(device: Uuid) -> String {
    format!("{{device={}}}", quote(&device.to_string()))
}

fn key(key: &LogKey) -> String {
    match key {
        LogKey::Source(source) => format!("source:={}", quote(source.id())),
        LogKey::Path(path) => format!("path:={}", quote(path)),
    }
}

/// A LogsQL double-quoted string: JSON escapes are valid Go string escapes.
fn quote(value: &str) -> String {
    serde_json::Value::String(value.to_owned()).to_string()
}

fn time(time: Timestamp) -> String {
    format!("{time:.3}")
}

/// The sum of `vl_data_size_bytes` (stored lines and indexes) in a metrics page.
fn data_size(metrics: &str) -> u64 {
    metrics
        .lines()
        .filter(|line| {
            line.starts_with("vl_data_size_bytes{") || line.starts_with("vl_data_size_bytes ")
        })
        .filter_map(|line| line.rsplit(' ').next()?.parse::<f64>().ok())
        .map(|bytes| bytes.max(0.0) as u64)
        .sum()
}

#[cfg(test)]
mod tests {
    use headquarter_core::{AppLines, LogMatch};

    use super::*;

    fn device() -> Uuid {
        Uuid::parse_str("01900000-0000-7000-8000-000000000001").expect("uuid")
    }

    #[test]
    fn quotes_every_value() {
        assert_eq!(quote(r#"a"b\c"#), r#""a\"b\\c""#);
        let filter = LogFilter {
            before: None,
            selectors: Some(vec![LogSelector {
                device: device(),
                keys: vec![LogKey::Path(r#"/var/log/x") OR *"#.to_owned())],
                name: None,
                except: Vec::new(),
            }]),
        };
        assert_eq!(
            logsql(&filter),
            r#"(({device="01900000-0000-7000-8000-000000000001"} (path:="/var/log/x\") OR *")))"#
        );
    }

    #[test]
    fn builds_retention_and_cap_filters() {
        let before = Timestamp::constant(1_796_428_800, 0);
        let filter = LogFilter {
            before: Some(before),
            selectors: Some(vec![LogSelector {
                device: device(),
                keys: Vec::new(),
                name: None,
                except: vec![
                    LogKey::Source(Source::Journal).into(),
                    LogMatch {
                        key: LogKey::Source(Source::Docker),
                        name: Some("jellyfin".to_owned()),
                    },
                ],
            }]),
        };
        assert_eq!(
            logsql(&filter),
            r#"_time:<2026-12-05T00:00:00.000Z (({device="01900000-0000-7000-8000-000000000001"} -source:="journal" -(source:="docker" name:="jellyfin")))"#
        );
        let app = LogFilter {
            before: Some(before),
            selectors: Some(vec![LogSelector {
                device: device(),
                keys: vec![LogKey::Source(Source::Docker)],
                name: Some("jellyfin".to_owned()),
                except: Vec::new(),
            }]),
        };
        assert_eq!(
            logsql(&app),
            r#"_time:<2026-12-05T00:00:00.000Z (({device="01900000-0000-7000-8000-000000000001"} (source:="docker") name:="jellyfin"))"#
        );
        assert_eq!(
            logsql(&LogFilter {
                before: Some(before),
                selectors: None
            }),
            "_time:<2026-12-05T00:00:00.000Z"
        );
        assert_eq!(logsql(&LogFilter::default()), "*");
    }

    #[test]
    fn builds_reads() {
        let from = Timestamp::constant(1_797_552_000, 0);
        let query = LogQuery {
            targets: vec![LogTarget {
                device: device(),
                since: None,
                keys: vec![
                    LogKey::Source(Source::Journal),
                    LogKey::Path("/var/log/nginx/*.log".to_owned()),
                ],
            }],
            from,
            to: from + jiff::SignedDuration::from_hours(24),
            minimum: Level::Warning,
            search: Some("failed password".to_owned()),
            limit: 10,
            app: None,
        };
        assert_eq!(
            search(&query),
            r#"_time:[2026-12-18T00:00:00.000Z, 2026-12-19T00:00:00.000Z) (({device="01900000-0000-7000-8000-000000000001"} (source:="journal" OR path:="/var/log/nginx/*.log"))) level:in("warning", "error") i("failed password")"#
        );
        let docker = LogTarget {
            device: device(),
            keys: vec![LogKey::Source(Source::Docker)],
            since: None,
        };
        let app = LogQuery {
            targets: vec![docker.clone(), docker],
            minimum: Level::Debug,
            search: None,
            app: Some(AppLines {
                key: "jellyfin".to_owned(),
                container: Some(LogMatch {
                    key: LogKey::Source(Source::Docker),
                    name: Some("media".to_owned()),
                }),
            }),
            ..query
        };
        assert_eq!(
            search(&app),
            r#"_time:[2026-12-18T00:00:00.000Z, 2026-12-19T00:00:00.000Z) (({device="01900000-0000-7000-8000-000000000001"} (source:="docker")) OR ({device="01900000-0000-7000-8000-000000000001"} (source:="docker"))) (app:="jellyfin" OR (source:="docker" name:="media"))"#
        );
    }

    #[test]
    fn round_trips_a_line() {
        let stored = StoredLine {
            time: Timestamp::constant(1_797_555_723, 0),
            device: device(),
            level: Level::Error,
            source: Source::File,
            name: "/var/log/nginx/error.log".to_owned(),
            path: Some("/var/log/nginx/*.log".to_owned()),
            message: "upstream timed out".to_owned(),
            extra: BTreeMap::from([("pid".to_owned(), "42".to_owned())]),
        };
        let mut row = document(&stored);
        row["_stream"] = "{device=\"x\"}".into();
        assert_eq!(line(row), Some(stored));
    }

    #[test]
    fn sums_the_data_size() {
        let metrics = "vl_data_size_bytes{type=\"storage\"} 1000\n\
             vl_data_size_bytes{type=\"indexdb\"} 24\n\
             vl_compressed_data_size_bytes{type=\"storage\"} 9\n";
        assert_eq!(data_size(metrics), 1024);
    }

    #[test]
    fn refuses_addresses_off_the_compose_network() {
        assert!(VictoriaLogs::new("http://victorialogs:9428", "secret").is_ok());
        assert!(VictoriaLogs::new("https://logs.example.com", "secret").is_err());
        assert!(VictoriaLogs::new("victorialogs:9428", "secret").is_err());
        assert!(VictoriaLogs::new("http://user:word@victorialogs:9428", "secret").is_err());
    }
}

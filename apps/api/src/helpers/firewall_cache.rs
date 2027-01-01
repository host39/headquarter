//! Admission diagnostics and Status payload transport for the isolated Valkey service.
//! These checks are never a proof of device liveness or of a server's persistence history.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use redis::{InfoDict, IntoConnectionInfo, aio::MultiplexedConnection};

use crate::config::FirewallValkeyUrl;
use crate::helpers::jobs::Jobs;

mod snapshots;
pub(crate) use snapshots::{StoredSnapshot, ValkeyReadCache};

const JOB: &str = "firewall-cache";
const TIMEOUT: Duration = Duration::from_secs(2);
const PERIOD: Duration = Duration::from_secs(60);

const EXACT: &[(&str, &str)] = &[
    ("save", ""),
    ("appendonly", "no"),
    ("cluster-enabled", "no"),
    ("maxmemory-policy", "allkeys-lru"),
    ("protected-mode", "yes"),
    ("enable-protected-configs", "no"),
    ("enable-debug-command", "no"),
    ("enable-module-command", "no"),
    ("loglevel", "warning"),
    ("syslog-enabled", "no"),
    ("crash-log-enabled", "no"),
    ("crash-memcheck-enabled", "no"),
    ("acllog-max-len", "0"),
    ("commandlog-execution-slower-than", "-1"),
    ("commandlog-slow-execution-max-len", "0"),
    ("commandlog-request-larger-than", "-1"),
    ("commandlog-large-request-max-len", "0"),
    ("commandlog-reply-larger-than", "-1"),
    ("commandlog-large-reply-max-len", "0"),
];
const MIB: u64 = 1024 * 1024;
const LIMITS: &[(&str, u64)] = &[("maxmemory", 64 * MIB), ("maxmemory-clients", 4 * MIB)];
const INFO: &[(&str, &str)] = &[
    ("loading", "0"),
    ("rdb_saves", "0"),
    ("rdb_bgsave_in_progress", "0"),
    ("aof_enabled", "0"),
    ("aof_rewrites", "0"),
    ("role", "master"),
    ("connected_slaves", "0"),
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Admission {
    Verified,
    MissingEndpoint,
    Unreachable,
    Unsafe,
}

fn acceptable(settings: &BTreeMap<String, String>, info: &InfoDict) -> bool {
    settings.len() == EXACT.len() + LIMITS.len()
        && EXACT
            .iter()
            .all(|(name, expected)| settings.get(*name).map(String::as_str) == Some(*expected))
        && LIMITS.iter().all(|(name, limit)| {
            settings
                .get(*name)
                .and_then(|value| value.parse::<u64>().ok())
                .is_some_and(|bytes| (1..=*limit).contains(&bytes))
        })
        && info
            .get::<String>("valkey_version")
            .is_some_and(|version| !version.is_empty())
        && INFO
            .iter()
            .all(|(name, expected)| info.get::<String>(name).as_deref() == Some(*expected))
}

struct VerifiedConnection {
    connection: MultiplexedConnection,
    run_id: String,
}

async fn inspect(endpoint: &FirewallValkeyUrl) -> redis::RedisResult<Option<VerifiedConnection>> {
    let details = endpoint.as_str().into_connection_info()?;
    // The dedicated ACL has no CLIENT or database-management commands.
    let settings = details.redis_settings().clone().set_skip_set_lib_name();
    let client = redis::Client::open(details.set_redis_settings(settings))?;
    let mut connection = client.get_multiplexed_async_connection().await?;

    let mut request = redis::cmd("CONFIG");
    request.arg("GET");
    for name in EXACT
        .iter()
        .map(|(name, _)| name)
        .chain(LIMITS.iter().map(|(name, _)| name))
    {
        request.arg(*name);
    }
    let settings = request.query_async(&mut connection).await?;
    let info = redis::cmd("INFO")
        .arg(&["server", "persistence", "replication"])
        .query_async(&mut connection)
        .await?;
    if !acceptable(&settings, &info) {
        return Ok(None);
    }
    let run_id = info
        .get::<String>("run_id")
        .filter(|id| id.len() == 40 && id.bytes().all(|byte| byte.is_ascii_hexdigit()));
    Ok(run_id.map(|run_id| VerifiedConnection { connection, run_id }))
}

async fn probe(endpoint: Option<&FirewallValkeyUrl>) -> Admission {
    let Some(endpoint) = endpoint else {
        return Admission::MissingEndpoint;
    };
    match tokio::time::timeout(TIMEOUT, inspect(endpoint)).await {
        Ok(Ok(Some(_))) => Admission::Verified,
        Ok(Ok(None)) => Admission::Unsafe,
        // Do not log the URL, driver error, arguments, or any response bytes.
        _ => Admission::Unreachable,
    }
}

/// Monitor the optional dedicated service independently of HTTP and device traffic.
pub async fn watch(endpoint: Option<FirewallValkeyUrl>, jobs: Arc<Jobs>) {
    let mut attempts = tokio::time::interval(PERIOD);
    attempts.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut previous = None;
    loop {
        attempts.tick().await;
        let result = probe(endpoint.as_ref()).await;
        jobs.record(JOB, result == Admission::Verified);
        if previous != Some(result) {
            tracing::info!(status = ?result, "api.firewall-cache.probe");
        }
        previous = Some(result);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{TcpListener, TcpStream};

    use super::*;

    fn settings() -> BTreeMap<String, String> {
        EXACT
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .chain(
                LIMITS
                    .iter()
                    .map(|(name, limit)| ((*name).to_owned(), limit.to_string())),
            )
            .collect()
    }

    pub(crate) fn info() -> String {
        let mut info = String::from(
            "valkey_version:9.2.2\r\nrun_id:0123456789abcdef0123456789abcdef01234567\r\n",
        );
        for (name, value) in INFO {
            info.push_str(&format!("{name}:{value}\r\n"));
        }
        info
    }

    #[test]
    fn rejects_persistence_replication_and_missing_settings() {
        let expected = settings();
        assert!(acceptable(&expected, &InfoDict::new(&info())));
        for (name, value) in [
            ("save", "900 1"),
            ("appendonly", "yes"),
            ("maxmemory", "0"),
            ("maxmemory-clients", "4194305"),
            ("commandlog-request-larger-than", "0"),
            ("enable-debug-command", "local"),
        ] {
            let mut mutated = expected.clone();
            mutated.insert(name.to_owned(), value.to_owned());
            assert!(!acceptable(&mutated, &InfoDict::new(&info())), "{name}");
        }
        let mut missing = expected.clone();
        missing.remove("save");
        assert!(!acceptable(&missing, &InfoDict::new(&info())));
        for (old, new) in [
            ("rdb_saves:0", "rdb_saves:1"),
            ("aof_enabled:0", "aof_enabled:1"),
            ("role:master", "role:slave"),
            ("connected_slaves:0", "connected_slaves:1"),
        ] {
            assert!(!acceptable(
                &expected,
                &InfoDict::new(&info().replace(old, new))
            ));
        }
    }

    pub(crate) async fn command(socket: &mut BufReader<TcpStream>) -> Vec<String> {
        let mut line = String::new();
        socket.read_line(&mut line).await.unwrap();
        let count = line
            .trim_end()
            .strip_prefix('*')
            .unwrap()
            .parse::<usize>()
            .unwrap();
        let mut args = Vec::with_capacity(count);
        for _ in 0..count {
            line.clear();
            socket.read_line(&mut line).await.unwrap();
            let len = line
                .trim_end()
                .strip_prefix('$')
                .unwrap()
                .parse::<usize>()
                .unwrap();
            let mut arg = vec![0; len + 2];
            socket.read_exact(&mut arg).await.unwrap();
            arg.truncate(len);
            args.push(String::from_utf8(arg).unwrap());
        }
        args
    }

    pub(crate) fn bulk(response: &mut String, text: &str) {
        response.push_str(&format!("${}\r\n{text}\r\n", text.len()));
    }

    pub(crate) async fn admit(listener: &TcpListener, info: &str) -> BufReader<TcpStream> {
        let (socket, _) = listener.accept().await.unwrap();
        let mut socket = BufReader::new(socket);
        assert_eq!(
            command(&mut socket).await,
            ["AUTH", "headquarter", "disposable"]
        );
        socket.write_all(b"+OK\r\n").await.unwrap();

        let config = command(&mut socket).await;
        assert_eq!(config[..2], ["CONFIG", "GET"]);
        assert_eq!(config.len(), EXACT.len() + LIMITS.len() + 2);
        let settings = settings();
        let mut response = format!("*{}\r\n", 2 * settings.len());
        for (name, value) in settings {
            assert!(config.contains(&name));
            bulk(&mut response, &name);
            bulk(&mut response, &value);
        }
        socket.write_all(response.as_bytes()).await.unwrap();

        assert_eq!(
            command(&mut socket).await,
            ["INFO", "server", "persistence", "replication"]
        );
        response.clear();
        bulk(&mut response, info);
        socket.write_all(response.as_bytes()).await.unwrap();
        socket
    }

    #[tokio::test]
    async fn admission_uses_only_read_commands_and_outage_does_not_verify() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let endpoint =
            FirewallValkeyUrl::parse(&format!("redis://headquarter:disposable@{address}/0"))
                .unwrap();
        let server = tokio::spawn(async move {
            admit(&listener, &info()).await;
        });
        assert_eq!(probe(Some(&endpoint)).await, Admission::Verified);
        server.await.unwrap();
        assert_eq!(probe(Some(&endpoint)).await, Admission::Unreachable);
        assert_eq!(probe(None).await, Admission::MissingEndpoint);
    }
}

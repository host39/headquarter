//! Against a running VictoriaLogs started with `-delete.enable`, named by `VICTORIALOGS_TEST_URL`
//! (for example `http://127.0.0.1:9428`). Ignored by default, and passes without checking anything
//! when the variable is unset, so the database tests run without VictoriaLogs:
//! `VICTORIALOGS_TEST_URL=http://127.0.0.1:9428 cargo test -p headquarter-victorialogs --
//! --ignored`. Each run uses a new device id, so runs do not meet.

use std::collections::BTreeMap;
use std::time::Duration;

use headquarter_core::{
    AppLines, LogCounts, LogFilter, LogKey, LogMatch, LogQuery, LogSelector, LogStore, LogTarget,
    StoredLine,
};
use headquarter_protocol::{Level, Source};
use headquarter_victorialogs::VictoriaLogs;
use jiff::{SignedDuration, Timestamp};
use uuid::Uuid;

fn store() -> Option<VictoriaLogs> {
    let url = std::env::var("VICTORIALOGS_TEST_URL").ok()?;
    Some(
        VictoriaLogs::new(
            &url,
            &std::env::var("VICTORIALOGS_TEST_PASSWORD").unwrap_or_default(),
        )
        .expect("address"),
    )
}

fn line(device: Uuid, minutes: i64, level: Level, source: Source, message: &str) -> StoredLine {
    StoredLine {
        time: Timestamp::now() - SignedDuration::from_mins(minutes),
        device,
        level,
        source,
        name: "sshd".to_owned(),
        path: None,
        message: message.to_owned(),
        extra: BTreeMap::from([("pid".to_owned(), "42".to_owned())]),
    }
}

fn query(device: Uuid, keys: Vec<LogKey>) -> LogQuery {
    LogQuery {
        targets: vec![LogTarget {
            device,
            keys,
            since: None,
        }],
        from: Timestamp::now() - SignedDuration::from_hours(1),
        to: Timestamp::now() + SignedDuration::from_mins(1),
        minimum: Level::Debug,
        search: None,
        limit: 100,
        app: None,
    }
}

/// Lines become searchable about a second after insertion, later on a busy machine: waits up to
/// 15 seconds for `count` lines.
async fn settle(store: &VictoriaLogs, query: &LogQuery, count: usize) -> Vec<StoredLine> {
    for _ in 0..30 {
        let lines = store.query(query).await.expect("query");
        if lines.len() >= count {
            return lines;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    store.query(query).await.expect("query")
}

#[tokio::test]
#[ignore = "needs VictoriaLogs at VICTORIALOGS_TEST_URL"]
async fn stores_queries_and_deletes() {
    let Some(store) = store() else {
        return;
    };
    let device = Uuid::now_v7();
    let journal = LogKey::Source(Source::Journal);
    let docker = LogKey::Source(Source::Docker);
    store
        .insert(&[
            line(
                device,
                30,
                Level::Info,
                Source::Journal,
                "Accepted \"publickey\" for john",
            ),
            line(device, 20, Level::Error, Source::Journal, "Disk full"),
            line(device, 10, Level::Warning, Source::Docker, "restarting"),
        ])
        .await
        .expect("insert");
    let all = settle(
        &store,
        &query(device, vec![journal.clone(), docker.clone()]),
        3,
    )
    .await;
    assert_eq!(all.len(), 3);
    assert_eq!(all[0].message, "restarting", "newest first");
    assert_eq!(all[2].extra["pid"], "42");
    assert_eq!(all[2].level, Level::Info);

    let volume = store
        .volume(
            &query(device, vec![journal.clone(), docker.clone()]),
            86_400,
        )
        .await
        .expect("volume");
    let lines = |count: fn(&LogCounts) -> u64| volume.values().map(count).sum::<u64>();
    assert_eq!(
        (
            lines(|day| day.info),
            lines(|day| day.warning),
            lines(|day| day.error)
        ),
        (1, 1, 1)
    );

    let errors = store
        .query(&LogQuery {
            minimum: Level::Error,
            ..query(device, vec![journal.clone(), docker.clone()])
        })
        .await
        .expect("query");
    assert_eq!(errors.len(), 1);
    let quoted = store
        .query(&LogQuery {
            search: Some("\"PUBLICKEY\" for".to_owned()),
            ..query(device, vec![journal.clone()])
        })
        .await
        .expect("query");
    assert_eq!(quoted.len(), 1, "case-insensitive phrase with quotes");
    let tagged = StoredLine {
        name: "media".to_owned(),
        extra: BTreeMap::from([("app".to_owned(), "jellyfin".to_owned())]),
        ..line(device, 8, Level::Info, Source::Docker, "tagged")
    };
    let configured = StoredLine {
        name: "media-old".to_owned(),
        ..line(device, 7, Level::Info, Source::Docker, "configured")
    };
    store.insert(&[tagged, configured]).await.expect("insert");
    let app = LogQuery {
        app: Some(AppLines {
            key: "jellyfin".to_owned(),
            container: Some(LogMatch {
                key: docker.clone(),
                name: Some("media-old".to_owned()),
            }),
        }),
        ..query(device, vec![docker.clone()])
    };
    let app = settle(&store, &app, 2).await;
    assert_eq!(
        app.iter()
            .map(|line| line.message.as_str())
            .collect::<Vec<_>>(),
        ["configured", "tagged"],
        "the app's tagged and configured lines, not the other container's"
    );
    let other = store
        .query(&query(Uuid::now_v7(), vec![journal.clone()]))
        .await
        .expect("query");
    assert!(other.is_empty());
    let size = store.size().await.expect("size");
    let device_size = store.device_size(device).await.expect("device size");
    assert!(
        device_size > 0 && device_size <= size,
        "{device_size} of {size}"
    );
    let unknown = store.device_size(Uuid::now_v7()).await.expect("no lines");
    assert_eq!(unknown, 0);
    assert!(!store.hourly_bytes(device).await.expect("hours").is_empty());

    let task = store
        .delete(&LogFilter {
            before: None,
            selectors: Some(vec![LogSelector {
                device,
                keys: Vec::new(),
                name: None,
                except: vec![docker.clone().into()],
            }]),
        })
        .await
        .expect("delete");
    wait(&store, &task).await;
    let left = store
        .query(&query(device, vec![journal, docker]))
        .await
        .expect("query");
    assert_eq!(left.len(), 3, "{left:?}");
    assert!(left.iter().all(|line| line.source == Source::Docker));

    let task = store
        .delete(&LogFilter {
            before: Some(Timestamp::now() - SignedDuration::from_mins(5)),
            selectors: Some(vec![LogSelector {
                device,
                keys: vec![LogKey::Source(Source::Docker)],
                name: None,
                except: Vec::new(),
            }]),
        })
        .await
        .expect("delete");
    wait(&store, &task).await;
    let left = store
        .query(&query(device, vec![LogKey::Source(Source::Docker)]))
        .await
        .expect("query");
    assert!(left.is_empty(), "{left:?}");
}

async fn wait(store: &VictoriaLogs, task: &str) {
    for _ in 0..50 {
        if !store.running().await.expect("running").contains(task) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    panic!("deletion {task} still running");
}

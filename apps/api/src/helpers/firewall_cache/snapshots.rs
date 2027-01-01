use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use headquarter_protocol::FirewallStatus;
use headquarter_protocol::firewall_activity::{ActivityHistoryPage, MAX_ACTIVITY_REPLY_BYTES};
use headquarter_protocol::firewall_policy::{MAX_POLICY_REPLY_BYTES, PolicySnapshot};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use tokio::runtime::Handle;
use tokio::sync::Semaphore;
use tokio::time::{Instant, timeout, timeout_at};
use uuid::Uuid;

use crate::config::FirewallValkeyUrl;
use crate::helpers::firewall_cache::{VerifiedConnection, inspect};

const MAX_STATUS_BYTES: usize = 256;
const MAX_TTL: Duration = Duration::from_secs(60);
const OPERATION_BUDGET: Duration = Duration::from_millis(350);
const MAX_OPERATIONS: usize = 32;

pub(crate) struct ValkeyReadCache {
    endpoint: FirewallValkeyUrl,
    operations: Arc<Semaphore>,
}

impl ValkeyReadCache {
    pub(crate) fn new(endpoint: FirewallValkeyUrl) -> Arc<Self> {
        Arc::new(Self {
            endpoint,
            operations: Arc::new(Semaphore::new(MAX_OPERATIONS)),
        })
    }

    /// The caller retains local proof separately. A queued write is a cache miss
    /// until Valkey has acknowledged the payload.
    pub(crate) fn store_status(
        self: &Arc<Self>,
        status: &FirewallStatus,
        expires: Instant,
    ) -> Option<StoredSnapshot> {
        self.store_payload(status, PayloadKind::Status, expires)
    }

    pub(crate) fn store_policy(
        self: &Arc<Self>,
        snapshot: &PolicySnapshot,
        expires: Instant,
    ) -> Option<StoredSnapshot> {
        if !cacheable_policy(snapshot) {
            return None;
        }
        self.store_payload(snapshot, PayloadKind::Policy, expires)
    }

    pub(crate) fn store_activity(
        self: &Arc<Self>,
        page: &ActivityHistoryPage,
        expires: Instant,
    ) -> Option<StoredSnapshot> {
        if page.validate_redacted_replay().is_err() {
            return None;
        }
        self.store_payload(page, PayloadKind::Activity, expires)
    }

    fn store_payload(
        self: &Arc<Self>,
        payload: &impl Serialize,
        kind: PayloadKind,
        expires: Instant,
    ) -> Option<StoredSnapshot> {
        if expires <= Instant::now() {
            return None;
        }
        let runtime = Handle::try_current().ok()?;
        let cache = Arc::clone(self);
        let permit = cache.operations.clone().try_acquire_owned().ok()?;
        let bytes = serde_json::to_vec(payload).ok()?;
        if bytes.len() > kind.max_bytes() {
            return None;
        }
        let mut random = [0; 16];
        SystemRandom::new().fill(&mut random).ok()?;
        let stored = StoredSnapshot(Arc::new(SnapshotKey {
            cache,
            kind,
            key: format!("hq:firewall:{}", Uuid::from_bytes(random).simple()),
            digest: Sha256::digest(&bytes).into(),
            size: bytes.len(),
            expires,
            retired: AtomicBool::new(false),
            write: OnceLock::new(),
        }));
        let writer = stored.clone();
        runtime.spawn(async move {
            writer.0.put(bytes).await;
            drop(permit);
        });
        Some(stored)
    }
}

#[derive(Clone)]
pub(crate) struct StoredSnapshot(Arc<SnapshotKey>);

impl StoredSnapshot {
    pub(crate) fn same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    pub(crate) fn size(&self) -> usize {
        self.0.size
    }

    pub(crate) fn retire(&self) {
        self.0.retired.store(true, Ordering::Release);
    }

    pub(crate) async fn still_verified(&self) -> bool {
        let slot = &self.0;
        let Some(run_id) = slot.written_run_id() else {
            return false;
        };
        let Ok(_permit) = slot.cache.operations.try_acquire() else {
            return false;
        };
        timeout_at(slot.operation_deadline(), slot.verified_connection(run_id))
            .await
            .is_ok_and(|connection| connection.is_some())
    }

    pub(crate) async fn load_status(&self) -> Option<FirewallStatus> {
        self.load_payload(PayloadKind::Status).await
    }

    pub(crate) async fn load_policy(&self) -> Option<PolicySnapshot> {
        let snapshot = self.load_payload(PayloadKind::Policy).await?;
        (cacheable_policy(&snapshot) && self.0.current()).then_some(snapshot)
    }

    pub(crate) async fn load_activity(&self) -> Option<ActivityHistoryPage> {
        let page: ActivityHistoryPage = self.load_payload(PayloadKind::Activity).await?;
        (page.validate_redacted_replay().is_ok() && self.0.current()).then_some(page)
    }

    async fn load_payload<T: DeserializeOwned>(&self, kind: PayloadKind) -> Option<T> {
        let slot = &self.0;
        if slot.kind != kind {
            return None;
        }
        let run_id = slot.written_run_id()?;
        let _permit = slot.cache.operations.try_acquire().ok()?;
        let payload = timeout_at(slot.operation_deadline(), async {
            let mut connection = slot.verified_connection(run_id).await?;
            let bytes: Vec<u8> = redis::cmd("GET")
                .arg(&slot.key)
                .query_async::<Option<Vec<u8>>>(&mut connection)
                .await
                .ok()??;
            if bytes.len() != slot.size || Sha256::digest(&bytes)[..] != slot.digest {
                return None;
            }
            serde_json::from_slice(&bytes).ok()
        })
        .await
        .ok()??;
        slot.current().then_some(payload)
    }
}

fn cacheable_policy(snapshot: &PolicySnapshot) -> bool {
    !snapshot.with_destinations
        && snapshot.validate().is_ok()
        && snapshot.rules.iter().all(|row| row.destinations.is_none())
        && snapshot
            .image_rules
            .iter()
            .all(|row| row.saved_sites.is_none())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PayloadKind {
    Status,
    Policy,
    Activity,
}

impl PayloadKind {
    fn max_bytes(self) -> usize {
        match self {
            Self::Status => MAX_STATUS_BYTES,
            Self::Policy => MAX_POLICY_REPLY_BYTES,
            Self::Activity => MAX_ACTIVITY_REPLY_BYTES,
        }
    }
}

struct SnapshotKey {
    cache: Arc<ValkeyReadCache>,
    kind: PayloadKind,
    key: String,
    digest: [u8; 32],
    size: usize,
    expires: Instant,
    retired: AtomicBool,
    write: OnceLock<WriteOutcome>,
}

struct WriteOutcome {
    run_id: String,
    acknowledged: bool,
}

impl SnapshotKey {
    fn written_run_id(&self) -> Option<&str> {
        let write = self.write.get()?;
        write.acknowledged.then_some(write.run_id.as_str())
    }

    fn current(&self) -> bool {
        !self.retired.load(Ordering::Acquire) && self.expires > Instant::now()
    }

    fn operation_deadline(&self) -> Instant {
        self.expires.min(Instant::now() + OPERATION_BUDGET)
    }

    async fn verified_connection(&self, run_id: &str) -> Option<redis::aio::MultiplexedConnection> {
        if !self.current() {
            return None;
        }
        let verified = inspect(&self.cache.endpoint).await.ok()??.for_run(run_id)?;
        self.current().then_some(verified.connection)
    }

    async fn put(&self, bytes: Vec<u8>) {
        let mut attempted_run = None;
        let result = timeout_at(self.operation_deadline(), async {
            let VerifiedConnection {
                mut connection,
                run_id,
            } = inspect(&self.cache.endpoint).await.ok()??;
            let ttl = self.expires.saturating_duration_since(Instant::now());
            let ttl_ms = ttl.min(MAX_TTL).as_millis() as u64;
            if ttl_ms == 0 || !self.current() {
                return None;
            }
            attempted_run = Some(run_id);
            redis::cmd("PSETEX")
                .arg(&self.key)
                .arg(ttl_ms)
                .arg(bytes)
                .query_async::<redis::Value>(&mut connection)
                .await
                .ok()
        })
        .await;
        // A dropped response can leave the key in Valkey. Keep enough information
        // to try cleanup while withholding this value from all readers.
        if let Some(run_id) = attempted_run {
            let _ = self.write.set(WriteOutcome {
                run_id,
                acknowledged: matches!(result, Ok(Some(redis::Value::Okay))),
            });
        }
    }
}

impl Drop for SnapshotKey {
    fn drop(&mut self) {
        let Some(WriteOutcome { run_id, .. }) = self.write.take() else {
            return;
        };
        let Ok(runtime) = Handle::try_current() else {
            return;
        };
        let Ok(permit) = self.cache.operations.clone().try_acquire_owned() else {
            return;
        };
        let endpoint = self.cache.endpoint.clone();
        let key = std::mem::take(&mut self.key);
        runtime.spawn(async move {
            let _permit = permit;
            let _ = timeout(OPERATION_BUDGET, async {
                let VerifiedConnection { mut connection, .. } =
                    inspect(&endpoint).await.ok()??.for_run(&run_id)?;
                redis::cmd("UNLINK")
                    .arg(key)
                    .query_async::<usize>(&mut connection)
                    .await
                    .ok()
            })
            .await;
        });
    }
}

impl VerifiedConnection {
    fn for_run(self, run_id: &str) -> Option<Self> {
        (self.run_id == run_id).then_some(self)
    }
}

#[cfg(test)]
mod tests {
    use headquarter_protocol::firewall_activity::{
        ActivityEvent, ActivityRecord, ActivityTarget, ActivityTargetKind, ActivityTraffic,
    };
    use headquarter_protocol::firewall_policy::{
        PolicyCoverage, PolicyImageRule, PolicyMode, PolicyRevisions, PolicyRule,
        PolicyRuleDestinations, PolicyTarget, PolicyTargetKind,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::oneshot;

    use super::*;
    use crate::helpers::firewall_cache::tests::{admit, bulk, command, info};

    fn setup(listener: &TcpListener) -> Arc<ValkeyReadCache> {
        let address = listener.local_addr().unwrap();
        let url = FirewallValkeyUrl::parse(&format!("redis://headquarter:disposable@{address}/0"))
            .unwrap();
        ValkeyReadCache::new(url)
    }

    async fn wait_written(stored: &StoredSnapshot) {
        timeout(OPERATION_BUDGET, async {
            while stored.0.written_run_id().is_none() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    fn activity_page() -> ActivityHistoryPage {
        ActivityHistoryPage {
            generation: "activity:1".to_owned(),
            entries: vec![ActivityRecord {
                id: "activity:42".to_owned(),
                first: 12,
                last: 17,
                count: 2,
                event: ActivityEvent::Allowed {
                    traffic: ActivityTraffic {
                        target: ActivityTarget {
                            kind: ActivityTargetKind::Application,
                            id: "example".to_owned(),
                        },
                        incarnation: None,
                        destination: None,
                        domain: None,
                    },
                },
            }],
            recovered: false,
            has_older: false,
            can_read_changes: true,
        }
    }

    #[tokio::test]
    async fn activity_transport_accepts_only_complete_bounded_redacted_pages() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cache = setup(&listener);
        let mut page = activity_page();
        let expires = Instant::now() + Duration::from_secs(2);

        page.has_older = true;
        assert!(cache.store_activity(&page, expires).is_none());
        page.has_older = false;
        page.can_read_changes = false;
        assert!(cache.store_activity(&page, expires).is_none());
        page.can_read_changes = true;
        page.entries[0].first = 18;
        assert!(cache.store_activity(&page, expires).is_none());

        for (destination, domain, target) in [
            (
                Some("192.0.2.1".parse().unwrap()),
                None,
                "example".to_owned(),
            ),
            (
                None,
                Some("private.example".to_owned()),
                "example".to_owned(),
            ),
            (None, None, "x".repeat(MAX_ACTIVITY_REPLY_BYTES)),
        ] {
            let mut page = activity_page();
            let ActivityEvent::Allowed { traffic } = &mut page.entries[0].event else {
                unreachable!("fixture is an allowed activity record");
            };
            traffic.destination = destination;
            traffic.domain = domain;
            traffic.target.id = target;
            assert!(cache.store_activity(&page, expires).is_none());
        }

        let page = activity_page();
        let payload = serde_json::to_string(&page).unwrap();
        let canonical = payload.clone();
        let server = tokio::spawn(async move {
            let info = info();
            let mut socket = admit(&listener, &info).await;
            let put = command(&mut socket).await;
            assert_eq!(put.len(), 4);
            assert_eq!(put[0], "PSETEX");
            assert!(put[1].starts_with("hq:firewall:"));
            assert!((1..=2000).contains(&put[2].parse::<u64>().unwrap()));
            assert_eq!(put[3], canonical);
            socket.write_all(b"+OK\r\n").await.unwrap();
            drop(socket);

            let mut socket = admit(&listener, &info).await;
            assert_eq!(command(&mut socket).await, ["GET", &put[1]]);
            let mut response = String::new();
            bulk(&mut response, &canonical);
            socket.write_all(response.as_bytes()).await.unwrap();
            drop(socket);

            let mut socket = admit(&listener, &info).await;
            assert_eq!(command(&mut socket).await, ["UNLINK", &put[1]]);
            socket.write_all(b":1\r\n").await.unwrap();
        });

        let stored = cache.store_activity(&page, expires).unwrap();
        wait_written(&stored).await;
        assert!(stored.load_policy().await.is_none());
        let loaded = stored.load_activity().await.unwrap();
        assert_eq!(serde_json::to_string(&loaded).unwrap(), payload);
        stored.retire();
        assert!(stored.load_activity().await.is_none());
        drop(stored);
        timeout(OPERATION_BUDGET, server).await.unwrap().unwrap();
    }

    fn policy() -> PolicySnapshot {
        PolicySnapshot {
            revisions: PolicyRevisions {
                rules_revision: "policy:rules:1".to_owned(),
                status_revision: "policy:status:1".to_owned(),
                inventory_revision: None,
            },
            policy_version: 2,
            saved_policy_version: 2,
            with_destinations: false,
            rules: vec![PolicyRule {
                target: PolicyTarget {
                    kind: PolicyTargetKind::Application,
                    id: "example".to_owned(),
                },
                saved_mode: Some(PolicyMode::Limit),
                effective_mode: None,
                coverage: PolicyCoverage::Inactive,
                pending: false,
                reason: None,
                destinations: None,
            }],
            workloads: vec![],
            image_rules: vec![PolicyImageRule {
                repository: "fixture".to_owned(),
                saved_mode: Some(PolicyMode::Limit),
                pending: false,
                saved_sites: None,
            }],
        }
    }

    #[tokio::test]
    async fn policy_transport_accepts_only_valid_bounded_redacted_snapshots() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cache = setup(&listener);
        let policy = policy();
        let expires = Instant::now() + Duration::from_secs(2);

        let mut sensitive = policy.clone();
        let sites = Some(vec!["private.example".to_owned()]);
        sensitive.image_rules[0].saved_sites = sites.clone();
        assert!(cache.store_policy(&sensitive, expires).is_none());
        sensitive.image_rules[0].saved_sites = None;
        sensitive.rules[0].destinations = Some(PolicyRuleDestinations {
            saved_sites: sites.clone(),
            effective_sites: None,
            saved_networks: None,
            saved_skip_exit: Some(false),
        });
        assert!(cache.store_policy(&sensitive, expires).is_none());
        sensitive.with_destinations = true;
        sensitive.image_rules[0].saved_sites = sites;
        assert!(sensitive.validate().is_ok());
        assert!(cache.store_policy(&sensitive, expires).is_none());

        let mut invalid = policy.clone();
        invalid.revisions.rules_revision.clear();
        assert!(cache.store_policy(&invalid, expires).is_none());

        let mut oversized = policy.clone();
        oversized.image_rules = (0..600)
            .map(|index| PolicyImageRule {
                repository: format!("{index:03}/{}", "x".repeat(500)),
                saved_mode: Some(PolicyMode::Block),
                pending: false,
                saved_sites: None,
            })
            .collect();
        assert!(oversized.validate().is_ok());
        assert!(cache.store_policy(&oversized, expires).is_none());
        assert!(cache.store_policy(&policy, Instant::now()).is_none());

        let payload = serde_json::to_string(&policy).unwrap();
        let expected_size = payload.len();
        let server = tokio::spawn(async move {
            let info = info();
            let mut socket = admit(&listener, &info).await;
            let put = command(&mut socket).await;
            assert_eq!(put.len(), 4);
            assert_eq!(put[0], "PSETEX");
            assert!(put[1].starts_with("hq:firewall:"));
            assert!((1..=2000).contains(&put[2].parse::<u64>().unwrap()));
            assert_eq!(put[3], payload);
            socket.write_all(b"+OK\r\n").await.unwrap();
            drop(socket);

            let mut socket = admit(&listener, &info).await;
            assert_eq!(command(&mut socket).await, ["GET", &put[1]]);
            let mut response = String::new();
            bulk(&mut response, &payload);
            socket.write_all(response.as_bytes()).await.unwrap();
            drop(socket);

            let mut socket = admit(&listener, &info).await;
            assert_eq!(command(&mut socket).await, ["UNLINK", &put[1]]);
            socket.write_all(b":1\r\n").await.unwrap();
        });

        let stored = cache.store_policy(&policy, expires).unwrap();
        assert_eq!(stored.size(), expected_size);
        wait_written(&stored).await;
        assert_eq!(stored.load_status().await, None);
        assert_eq!(stored.load_policy().await, Some(policy));
        stored.retire();
        assert_eq!(stored.load_policy().await, None);
        drop(stored);
        timeout(OPERATION_BUDGET, server).await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn verified_round_trip_rejects_misses_and_unlinks_on_last_drop() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cache = setup(&listener);
        let status = FirewallStatus::new(true, false, "example:status:1".to_owned()).unwrap();
        let payload = serde_json::to_string(&status).unwrap();
        let expected_size = payload.len();
        let (ack, pending) = oneshot::channel();
        let server = tokio::spawn(async move {
            let info = info();
            let mut socket = admit(&listener, &info).await;
            let put = command(&mut socket).await;
            assert_eq!(put.len(), 4);
            assert_eq!(put[0], "PSETEX");
            let key = &put[1];
            let random = key.strip_prefix("hq:firewall:").unwrap();
            assert_eq!(random.len(), 32);
            assert!(random.bytes().all(|byte| byte.is_ascii_hexdigit()));
            assert_eq!(put[2], "60000");
            assert_eq!(put[3], payload);
            pending.await.unwrap();
            socket.write_all(b"+OK\r\n").await.unwrap();
            drop(socket);

            let mut valid = String::new();
            bulk(&mut valid, &payload);
            let mut corrupt = String::new();
            bulk(&mut corrupt, &payload.replace("example", "altered"));
            for response in [valid.as_str(), corrupt.as_str(), "$-1\r\n"] {
                let mut socket = admit(&listener, &info).await;
                assert_eq!(command(&mut socket).await, ["GET", key]);
                socket.write_all(response.as_bytes()).await.unwrap();
            }

            // A final check observes admission without making a payload request.
            let mut socket = admit(&listener, &info).await;
            assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);

            for untrusted in [
                info.replace(
                    "0123456789abcdef0123456789abcdef01234567",
                    "abcdef0123456789abcdef0123456789abcdef01",
                ),
                info.replace("aof_enabled:0", "aof_enabled:1"),
            ] {
                let mut socket = admit(&listener, &untrusted).await;
                assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
            }

            let mut socket = admit(&listener, &info).await;
            assert_eq!(command(&mut socket).await, ["UNLINK", key]);
            socket.write_all(b":1\r\n").await.unwrap();
        });

        let stored = cache
            .store_status(&status, Instant::now() + Duration::from_secs(90))
            .unwrap();
        assert_eq!(stored.size(), expected_size);
        assert_eq!(stored.load_status().await, None);
        ack.send(()).unwrap();
        wait_written(&stored).await;
        assert_eq!(stored.load_status().await, Some(status));
        assert_eq!(stored.load_status().await, None);
        assert_eq!(stored.load_status().await, None);
        assert!(stored.still_verified().await);
        assert_eq!(stored.load_status().await, None);
        assert!(!stored.still_verified().await);

        let last = stored.clone();
        assert!(stored.same(&last));
        drop(stored);
        assert!(!server.is_finished());
        drop(last);
        timeout(OPERATION_BUDGET, server).await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn retired_entry_does_not_send_a_queued_payload() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cache = setup(&listener);
        let status = FirewallStatus::new(false, false, "retired:status:1".to_owned()).unwrap();
        let server = tokio::spawn(async move {
            let mut socket = admit(&listener, &info()).await;
            assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
        });
        let stored = cache
            .store_status(&status, Instant::now() + Duration::from_secs(2))
            .unwrap();
        stored.retire();
        assert_eq!(stored.load_status().await, None);
        timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn timed_out_write_keeps_its_cleanup_guard_alive() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cache = setup(&listener);
        let status = FirewallStatus::new(false, false, "another:status:1".to_owned()).unwrap();
        let server = tokio::spawn(async move {
            let info = info();
            let mut socket = admit(&listener, &info).await;
            let put = command(&mut socket).await;
            assert_eq!(put[0], "PSETEX");
            // The request may have been applied even though no reply arrived.
            assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);

            let mut socket = admit(&listener, &info).await;
            assert_eq!(command(&mut socket).await, ["UNLINK", &put[1]]);
            socket.write_all(b":1\r\n").await.unwrap();
        });
        let stored = cache
            .store_status(&status, Instant::now() + Duration::from_secs(2))
            .unwrap();
        drop(stored);
        timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap();
    }
}

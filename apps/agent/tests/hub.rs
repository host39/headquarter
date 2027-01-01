//! The agent against the hub's real device listener over mutual TLS: it enrolls, waits for
//! approval, announces itself, reports, keeps polling (the heartbeat), survives a hub restart,
//! rotates its key when an administrator asks, and backs off once revoked. It also updates to a
//! signed release the hub mirrors (with a stand-in installer), refuses a release whose bytes the
//! hub changed, and a Read Only device refuses changes.
#![cfg(unix)]

use std::fs;
use std::io::{Cursor, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use flate2::Compression;
use flate2::write::GzEncoder;
use headquarter_agent::store::{KEY, Seal};
use headquarter_agent::system::platform;
use headquarter_agent::update::{HealthCheck, ISA, Install, Installer, Updater};
use headquarter_agent::{Agent, Config, Modules, Timing, enroll};
use headquarter_api::create_device_app;
use headquarter_api::helpers::hub_keys::HubKeyFiles;
use headquarter_api::helpers::limits::Network;
use headquarter_api::helpers::listener;
use headquarter_api::helpers::polls::Polls;
use headquarter_core::testing::{MemoryAccounts, MemoryApps, MemoryDevices};
use headquarter_core::{
    AgentService, AppService, Caller, CommandService, CommandState, Device, DeviceRepository,
    DeviceService, DeviceUpdate, HubKeys, Level, LogConfig, LogService, NewToken, Release,
    ReleaseRepository, ReleaseService, SharingUpdate, SystemClock, TelemetryService,
};
use headquarter_protocol::{
    Action, CapabilityId, FieldId, KeyHash, Keys, Outcome, Platform, Refusal, State, Token, Update,
};
use jiff::Timestamp;
use minisign::{KeyAlgorithm, KeyPair};
use tokio::net::TcpListener;
use tokio::runtime::Runtime;
use uuid::Uuid;

/// The hub on its own runtime, so dropping the runtime ends every connection like a restart.
struct Hub {
    runtime: Option<Runtime>,
    address: SocketAddr,
    keys: Arc<HubKeyFiles>,
    devices: DeviceService,
    repository: Arc<MemoryDevices>,
    polls: Arc<Polls>,
    admin: Caller,
    /// Signs the test releases; the hub and the agent trust its public key.
    signer: KeyPair,
}

impl Hub {
    fn start(directory: &Path) -> Self {
        let keys = Arc::new(
            HubKeyFiles::open(&directory.join("hub-key.der"), provider()).expect("hub key"),
        );
        let repository = Arc::new(MemoryDevices::default());
        let devices = DeviceService::new(
            repository.clone(),
            Arc::new(MemoryAccounts::default()),
            Arc::new(SystemClock),
            keys.clone(),
        );
        let mut hub = Self {
            runtime: None,
            address: SocketAddr::from(([127, 0, 0, 1], 0)),
            keys,
            devices,
            repository,
            polls: Arc::default(),
            admin: Caller::Account {
                id: Uuid::now_v7(),
                level: Level::Administrator,
            },
            signer: KeyPair::generate_unencrypted_keypair(KeyAlgorithm::Ed25519).expect("pair"),
        };
        hub.serve();
        hub
    }

    /// Starts the device listener on a new runtime, on the same port after the first start.
    fn serve(&mut self) {
        let runtime = Runtime::new().expect("runtime");
        let clock = Arc::new(SystemClock);
        // A one second wait keeps idle polls short.
        let agent = AgentService::new(
            self.repository.clone(),
            Arc::new(MemoryAccounts::default()),
            clock.clone(),
            self.keys.clone(),
            1,
        );
        let telemetry =
            TelemetryService::new(self.repository.clone(), self.repository.clone(), clock, 1);
        let logs = LogService::new(
            self.repository.clone(),
            self.repository.clone(),
            None,
            Arc::new(SystemClock),
            LogConfig::default(),
        );
        let app = create_device_app(
            agent,
            self.devices.clone(),
            telemetry,
            self.releases(),
            logs,
            AppService::new(Arc::new(MemoryApps::default()), Arc::new(SystemClock), None),
            self.polls.clone(),
        );
        let tls = Arc::new(listener::tls(provider(), self.keys.clone()).expect("tls"));
        let networks: Arc<[Network]> = Arc::from(Network::list("127.0.0.0/8").expect("networks"));
        let address = self.address;
        let firewall = self.polls.firewall.clone();
        self.address = runtime.block_on(async move {
            let socket = TcpListener::bind(address).await.expect("bind");
            let address = socket.local_addr().expect("address");
            tokio::spawn(listener::serve(
                socket,
                tls,
                networks,
                Arc::from([]),
                Default::default(),
                app,
                firewall,
            ));
            address
        });
        self.runtime = Some(runtime);
    }

    /// Stops the hub, dropping every connection and held poll, and starts it again.
    fn restart(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_timeout(Duration::from_secs(1));
        }
        thread::sleep(Duration::from_millis(300));
        self.serve();
    }

    fn block_on<T>(&self, future: impl Future<Output = T>) -> T {
        self.runtime.as_ref().expect("running").block_on(future)
    }

    fn token(&self) -> Token {
        let input = NewToken {
            name: Some("Server".to_owned()),
            platform: Some(platform()),
            ..NewToken::default()
        };
        self.block_on(self.devices.create_token(&self.admin, input))
            .expect("token")
            .0
    }

    fn device(&self, id: Uuid) -> Device {
        self.block_on(self.repository.get(id))
            .expect("read")
            .expect("device")
    }

    fn pin(&self) -> KeyHash {
        self.keys.pins().current
    }

    fn release_keys(&self) -> Keys {
        Keys::parse(&self.signer.pk.to_box().expect("box").into_string()).expect("keys")
    }

    fn releases(&self) -> ReleaseService {
        ReleaseService::new(
            self.repository.clone(),
            Arc::new(SystemClock),
            self.release_keys(),
        )
    }

    /// Signs release `version` with the artifact this computer installs, holding
    /// `agent <version>`, and imports it. With `tamper`, the hub then serves other bytes than the release signed.
    fn publish(&self, version: &str, tamper: bool) {
        let agent = format!("agent {version}").into_bytes();
        let (kind, arch, file, bytes) = match install(Path::new("")) {
            Install::Pkg { arch } => {
                let file = format!("headquarter-agent-{version}-{arch}.pkg");
                ("pkg", Some(arch), file, agent)
            }
            _ => {
                let file = format!("headquarter-agent-{version}-{ISA}.tar.gz");
                ("tarball", None, file, tarball(version, &agent))
            }
        };
        let manifest = serde_json::to_vec(&serde_json::json!({
            "name": "headquarter-agent",
            "version": version,
            "artifacts": [{"file": file, "kind": kind, "isa": ISA, "arch": arch, "target": "t",
                           "sha256": sha256(&bytes), "size": bytes.len()}]
        }))
        .expect("json");
        let signature = minisign::sign(
            None,
            &self.signer.sk,
            Cursor::new(&manifest),
            Some("t"),
            None,
        )
        .expect("sign")
        .into_string();
        let release: Release = self
            .block_on(self.releases().import(
                manifest,
                signature,
                vec![(file.clone(), bytes.clone())],
            ))
            .expect("imported");
        if tamper {
            let mut bytes = bytes;
            let last = bytes.len() - 1;
            bytes[last] ^= 1;
            self.block_on(self.repository.insert_release(&release, &[(file, bytes)]))
                .expect("tampered");
        }
    }
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

fn timing() -> Timing {
    Timing {
        backoff: Duration::from_millis(50),
        network: Duration::from_millis(300),
        refused: Duration::from_millis(300),
        spread: Duration::ZERO,
    }
}

fn config(hub: SocketAddr, state: &Path) -> Config {
    write_config(serde_json::json!({
        "hub": hub.to_string(),
        "state": state,
        "log": "debug",
    }))
}

/// Writes the config next to `json["state"]` and loads it.
fn write_config(json: serde_json::Value) -> Config {
    let state = PathBuf::from(json["state"].as_str().expect("state"));
    let path = state.with_extension("json");
    fs::write(&path, json.to_string()).expect("config");
    Config::load(&path).expect("valid config")
}

/// Waits up to ten seconds for `check`.
fn eventually(what: &str, mut check: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !check() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(50));
    }
}

struct Running {
    stop: Arc<AtomicBool>,
    thread: thread::JoinHandle<()>,
}

/// Starts the agent on its own thread, as the binary runs it.
fn run(config: Config) -> Running {
    run_with(config, Modules::builtin, Keys::builtin())
}

fn run_with(
    config: Config,
    modules: impl FnOnce(&Config) -> Modules + Send + 'static,
    keys: Keys,
) -> Running {
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    let thread = thread::spawn(move || {
        let mut agent = Agent::start_with(config, modules, timing(), keys).expect("start");
        agent.run(&flag);
    });
    Running { stop, thread }
}

/// How the updater installs on this computer: the package on a Mac, the file at `binary` elsewhere.
fn install(binary: &Path) -> Install {
    match platform() {
        Platform::MacOs => Install::detect(Platform::MacOs, Path::new("/")).expect("a Mac"),
        _ => Install::File {
            binary: binary.to_owned(),
        },
    }
}

fn temporary() -> PathBuf {
    std::env::temp_dir().join(format!("hq-agent-e2e-{}", Uuid::now_v7()))
}

#[cfg(all(feature = "palladium", target_os = "linux"))]
fn fake_firewall(
    socket: &Path,
    exchanges: Vec<(serde_json::Value, serde_json::Value)>,
) -> thread::JoinHandle<()> {
    use std::io::{BufRead, BufReader};
    use std::os::unix::net::UnixListener;

    let listener = UnixListener::bind(socket).expect("Palladium socket");
    listener.set_nonblocking(true).expect("nonblocking accept");
    thread::spawn(move || {
        for (expected, result) in exchanges {
            let mut stream = None;
            eventually("the local firewall request", || {
                match listener.accept() {
                    Ok((connection, _)) => stream = Some(connection),
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => return false,
                    Err(error) => panic!("accept firewall request: {error}"),
                }
                true
            });
            let mut stream = stream.expect("socket accepted");
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut request = String::new();
            BufReader::new(&mut stream).read_line(&mut request).unwrap();
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&request).unwrap(),
                expected
            );
            writeln!(
                stream,
                "{}",
                serde_json::json!({"ok": true, "result": result})
            )
            .unwrap();
        }
    })
}

#[cfg(all(feature = "palladium", target_os = "linux"))]
#[test]
fn reads_local_firewall_status_on_the_held_poll_connection() {
    use headquarter_api::helpers::firewall_reads::DeviceStamp;
    use headquarter_protocol::{FirewallStatus, FirewallStatusResult};
    use serde_json::json;

    let directory = temporary();
    fs::create_dir_all(&directory).expect("directory");
    let hub = Hub::start(&directory);
    let socket = directory.join("firewall.sock");
    let daemon = fake_firewall(
        &socket,
        vec![(
            json!({"version": 2, "op": "status"}),
            json!({"on":true,"enforcing":false,"status_revision":"fixture:status:1","activity_generation":"local-only"}),
        )],
    );
    let config = write_config(serde_json::json!({
        "hub": hub.address.to_string(),
        "state": directory.join("state"),
        "palladium_socket": socket,
        "read_only": true,
    }));
    let enrolled = enroll(&config, &mut Modules::builtin(&config), hub.token()).expect("enrolled");
    hub.block_on(hub.devices.approve(&hub.admin, enrolled.device))
        .expect("approved");
    assert!(hub.device(enrolled.device).supported.is_empty());
    let management = hub.block_on(
        hub.devices
            .authorize_firewall_management(&hub.admin, enrolled.device),
    );
    assert_eq!(
        management.expect_err("read-only device").code(),
        "DEVICE_STATE"
    );
    let running = run(config);
    let mut read = None;
    eventually("a live firewall poll", || {
        let device = hub.device(enrolled.device);
        read = DeviceStamp::eligible(&device).and_then(|stamp| {
            hub.polls
                .firewall
                .start_status(enrolled.device, stamp, None, false)
                .ok()
        });
        read.is_some()
    });
    let delivered = hub.block_on(read.expect("started read").response(async || true));
    let result = delivered.and_then(|delivery| delivery.into_fresh_result());
    running.stop.store(true, Ordering::Relaxed);
    running.thread.join().expect("agent stopped");
    daemon.join().expect("daemon fixture completed");
    drop(hub);
    fs::remove_dir_all(directory).expect("remove test directory");
    assert_eq!(
        result,
        Some(FirewallStatusResult::Available(
            FirewallStatus::new(true, false, "fixture:status:1".to_owned()).unwrap(),
        )),
    );
}

#[cfg(all(feature = "palladium", target_os = "linux"))]
fn policy_daemon(
    socket: &Path,
    target_id: &str,
    saved_mode: headquarter_protocol::firewall_policy::PolicyMode,
    effective_mode: Option<headquarter_protocol::firewall_policy::PolicyMode>,
    with_destinations: bool,
) -> thread::JoinHandle<()> {
    use serde_json::json;

    let mut capabilities = json!({
        "version":2,"device":format!("daemon:{target_id}"),"grant_generation":"grant:1",
        "permissions":["policy.read"],"operations":["capabilities","rules","workloads"],
        "revisions":{"rules_revision":"rules:1","status_revision":"status:1"},
        "cache":{"enabled":false,"status_ttl_seconds":0,"rules_ttl_seconds":0,
            "activity_ttl_seconds":0,"max_memory_mb":0,"generation":"cache:1"}
    });
    let mut grants = json!(["policy.read"]);
    if with_destinations {
        grants = json!(["policy.read", "destinations.read"]);
        capabilities["permissions"] = grants.clone();
        capabilities["operations"]
            .as_array_mut()
            .unwrap()
            .push(json!("export"));
    }
    let request = |op| json!({"version":2,"op":op,"session":"policy-test"});
    let target = json!({"kind":"application","id":target_id});
    let coverage = if effective_mode.is_some() {
        "active"
    } else {
        "inactive"
    };
    let mut replies = vec![
        (
            json!({"version":2,"op":"open_scoped_session","grants":grants}),
            json!({"session":"policy-test"}),
        ),
        (request("capabilities"), capabilities.clone()),
        (
            request("rules"),
            json!({"rules_revision":"rules:1","status_revision":"status:1",
            "policy_version":1,"saved_policy_version":1,"inventory_revision":null,
            "rules":[{"target":target,"saved_mode":saved_mode,"effective_mode":effective_mode,
                "coverage":coverage,"pending":false,"sites":["local-only.test"]}]}),
        ),
        (
            request("workloads"),
            json!({"rules_revision":"rules:1","status_revision":"status:1",
            "workloads":[{"target":target,"display_name":"Mail worker"}]}),
        ),
    ];
    if with_destinations {
        replies[2].1["rules"][0]["effective_sites"] = json!(["local-only.test"]);
        replies.push((
            request("export"),
            json!({"version":2,"containers":[],
            "policy":{"apps":[{"app":target_id,"mode":saved_mode,"sites":["local-only.test"]}]}}),
        ));
    }
    replies.extend([
        (request("capabilities"), capabilities),
        (request("close_session"), json!({"closed":true})),
    ]);
    fake_firewall(socket, replies)
}

#[cfg(all(feature = "palladium", target_os = "linux"))]
#[test]
fn reads_local_firewall_policy_with_its_own_opt_in() {
    use headquarter_api::helpers::firewall_reads::DeviceStamp;
    use headquarter_protocol::firewall_policy::{FirewallPolicyResult, PolicyMode};
    use serde_json::json;

    let directory = temporary();
    fs::create_dir_all(&directory).expect("directory");
    let hub = Hub::start(&directory);
    let socket = directory.join("firewall.sock");
    let daemon = policy_daemon(&socket, "mail-worker", PolicyMode::Block, None, false);
    let config = write_config(json!({
        "hub":hub.address.to_string(),"state":directory.join("state"),"palladium_policy_socket":socket
    }));
    let enrolled = enroll(&config, &mut Modules::builtin(&config), hub.token()).expect("enrolled");
    hub.block_on(hub.devices.approve(&hub.admin, enrolled.device))
        .expect("approved");
    let running = run(config);
    let mut read = None;
    eventually("an opted-in policy poll", || {
        let device = hub.device(enrolled.device);
        let Some(stamp) = DeviceStamp::eligible(&device) else {
            return false;
        };
        assert!(
            hub.polls
                .firewall
                .start_status(enrolled.device, stamp, None, false)
                .is_err()
        );
        let authority = hub
            .block_on(hub.devices.authorize_firewall_read(
                &hub.admin,
                enrolled.device,
                headquarter_core::FirewallReadKind::Policy,
            ))
            .expect("fixture policy authority");
        read = hub
            .polls
            .firewall
            .start_policy(enrolled.device, stamp, None, false, authority, false)
            .ok()
            .map(|read| (read, authority));
        read.is_some()
    });
    let (read, authority) = read.expect("started policy read");
    let delivered = hub.block_on(read.response(async || true));
    let result = delivered.and_then(|delivery| delivery.into_policy_result(authority, false));
    running.stop.store(true, Ordering::Relaxed);
    running.thread.join().expect("agent stopped");
    daemon.join().expect("daemon fixture completed");
    drop(hub);
    fs::remove_dir_all(directory).expect("remove test directory");
    assert!(matches!(result, Some(FirewallPolicyResult::Available(_))));
    let data = serde_json::to_value(result).unwrap();
    assert_eq!(data["snapshot"]["rules"][0]["saved_mode"], "block");
    assert!(data["snapshot"]["rules"][0]["effective_mode"].is_null());
    assert_eq!(
        data["snapshot"]["workloads"][0]["display_name"],
        "Mail worker"
    );
    assert!(!data.to_string().contains("local-only.test"));
}

#[cfg(all(feature = "palladium", target_os = "linux"))]
#[test]
fn previews_firewall_policy_over_the_live_agent_connection() {
    use headquarter_api::helpers::firewall_management::ManagementBinding;
    use headquarter_api::helpers::firewall_reads::DeviceStamp;
    use headquarter_protocol::firewall_management::{
        PolicyPreviewOutcome, PolicyPreviewReason, PolicyRulePreview, PolicyRulePreviewResult,
    };
    use serde_json::json;

    let directory = temporary();
    fs::create_dir_all(&directory).expect("directory");
    let hub = Hub::start(&directory);
    let socket = directory.join("preview.sock");
    let proposal = json!({
        "target":{"kind":"container","id":"fixture-container"},
        "expected_revision":"rule:7","expected_incarnation":"instance:2",
        "rule":{"mode":"limit","sites":["preview-marker.example.test"]}
    });
    let query: PolicyRulePreview = serde_json::from_value(proposal.clone()).unwrap();
    let mut validate = proposal;
    validate["version"] = json!(2);
    validate["op"] = json!("validate");
    validate["session"] = json!("preview-token");
    let daemon = fake_firewall(
        &socket,
        vec![
            (
                json!({"version":2,"op":"open_scoped_session","grants":["policy.manage"]}),
                json!({"session":"preview-token"}),
            ),
            (
                validate,
                json!({"can_activate":false,"reason":"first_packet_unverified"}),
            ),
            (
                json!({"version":2,"op":"close_session","session":"preview-token"}),
                json!({"closed":true}),
            ),
        ],
    );
    let state = directory.join("state");
    let spool = directory.join("spool");
    fs::create_dir(&spool).expect("spool directory");
    let config = write_config(json!({
        "hub":hub.address.to_string(),"state":state,"spool":spool,
        "palladium_policy_preview_socket":socket
    }));
    let enrolled = enroll(&config, &mut Modules::default(), hub.token()).expect("enrolled");
    hub.block_on(hub.devices.approve(&hub.admin, enrolled.device))
        .expect("approved");
    let running = run_with(config, |_| Modules::default(), Keys::builtin());
    let authorize = || {
        hub.devices
            .authorize_firewall_management(&hub.admin, enrolled.device)
    };
    let session = Uuid::now_v7();
    let mut pending = None;
    eventually("an opted-in firewall preview poll", || {
        let Some(stamp) = DeviceStamp::eligible(&hub.device(enrolled.device)) else {
            return false;
        };
        let authority = hub.block_on(authorize()).expect("management authority");
        let binding = ManagementBinding { session, authority };
        pending = hub
            .polls
            .firewall
            .start_preview(enrolled.device, stamp, binding, query.clone())
            .ok()
            .map(|read| (read, stamp, binding));
        pending.is_some()
    });
    let (read, stamp, binding) = pending.expect("started policy preview");
    let result = hub
        .block_on(read.response(async || authorize().await.ok() == Some(binding.authority)))
        .and_then(|delivery| delivery.into_preview_result(stamp, binding));
    running.stop.store(true, Ordering::Relaxed);
    running.thread.join().expect("agent stopped");
    daemon
        .join()
        .expect("the adapter closed its preview session");
    assert_eq!(
        result,
        Some(PolicyPreviewOutcome::Available(PolicyRulePreviewResult {
            can_activate: false,
            reason: Some(PolicyPreviewReason::FirstPacketUnverified),
        }))
    );
    for path in [state, spool] {
        assert_no_policy_markers(&path, &["preview-marker.example.test"]);
    }
    drop(hub);
    fs::remove_dir_all(directory).expect("remove test directory");
}

#[cfg(all(feature = "palladium", target_os = "linux"))]
#[test]
fn keeps_same_named_firewall_workloads_on_their_own_device_connections() {
    use headquarter_api::helpers::firewall_reads::DeviceStamp;
    use headquarter_core::FirewallReadKind;
    use headquarter_protocol::firewall_policy::{FirewallPolicyResult, PolicyMode};
    use serde_json::json;

    let directory = temporary();
    fs::create_dir_all(&directory).expect("directory");
    let hub = Hub::start(&directory);
    let targets = [
        "fixture-policy-mail-worker-first",
        "fixture-policy-mail-worker-second",
    ];
    let modes = [PolicyMode::Limit, PolicyMode::Allow];
    let hosts = ["first", "second"].map(|host| directory.join(host));
    let start_host = |index: usize| {
        let host = &hosts[index];
        let spool = host.join("spool");
        fs::create_dir_all(&spool).expect("private test spool");
        let socket = host.join("firewall.sock");
        let daemon = policy_daemon(
            &socket,
            targets[index],
            modes[index],
            Some(modes[index]),
            index == 0,
        );
        let config = write_config(json!({
            "hub":hub.address.to_string(),"state":host.join("state"),"spool":spool,
            "palladium_policy_socket":socket
        }));
        let enrolled = enroll(&config, &mut Modules::default(), hub.token()).expect("enrolled");
        hub.block_on(hub.devices.approve(&hub.admin, enrolled.device))
            .expect("approved");
        (
            enrolled.device,
            run_with(config, |_| Modules::default(), Keys::builtin()),
            daemon,
        )
    };
    let (first, first_agent, first_daemon) = start_host(0);
    let (second, second_agent, second_daemon) = start_host(1);
    assert_ne!(first, second);
    assert_ne!(hub.device(first).key, hub.device(second).key);

    let session = Uuid::now_v7();
    let caller = hub.admin.id().expect("administrator");
    let authorize = |device| {
        hub.devices
            .authorize_firewall_read(&hub.admin, device, FirewallReadKind::Policy)
    };
    let start_read = |device| {
        let mut read = None;
        eventually("the device's held Policy poll", || {
            let Some(stamp) = DeviceStamp::eligible(&hub.device(device)) else {
                return false;
            };
            let authority = hub.block_on(authorize(device)).expect("Policy authority");
            read = hub
                .polls
                .firewall
                .start_policy(
                    device,
                    stamp,
                    Some((caller, session)),
                    false,
                    authority,
                    device == first,
                )
                .ok()
                .map(|read| (read, authority));
            read.is_some()
        });
        read.expect("started Policy read")
    };
    let (first_read, first_authority) = start_read(first);
    let (second_read, second_authority) = start_read(second);
    let (first_result, second_result) = hub.block_on(async {
        tokio::join!(
            first_read.response(async || authorize(first).await.ok() == Some(first_authority)),
            second_read.response(async || authorize(second).await.ok() == Some(second_authority)),
        )
    });
    let results = [(first, first_result), (second, second_result)].map(|(device, result)| {
        let authority = hub.block_on(authorize(device)).expect("delivery authority");
        result.and_then(|delivery| delivery.into_policy_result(authority, false))
    });
    for agent in [&first_agent, &second_agent] {
        agent.stop.store(true, Ordering::Relaxed);
    }
    for agent in [first_agent, second_agent] {
        agent.thread.join().expect("agent stopped");
    }
    for daemon in [first_daemon, second_daemon] {
        daemon.join().expect("daemon fixture completed");
    }
    for (index, result) in results.into_iter().enumerate() {
        let Some(FirewallPolicyResult::Available(snapshot)) = result else {
            panic!("expected a Policy snapshot for host {index}: {result:?}");
        };
        let [rule] = snapshot.rules.as_slice() else {
            panic!("expected one local rule")
        };
        let [workload] = snapshot.workloads.as_slice() else {
            panic!("expected one local workload")
        };
        assert_eq!(workload.display_name, "Mail worker");
        assert_eq!(workload.target.id, targets[index]);
        assert_eq!(rule.target, workload.target);
        assert_eq!(rule.saved_mode, Some(modes[index]));
        assert_eq!(rule.effective_mode, Some(modes[index]));
        assert_eq!(snapshot.with_destinations, index == 0);
        if index == 0 {
            let destinations = rule.destinations.as_ref().expect("confirmed destinations");
            assert_eq!(
                destinations.saved_sites.as_deref().unwrap(),
                ["local-only.test"]
            );
            assert_eq!(destinations.effective_sites, destinations.saved_sites);
        } else {
            assert!(rule.destinations.is_none());
        }
    }
    for host in hosts {
        for path in [host.join("state"), host.join("spool")] {
            assert_no_policy_markers(&path, &[targets[0], targets[1], "local-only.test"]);
        }
    }
    drop(hub);
    fs::remove_dir_all(directory).expect("remove test directory");
}

#[cfg(all(feature = "palladium", target_os = "linux"))]
fn assert_no_policy_markers(directory: &Path, markers: &[&str]) {
    for entry in fs::read_dir(directory).expect("list agent files") {
        let entry = entry.expect("agent directory entry");
        let kind = entry.file_type().expect("agent file type");
        if kind.is_dir() {
            assert_no_policy_markers(&entry.path(), markers);
        } else if kind.is_file() {
            let bytes = fs::read(entry.path()).expect("read agent file");
            for marker in markers {
                assert!(
                    !entry.file_name().to_string_lossy().contains(marker)
                        && !bytes
                            .windows(marker.len())
                            .any(|window| window == marker.as_bytes()),
                    "Policy workload appeared in {}",
                    entry.path().display()
                );
            }
        }
    }
}

#[cfg(all(feature = "palladium", target_os = "linux"))]
#[test]
fn agent_reads_retained_activity_and_closes_the_local_view() {
    use headquarter_api::helpers::firewall_reads::{ActivityRequest, DeviceStamp};
    use headquarter_protocol::firewall_activity::{
        ActivityFilter, ActivityProjection, ActivityQuery, FirewallActivityResult,
    };
    use serde_json::json;

    let directory = temporary();
    fs::create_dir_all(&directory).expect("directory");
    let hub = Hub::start(&directory);
    let socket = directory.join("activity.sock");
    let request = |op| json!({"version":2,"op":op,"session":"activity-test"});
    let mut page = request("activity");
    page["limit"] = json!(1);
    let mut delta = request("activity_changes");
    delta["limit"] = json!(1);
    delta["cursor"] = json!("local-changes");
    let daemon = fake_firewall(
        &socket,
        vec![
            (
                json!({"version":2,"op":"open_scoped_session","grants":["activity.read"]}),
                json!({"session":"activity-test"}),
            ),
            (
                request("capabilities"),
                json!({"version":2,"device":"fixture","grant_generation":"grants:1",
                "permissions":["activity.read"],"operations":["capabilities","activity","activity_changes"],
                "revisions":{"activity_generation":"fixture:activity:1"},
                "cache":{"enabled":false,"generation":"cache:1","status_ttl_seconds":0,
                    "rules_ttl_seconds":0,"activity_ttl_seconds":0,"max_memory_mb":0}}),
            ),
            (
                page,
                json!({"generation":"fixture:activity:1","entries":[{
            "id":"3","first":1,"last":1,"count":1,"kind":"change","change":"rules"
        }],"older_cursor":null,"changes_cursor":"local-changes"}),
            ),
            (
                delta,
                json!({"generation":"fixture:activity:1","upserts":[],"deleted":["3"],"changes_cursor":"local-next","has_more":false}),
            ),
            (request("close_session"), json!({"closed":true})),
        ],
    );
    let config = write_config(json!({
        "hub":hub.address.to_string(), "state":directory.join("state"), "palladium_activity_socket":socket
    }));
    let enrolled = enroll(&config, &mut Modules::builtin(&config), hub.token()).expect("enrolled");
    hub.block_on(hub.devices.approve(&hub.admin, enrolled.device))
        .expect("approved");
    let running = run(config);
    let caller = hub.admin.id().expect("fixture administrator");
    let session = uuid::Uuid::now_v7();
    let read = |receipt, query: ActivityQuery| {
        let mut read = None;
        eventually("an opted-in activity poll", || {
            let device = hub.device(enrolled.device);
            let Some(stamp) = DeviceStamp::eligible(&device) else {
                return false;
            };
            let authority = hub
                .block_on(hub.devices.authorize_firewall_read(
                    &hub.admin,
                    enrolled.device,
                    headquarter_core::FirewallReadKind::Activity,
                ))
                .expect("fixture Activity authority");
            read = hub
                .polls
                .firewall
                .start_activity(
                    enrolled.device,
                    stamp,
                    ActivityRequest {
                        caller,
                        session,
                        authority,
                        receipt,
                        query: query.clone(),
                        container: None,
                    },
                )
                .ok()
                .map(|read| (read, authority));
            read.is_some()
        });
        let (read, authority) = read.expect("started activity read");
        hub.block_on(read.response(async || true))
            .and_then(|delivery| delivery.into_activity_result(authority))
            .unwrap()
    };
    let first = read(
        None,
        ActivityQuery::Start {
            filter: ActivityFilter::default(),
            projection: ActivityProjection::Redacted,
            limit: 1,
        },
    );
    assert!(matches!(first.result, FirewallActivityResult::Page(page) if page.entries.len() == 1));
    let delta = read(first.receipt, ActivityQuery::Incremental { limit: 1 });
    assert!(
        matches!(delta.result, FirewallActivityResult::Changes(changes) if changes.deleted == ["3"])
    );
    let closed = read(delta.receipt, ActivityQuery::Close {});
    assert!(matches!(closed.result, FirewallActivityResult::Closed));
    assert!(closed.receipt.is_none());
    running.stop.store(true, Ordering::Relaxed);
    running.thread.join().expect("agent stopped");
    daemon.join().expect("daemon closed the scoped view");
    drop(hub);
    fs::remove_dir_all(directory).expect("remove test directory");
}

#[test]
fn enrolls_reports_survives_a_restart_rotates_and_stops_when_revoked() {
    let directory = temporary();
    fs::create_dir_all(&directory).expect("directory");
    let mut hub = Hub::start(&directory);
    let config = config(hub.address, &directory.join("state"));

    // A token that pins another hub fails the handshake and leaves nothing behind.
    let mut wrong = hub.token();
    wrong.pin = KeyHash([9; 32]);
    assert!(enroll(&config, &mut Modules::builtin(&config), wrong).is_err());
    assert_eq!(config.store().expect("store").load().expect("load"), None);

    let enrolled = enroll(&config, &mut Modules::builtin(&config), hub.token()).expect("enrolled");
    assert_eq!(enrolled.state, State::Pending);
    assert_eq!(enrolled.settings.pins, vec![hub.pin()]);
    let id = enrolled.device;
    let device = hub.device(id);
    let store = config.store().expect("store");
    let key = store.read(KEY).expect("read").expect("key");
    let identity = headquarter_agent::identity::Identity::load(key).expect("identity");
    assert_eq!(device.key, identity.key);

    let running = run(config.clone());

    // Pending: the agent polls (last seen moves) but sends nothing else.
    let enrolled_at = device.last_seen_at;
    eventually("a heartbeat while pending", || {
        hub.device(id).last_seen_at > enrolled_at
    });
    assert!(hub.repository.readings(id).is_empty());

    hub.block_on(hub.devices.approve(&hub.admin, id))
        .expect("approved");
    hub.polls.wake(id);
    eventually("the first report", || {
        hub.repository.readings(id).contains_key(&FieldId::Hostname)
    });
    let device = hub.device(id);
    assert_eq!(device.agent, headquarter_agent::VERSION);
    assert!(device.device_policy.fields.contains(&FieldId::Uptime));
    assert!(device.device_policy.capabilities.is_empty());
    // Only fields the device can read and the owner shares; nothing the machine lacks.
    let readings = hub.repository.readings(id);
    let effective = device.effective();
    assert!(
        readings
            .keys()
            .all(|field| effective.fields.contains(field))
    );
    assert!(
        device
            .device_policy
            .unavailable
            .iter()
            .all(|field| !readings.contains_key(field))
    );

    // The hub goes away and comes back on the same port; the agent reconnects by itself.
    hub.restart();
    let restarted: Timestamp = Timestamp::now();
    eventually("a heartbeat after the restart", || {
        hub.device(id).last_seen_at > restarted
    });

    // An administrator asks for a new device key.
    let old_key = hub.device(id).key;
    hub.block_on(hub.devices.rotate_key(&hub.admin, id))
        .expect("rotation requested");
    hub.polls.wake(id);
    eventually("the rotated key in use", || {
        let device = hub.device(id);
        device.key != old_key && device.rotation_requested_at.is_none()
    });
    eventually("the key file replaced", || {
        let stored = store.read(KEY).expect("read").expect("key");
        let rotated = headquarter_agent::identity::Identity::load(stored).expect("identity");
        rotated.key == hub.device(id).key
            && store
                .read(headquarter_agent::store::NEXT_KEY)
                .expect("read")
                .is_none()
    });

    // Revoked: the agent is refused and keeps backing off without ending.
    hub.block_on(hub.devices.revoke(&hub.admin, id))
        .expect("revoked");
    hub.polls.wake(id);
    let revoked_seen = hub.device(id).last_seen_at;
    thread::sleep(Duration::from_millis(800));
    assert!(!running.thread.is_finished());
    assert!(hub.device(id).last_seen_at <= revoked_seen + jiff::SignedDuration::from_secs(1));

    running.stop.store(true, Ordering::Relaxed);
    running.thread.join().expect("agent thread");
    drop(hub);
    fs::remove_dir_all(&directory).expect("cleanup");
}

#[test]
fn updates_through_the_hub_refuses_a_tampered_artifact_and_a_read_only_device() {
    let directory = temporary();
    fs::create_dir_all(&directory).expect("directory");
    let hub = Hub::start(&directory);
    let config = write_config(serde_json::json!({
        "hub": hub.address.to_string(),
        "state": directory.join("state"),
        "spool": directory.join("spool"),
        "updater": directory.join("updater"),
        "log": "debug",
        "capabilities": ["agent.update"],
    }));
    let paths = config.updates();
    let enrolled = enroll(&config, &mut Modules::builtin(&config), hub.token()).expect("enrolled");
    let id = enrolled.device;
    assert!(
        hub.device(id)
            .device_policy
            .capabilities
            .contains(&CapabilityId::AgentUpdate)
    );
    hub.block_on(hub.devices.approve(&hub.admin, id))
        .expect("approved");
    let keys = hub.release_keys();
    let running = run_with(config, Modules::builtin, keys.clone());

    let clock = Arc::new(SystemClock);
    let commands = CommandService::new(
        hub.repository.clone(),
        Arc::new(MemoryAccounts::default()),
        clock.clone(),
    );
    let telemetry = TelemetryService::new(hub.repository.clone(), hub.repository.clone(), clock, 1);
    // The administrator owns this server, so they turn the capability on as its owner.
    let sharing = SharingUpdate {
        capabilities: [("agent.update".to_owned(), true)].into(),
        ..SharingUpdate::default()
    };
    hub.block_on(telemetry.share(&hub.admin, id, sharing))
        .expect("shared");
    hub.polls.wake(id);
    let update = |version: &str| {
        Action::AgentUpdate(Update {
            version: version.to_owned(),
        })
    };
    let state = |command: Uuid| {
        hub.block_on(commands.get(&hub.admin, command))
            .expect("command")
    };

    // A Mac rolls back with the package of the running release, so the hub has that one too.
    if platform() == Platform::MacOs {
        hub.publish(headquarter_agent::VERSION, false);
    }
    // The hub has 0.1.0: the agent downloads and checks it and asks the updater to install it.
    hub.publish("0.1.0", false);
    let sent = hub
        .block_on(commands.send(&hub.admin, &[id], update("0.1.0")))
        .expect("sent")
        .remove(0);
    hub.polls.wake(id);
    eventually("the update request", || {
        paths.spool.join("request.json").exists()
    });
    assert_eq!(state(sent.id).state, CommandState::Sent);
    // The updater installs it and the new agent comes back; the outcome reaches the hub.
    fs::write(directory.join("installed-agent"), b"agent 0.0.0").expect("installed agent");
    let mut installer = Comes {
        spool: paths.spool.clone(),
        installed: Vec::new(),
    };
    let done = Updater {
        paths: paths.clone(),
        keys: keys.clone(),
        install: install(&directory.join("installed-agent")),
        installer: &mut installer,
        health: Duration::from_secs(5),
    }
    .run()
    .expect("updater")
    .expect("an outcome");
    assert_eq!(done.outcome, Outcome::Applied);
    assert_eq!(installer.installed, vec![b"agent 0.1.0".to_vec()]);
    hub.polls.wake(id);
    eventually("the applied result", || {
        state(sent.id).state == CommandState::Applied
    });

    // A hub that serves other bytes than the release signed gets a failure and installs nothing.
    hub.publish("0.2.0", true);
    let tampered = hub
        .block_on(commands.send(&hub.admin, &[id], update("0.2.0")))
        .expect("sent")
        .remove(0);
    hub.polls.wake(id);
    eventually("the failed result", || {
        state(tampered.id).state == CommandState::Failed
    });
    let reason = state(tampered.id).reason.expect("reason");
    assert!(
        reason.contains("does not match the signed manifest"),
        "{reason}"
    );
    assert!(!paths.spool.join("request.json").exists());

    // Read Only: the hub refuses at once and nothing reaches the device.
    hub.block_on(hub.devices.update(
        &hub.admin,
        id,
        DeviceUpdate {
            read_only: Some(true),
            ..DeviceUpdate::default()
        },
    ))
    .expect("read only");
    let refused = hub
        .block_on(commands.send(&hub.admin, &[id], update("0.2.0")))
        .expect("sent")
        .remove(0);
    assert_eq!(refused.state, CommandState::Refused);
    assert_eq!(refused.reason.as_deref(), Some(Refusal::ReadOnly.id()));

    running.stop.store(true, Ordering::Relaxed);
    running.thread.join().expect("agent thread");
    drop(hub);
    fs::remove_dir_all(&directory).expect("cleanup");
}

/// Installs nothing and writes the health marker of the release it was given, as the new agent
/// does after its first poll.
struct Comes {
    spool: PathBuf,
    installed: Vec<Vec<u8>>,
}

impl Installer for Comes {
    fn health_check(&self, _install: &Install) -> Result<HealthCheck, String> {
        Ok(HealthCheck::Marker)
    }

    fn install(&mut self, _install: &Install, file: &Path) -> Result<(), String> {
        let bytes = fs::read(file).expect("installed file");
        let version = String::from_utf8_lossy(&bytes)
            .trim_start_matches("agent ")
            .to_owned();
        fs::write(self.spool.join("healthy"), version).expect("marker");
        self.installed.push(bytes);
        Ok(())
    }
}

/// A release tarball holding one binary, as scripts/agent-release.sh packs it.
/// Read Only chosen on the device stays on the device: switching it off in the hub is not
/// enough to let changes in.
#[test]
fn read_only_from_enrollment_is_kept_on_the_device() {
    let directory = temporary();
    fs::create_dir_all(&directory).expect("directory");
    let hub = Hub::start(&directory);
    let config = write_config(serde_json::json!({
        "hub": hub.address.to_string(),
        "state": directory.join("state"),
        "capabilities": ["agent.update"],
    }));
    let input = NewToken {
        name: Some("Server".to_owned()),
        platform: Some(platform()),
        read_only: Some(true),
        ..NewToken::default()
    };
    let token = hub
        .block_on(hub.devices.create_token(&hub.admin, input))
        .expect("token")
        .0;
    let id = enroll(&config, &mut Modules::builtin(&config), token)
        .expect("enrolled")
        .device;
    assert!(hub.device(id).read_only);

    let saved = config.store().expect("store").load().expect("saved");
    assert!(saved.expect("enrolled").read_only);

    hub.block_on(hub.devices.approve(&hub.admin, id))
        .expect("approved");
    let running = run(config);
    eventually("a read-only report", || {
        hub.repository.readings(id).contains_key(&FieldId::Hostname)
    });
    let device = hub.device(id);
    assert!(device.device_policy.read_only);
    assert!(device.device_policy.capabilities.is_empty());
    assert!(device.supported.is_empty());
    running.stop.store(true, Ordering::Relaxed);
    hub.polls.wake(id);
    running.thread.join().expect("agent thread");

    drop(hub);
    fs::remove_dir_all(&directory).expect("cleanup");
}

/// A phone's runs (ADR-013): each run is a new agent that takes a sample, reports and ends. A run
/// without the hub keeps its sample in the sealed state directory for the next one.
#[test]
fn phone_runs_report_and_keep_samples_while_the_hub_is_away() {
    let directory = temporary();
    fs::create_dir_all(&directory).expect("directory");
    let mut hub = Hub::start(&directory);
    let mut config = config(hub.address, &directory.join("state"));
    config.seal = Some(Seal::new([5; 32]));
    let cycle = |config: &Config| {
        Agent::start(
            config.clone(),
            Modules::builtin(config),
            timing(),
            Keys::builtin(),
        )
        .expect("start")
        .cycle()
    };

    let id = enroll(&config, &mut Modules::builtin(&config), hub.token())
        .expect("enrolled")
        .device;
    let key = fs::read(config.state.join(KEY)).expect("key file");
    assert!(headquarter_agent::identity::Identity::load(key).is_err());

    // Pending: the run polls and ends without reporting.
    let run = cycle(&config).expect("pending run");
    assert_eq!(run.state, Some(State::Pending));
    assert!(hub.repository.readings(id).is_empty());

    hub.block_on(hub.devices.approve(&hub.admin, id))
        .expect("approved");
    // The first run after approval learns the owner policy; the next reports.
    cycle(&config).expect("settings run");
    let run = cycle(&config).expect("report run");
    assert_eq!(run.state, Some(State::Active));
    assert_eq!(
        run.interval,
        Duration::from_secs(u64::from(hub.device(id).interval))
    );
    assert!(hub.repository.readings(id).contains_key(&FieldId::Uptime));

    // Without the hub the run fails but keeps its sample; the next run sends it.
    let reported = hub.device(id).last_seen_at;
    if let Some(runtime) = hub.runtime.take() {
        runtime.shutdown_timeout(Duration::from_secs(1));
    }
    assert!(cycle(&config).is_err());
    let store = config.store().expect("store");
    let buffer = store
        .read(headquarter_agent::store::BUFFER)
        .expect("read")
        .expect("buffer");
    assert_eq!(
        serde_json::from_slice::<Vec<serde_json::Value>>(&buffer)
            .expect("json")
            .len(),
        1
    );
    thread::sleep(Duration::from_millis(300));
    hub.serve();
    cycle(&config).expect("catch-up run");
    assert!(hub.device(id).last_seen_at > reported);
    let buffer = store
        .read(headquarter_agent::store::BUFFER)
        .expect("read")
        .expect("buffer");
    assert_eq!(buffer, b"[]");

    // A file sealed with a key the phone has lost is dropped, not a reason to stop.
    fs::write(
        config.state.join(headquarter_agent::store::BUFFER),
        b"sealed with another key",
    )
    .expect("damaged");
    let reported = hub.device(id).last_seen_at;
    thread::sleep(Duration::from_millis(300));
    cycle(&config).expect("run past the damaged file");
    assert!(hub.device(id).last_seen_at > reported);

    // Enrolling again starts clean.
    store
        .write(headquarter_agent::store::BUFFER, b"[{}]")
        .expect("waiting");
    enroll(&config, &mut Modules::builtin(&config), hub.token()).expect("enrolled again");
    assert_eq!(
        store.read(headquarter_agent::store::BUFFER).expect("read"),
        None
    );

    drop(hub);
    fs::remove_dir_all(&directory).expect("cleanup");
}

fn tarball(version: &str, binary: &[u8]) -> Vec<u8> {
    let mut header = [0u8; 512];
    let name = format!("headquarter-agent-{version}-{ISA}/headquarter-agent");
    header[..name.len()].copy_from_slice(name.as_bytes());
    header[124..136].copy_from_slice(format!("{:011o}\0", binary.len()).as_bytes());
    header[156] = b'0';
    let mut tar = header.to_vec();
    tar.extend_from_slice(binary);
    tar.resize(tar.len().div_ceil(512) * 512 + 1024, 0);
    let mut gzip = GzEncoder::new(Vec::new(), Compression::default());
    gzip.write_all(&tar).expect("gzip");
    gzip.finish().expect("gzip")
}

fn sha256(bytes: &[u8]) -> String {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

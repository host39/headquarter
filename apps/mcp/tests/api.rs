//! The MCP server against the real API over HTTP, with in-memory services and RSAuth fakes: a
//! user reads only their own devices, a manager sees others' devices without their values,
//! `send_command` is only listed and run for administrators, the owner approves a change, and a
//! read-only profile lists and runs no change at all.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use headquarter_api::config::AppConfig;
use headquarter_api::helpers::limits::Network;
use headquarter_api::{AppDependencies, create_app};
use headquarter_core::testing::{FixedClock, MemoryDevices, MemoryHubKeys};
use headquarter_core::{
    Caller, CommandService, DeviceService, Enroll, Environment, Level, LogLevel, NewToken,
    ReleaseService, TelemetryService,
};
use headquarter_database::{DbConfig, DbSsl};
use headquarter_mcp::client::Server;
use headquarter_mcp::{Bridge, Profile, Store};
use headquarter_middleware::{AuthConfig, RsAuth};
use headquarter_protocol::{CapabilityId, DevicePolicy, KeyHash, Keys, Platform};
use hyper::Method;
use rsauth::testing::{FakeOpaque, Fakes};
use rsauth::{ClientInfo, Invitee, Role};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use uuid::Uuid;

const SETUP_TOKEN: &str = "test-only-setup-token";
const PASSPHRASE: &str = "test passphrase";

struct World {
    base: String,
    folder: PathBuf,
    admin: String,
    manager: String,
    user: String,
    /// An active router owned by `user` that accepts host entries, with Ask Me on.
    device: Uuid,
}

fn config() -> AppConfig {
    AppConfig {
        environment: Environment::Local,
        host: "127.0.0.1".to_owned(),
        port: 0,
        log_level: LogLevel::Error,
        auto_migrate: false,
        cors_allowed_origins: Vec::new(),
        device_key_file: PathBuf::from("unused-in-tests.der"),
        device_host: "127.0.0.1".to_owned(),
        device_port: 0,
        device_networks: Network::list(Network::PRIVATE).expect("valid"),
        db: DbConfig {
            host: "127.0.0.1".to_owned(),
            port: 1,
            database: "test".to_owned(),
            username: "postgres".to_owned(),
            password: "postgres".to_owned(),
            ssl: DbSsl::Disabled,
            pool_max: 1,
            connection_timeout: Duration::from_millis(500),
        },
    }
}

async fn auth() -> RsAuth {
    let config = AuthConfig::builder()
        .setup_token(SETUP_TOKEN)
        .opaque_setup(Fakes::SETUP)
        .build()
        .expect("test auth config");
    RsAuth::builder()
        .ports(Fakes::new().ports())
        .config(config)
        .build()
        .await
        .expect("in-memory RSAuth")
}

/// The first account, an administrator: its session token and id.
async fn administrator(auth: &RsAuth) -> (String, Uuid) {
    let opaque = auth.opaque().expect("password sign-in");
    let registration = opaque
        .register_start("admin", &FakeOpaque::request())
        .await
        .expect("registration");
    let signed = opaque
        .register_finish(
            registration.token.expose(),
            "Admin",
            Some(SETUP_TOKEN),
            &FakeOpaque::upload(PASSPHRASE),
            &ClientInfo::default(),
        )
        .await
        .expect("first administrator");
    session(auth, signed.token.expose()).await
}

/// Invites, enrolls and signs in an account with `role`.
async fn account(auth: &RsAuth, admin: &str, username: &str, role: Role) -> (String, Uuid) {
    let principal = auth.service().verify(admin).await.expect("administrator");
    let invitee = Invitee::new(username, username, role).expect("invitee");
    let enrollment = auth
        .admin()
        .invite(&principal, invitee)
        .await
        .expect("invited");
    let opaque = auth.opaque().expect("password sign-in");
    let step = opaque
        .enroll_start(enrollment.token.expose(), &FakeOpaque::request())
        .await
        .expect("enrollment");
    opaque
        .enroll_finish(step.token.expose(), &FakeOpaque::upload(PASSPHRASE))
        .await
        .expect("enrolled");
    let client = ClientInfo::default();
    let login = opaque
        .login_start(username, &FakeOpaque::request(), &client)
        .await
        .expect("login");
    let signed = opaque
        .login_finish(
            login.token.expose(),
            &FakeOpaque::finalization(PASSPHRASE),
            &client,
        )
        .await
        .expect("signed in")
        .session()
        .expect("no second factor");
    session(auth, signed.token.expose()).await
}

async fn session(auth: &RsAuth, token: &str) -> (String, Uuid) {
    let principal = auth.service().verify(token).await.expect("session");
    (token.to_owned(), principal.user_id.as_uuid())
}

async fn world() -> World {
    let auth = auth().await;
    let (admin, admin_id) = administrator(&auth).await;
    let (manager, _) = account(&auth, &admin, "manager", Role::Manager).await;
    let (user, user_id) = account(&auth, &admin, "user", Role::User).await;
    let repository = Arc::new(MemoryDevices::default());
    let clock = Arc::new(FixedClock::new());
    let devices = DeviceService::new(
        repository.clone(),
        clock.clone(),
        Arc::new(MemoryHubKeys::new(KeyHash([5; 32]))),
    );
    let caller = Caller::Account {
        id: admin_id,
        level: Level::Administrator,
    };
    let (token, _) = devices
        .create_token(
            &caller,
            NewToken {
                name: Some("Router".to_owned()),
                platform: Some(Platform::OpenWrt),
                owner: Some(user_id),
                ..NewToken::default()
            },
        )
        .await
        .expect("token");
    let device = devices
        .enroll(Enroll {
            message: headquarter_protocol::Enroll {
                token: token.id,
                secret: token.secret,
                platform: Platform::OpenWrt,
                hostname: "OpenWrt".to_owned(),
                agent: "0.1.0".to_owned(),
                supported: BTreeSet::from([CapabilityId::HostsEntries]),
                policy: DevicePolicy {
                    capabilities: BTreeSet::from([CapabilityId::HostsEntries]),
                    ..DevicePolicy::default()
                },
                sent: 0,
            },
            key: KeyHash([1; 32]),
            address: None,
        })
        .await
        .expect("enrolled");
    devices.approve(&caller, device.id).await.expect("approved");
    let app = create_app(AppDependencies {
        config: config(),
        db: headquarter_database::create_pool(&config().db),
        auth,
        devices,
        telemetry: TelemetryService::new(repository.clone(), repository.clone(), clock.clone(), 45),
        commands: CommandService::new(repository.clone(), clock.clone()),
        releases: ReleaseService::new(repository, clock, Keys::builtin()),
        polls: Arc::default(),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .expect("serve");
    });
    let folder = std::env::temp_dir().join(format!("headquarter-mcp-test-{}", Uuid::now_v7()));
    World {
        base: format!("http://{address}"),
        folder,
        admin,
        manager,
        user,
        device: device.id,
    }
}

impl World {
    fn bridge(&self, token: &str, read_only: bool) -> Bridge {
        let store = Store::File(self.folder.join(format!("{}.json", Uuid::now_v7())));
        store
            .save(&Profile {
                server: self.base.clone(),
                token: token.to_owned(),
                read_only,
            })
            .expect("profile");
        Bridge::new(store)
    }
}

async fn tools(bridge: &mut Bridge) -> Vec<String> {
    let answer = bridge
        .line(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
        .await
        .expect("answer");
    answer["result"]["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .map(|tool| tool["name"].as_str().expect("name").to_owned())
        .collect()
}

/// Calls a tool: its structured content, or the error text.
async fn call(bridge: &mut Bridge, name: &str, arguments: Value) -> Result<Value, String> {
    let message = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": { "name": name, "arguments": arguments },
    });
    let answer = bridge.line(&message.to_string()).await.expect("answer");
    let result = &answer["result"];
    if result["isError"] == true {
        return Err(result["content"][0]["text"]
            .as_str()
            .expect("text")
            .to_owned());
    }
    Ok(result["structuredContent"].clone())
}

fn host() -> Value {
    json!({ "op": "put", "name": "nas", "address": "192.168.1.20" })
}

#[tokio::test]
async fn reads_are_scoped_and_changes_follow_the_account() {
    let world = world().await;
    let device = world.device.to_string();

    // The owner reads their device and its telemetry, but cannot send changes.
    let mut user = world.bridge(&world.user, false);
    let listed = tools(&mut user).await;
    assert!(listed.contains(&"get_telemetry".to_owned()));
    assert!(listed.contains(&"approve_command".to_owned()));
    assert!(!listed.contains(&"send_command".to_owned()));
    let devices = call(&mut user, "list_devices", json!({}))
        .await
        .expect("devices");
    assert_eq!(devices["total"], 1);
    assert_eq!(devices["items"][0]["id"], device);
    let telemetry = call(&mut user, "get_telemetry", json!({ "deviceId": device })).await;
    assert!(telemetry.is_ok(), "{telemetry:?}");
    let refused = call(
        &mut user,
        "send_command",
        json!({ "deviceIds": [device], "capability": "hosts.entries", "arguments": host() }),
    )
    .await
    .expect_err("not an administrator");
    assert!(refused.contains("administrators"), "{refused}");

    // A manager sees the device without its details, and none of its telemetry.
    let mut manager = world.bridge(&world.manager, false);
    let seen = call(&mut manager, "get_device", json!({ "deviceId": device }))
        .await
        .expect("device");
    assert_eq!(seen["details"], Value::Null);
    let hidden = call(&mut manager, "get_telemetry", json!({ "deviceId": device }))
        .await
        .expect_err("someone else's device");
    assert!(hidden.contains("403"), "{hidden}");

    // The owner turns on host entries with Ask Me through the API itself: sharing stays with
    // people, so no tool changes it.
    assert!(
        !listed
            .iter()
            .any(|name| name.contains("sharing") && name != "get_sharing")
    );
    let shared = Server::new(&world.base)
        .expect("client")
        .send(
            Method::PATCH,
            &format!("api/v1/devices/{device}/sharing"),
            &[],
            Some(&world.user),
            Some(&json!({ "capabilities": { "hosts.entries": true }, "askBeforeChange": true })),
        )
        .await
        .expect("shared");
    assert_eq!(shared.status, 200);

    // An administrator sends a change; it waits for the owner, who approves it.
    let mut admin = world.bridge(&world.admin, false);
    assert!(tools(&mut admin).await.contains(&"send_command".to_owned()));
    let sent = call(
        &mut admin,
        "send_command",
        json!({ "deviceIds": [device], "capability": "hosts.entries", "arguments": host() }),
    )
    .await
    .expect("sent");
    assert_eq!(sent["items"][0]["state"], "awaitingOwner");
    let command = sent["items"][0]["id"].as_str().expect("id").to_owned();
    let refused = call(
        &mut admin,
        "approve_command",
        json!({ "commandId": command }),
    )
    .await
    .expect_err("not the owner");
    assert!(refused.contains("403"), "{refused}");
    let approved = call(
        &mut user,
        "approve_command",
        json!({ "commandId": command }),
    )
    .await
    .expect("approved");
    assert_eq!(approved["state"], "queued");
    let activity = call(&mut user, "list_activity", json!({ "action": "command" }))
        .await
        .expect("activity");
    assert!(activity["total"].as_u64().expect("total") >= 2);

    // A read-only administrator lists and runs no change.
    let mut watcher = world.bridge(&world.admin, true);
    let listed = tools(&mut watcher).await;
    assert!(listed.contains(&"list_devices".to_owned()));
    assert!(!listed.contains(&"send_command".to_owned()));
    assert!(!listed.contains(&"approve_command".to_owned()));
    let refused = call(
        &mut watcher,
        "decline_command",
        json!({ "commandId": command }),
    )
    .await
    .expect_err("read only");
    assert!(refused.contains("read-only"), "{refused}");
    assert_eq!(
        call(&mut watcher, "get_command", json!({ "commandId": command }))
            .await
            .expect("command")["state"],
        "queued"
    );

    // Bad ids never reach the API, and a revoked session says so.
    let bad = call(&mut user, "get_device", json!({ "deviceId": "../hub-key" }))
        .await
        .expect_err("bad id");
    assert!(bad.contains("UUID"), "{bad}");
    let mut stranger = world.bridge("not-a-session", false);
    let expired = call(&mut stranger, "list_devices", json!({}))
        .await
        .expect_err("no session");
    assert!(expired.contains("login"), "{expired}");

    let _ = std::fs::remove_dir_all(&world.folder);
}

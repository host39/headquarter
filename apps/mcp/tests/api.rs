//! The MCP server against the real API over HTTP, with in-memory services and RSAuth fakes: a
//! user reads only their own devices, a manager sees others' devices without their values,
//! `send_command` is only listed and run for administrators, the owner approves a change through the API, and a
//! read-only profile lists and runs no change at all. The HTTP transport's OAuth server hands out
//! tokens for a grant only with PKCE, each grant acts as its own account, and revoking the
//! session ends the grant.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use headquarter_api::config::{AlertsConfig, AppConfig, LogsConfig};
use headquarter_api::helpers::limits::Network;
use headquarter_api::{AppDependencies, create_app};
use headquarter_core::testing::{
    FixedClock, MemoryAccounts, MemoryAlerts, MemoryApps, MemoryDevices, MemoryHubKeys,
};
use headquarter_core::{
    AlertService, AppService, Caller, CommandService, ContainerService, DeviceService, Enroll,
    Environment, Level, LogConfig, LogLevel, LogService, NewToken, ReleaseService,
    TelemetryService,
};
use headquarter_database::{DbConfig, DbSsl};
use headquarter_mcp::client::Server;
use headquarter_mcp::oauth::{Approval, Authority, Credential, Grant};
use headquarter_mcp::{Bridge, Profile, Store, http, signin};
use headquarter_middleware::{AuthConfig, RsAuth, generate_setup, register_first};
use headquarter_protocol::{CapabilityId, DevicePolicy, KeyHash, Keys, Platform};
use hyper::Method;
use rsauth::opaque::Server as OpaqueServer;
use rsauth::ports::RandomTokens;
use rsauth::testing::{FakeOpaque, Fakes, SERVER};
use rsauth::{ClientInfo, Invitee, Role};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tower::ServiceExt;
use uuid::Uuid;
use zeroize::Zeroizing;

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
        device_trusted_proxies: Vec::new(),
        logs: LogsConfig::default(),
        firewall_cache: Default::default(),
        firewall_worker: Default::default(),
        apps_file: None,
        alerts: AlertsConfig::default(),
        palladium: Default::default(),
        web_dir: None,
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

async fn auth(fakes: &Fakes) -> RsAuth {
    let config = AuthConfig::builder()
        .public_url(SERVER)
        .setup_token(SETUP_TOKEN)
        .read_credentials(true)
        .opaque_setup(Fakes::SETUP)
        .build()
        .expect("test auth config");
    RsAuth::builder()
        .ports(fakes.ports())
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
            &FakeOpaque::proof(SERVER, PASSPHRASE),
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
    let fakes = Fakes::new();
    let auth = auth(&fakes).await;
    let (admin, admin_id) = administrator(&auth).await;
    let (manager, _) = account(&auth, &admin, "manager", Role::Manager).await;
    let (user, user_id) = account(&auth, &admin, "user", Role::User).await;
    fakes
        .clock
        .advance(Duration::from_secs(1).try_into().expect("test duration"));
    let repository = Arc::new(MemoryDevices::default());
    let clock = Arc::new(FixedClock::new());
    let devices = DeviceService::new(
        repository.clone(),
        Arc::new(MemoryAccounts::default()),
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
    let logs = LogService::new(
        repository.clone(),
        repository.clone(),
        None,
        clock.clone(),
        LogConfig::default(),
    );
    let apps = AppService::new(Arc::new(MemoryApps::default()), clock.clone(), None);
    let app = create_app(AppDependencies {
        config: config(),
        db: headquarter_database::create_pool(&config().db),
        auth,
        devices,
        telemetry: TelemetryService::new(repository.clone(), repository.clone(), clock.clone(), 45),
        commands: CommandService::new(
            repository.clone(),
            Arc::new(MemoryAccounts::default()),
            clock.clone(),
        ),
        containers: ContainerService::new(
            apps.clone(),
            repository.clone(),
            repository.clone(),
            logs.clone(),
        ),
        alerts: AlertService::new(
            Arc::new(MemoryAlerts::default()),
            repository.clone(),
            repository.clone(),
            clock.clone(),
            Vec::new(),
            45,
            None,
        ),
        logs,
        releases: ReleaseService::new(repository, clock, Keys::builtin()),
        apps,
        polls: Arc::default(),
        jobs: Default::default(),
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
    async fn read_token(&self, session: &str) -> String {
        let server = Server::new(&self.base).expect("client");
        let result = server
            .send(
                Method::POST,
                "api/auth/read-credentials",
                &[],
                Some(session),
                Some(&json!({"name": "fixture", "scopes": ["read"], "expiresInDays": 1})),
            )
            .await
            .expect("credential request");
        assert_eq!(result.status, 201, "{}", result.status);
        result.body["data"]["token"]
            .as_str()
            .expect("credential")
            .to_owned()
    }

    fn bridge(&self, token: &str, read_only: bool) -> Bridge {
        let store = Store::File(self.folder.join(format!("{}.json", Uuid::now_v7())));
        store
            .save(&Profile {
                server: self.base.clone(),
                token: token.to_owned(),
                read_only,
                delegated: read_only,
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
    if let Some(message) = answer["error"]["message"].as_str() {
        return Err(message.to_owned());
    }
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
    assert!(!listed.contains(&"approve_command".to_owned()));
    assert!(listed.contains(&"decline_command".to_owned()));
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
        &mut user,
        "approve_command",
        json!({ "commandId": command }),
    )
    .await
    .expect_err("approval belongs in the portal");
    assert!(refused.contains("Unknown tool"), "{refused}");
    let approved = Server::new(&world.base)
        .expect("client")
        .send(
            Method::POST,
            &format!("api/v1/commands/{command}/approve"),
            &[],
            Some(&world.user),
            None,
        )
        .await
        .expect("approve through the API");
    assert_eq!(approved.status, 200);
    assert_eq!(approved.body["data"]["state"], "queued");
    let activity = call(&mut user, "list_activity", json!({ "action": "command" }))
        .await
        .expect("activity");
    assert!(activity["total"].as_u64().expect("total") >= 2);

    // A read-only administrator lists and runs no change.
    let read_token = world.read_token(&world.admin).await;
    let mut watcher = world.bridge(&read_token, true);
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

const PUBLIC: &str = "https://mcp.hq.example.com";
const REDIRECT: &str = "https://client.example/callback";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

/// Sends a request to the HTTP transport: the status, the headers and the body (JSON when it
/// parses, else the text).
async fn send(app: &Router, request: Request<Body>) -> (StatusCode, header::HeaderMap, Value) {
    let response = app.clone().oneshot(request).await.expect("response");
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let body = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
    (status, headers, body)
}

fn get(path: &str) -> Request<Body> {
    Request::get(path).body(Body::empty()).expect("request")
}

fn form(path: &str, fields: &[(&str, &str)]) -> Request<Body> {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(fields)
        .finish();
    Request::post(path)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .expect("request")
}

fn rpc(token: &str, message: &Value) -> Request<Body> {
    Request::post("/mcp")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(message.to_string()))
        .expect("request")
}

/// What the sign-in page would approve for `session`, exchanged for tokens at `/token`.
async fn connect(
    app: &Router,
    authority: &Authority,
    client: &str,
    session: &str,
    read_only: bool,
) -> Value {
    let approval = Approval {
        client: client.to_owned(),
        redirect: REDIRECT.to_owned(),
        challenge: CHALLENGE.to_owned(),
        grant: Grant {
            credential: Credential {
                token: Zeroizing::new(session.to_owned()),
                read_only,
            },
            client: client.to_owned(),
            account: session.to_owned(),
        },
    };
    let code = authority.approve(approval).expect("room");
    let (status, headers, tokens) = send(
        app,
        form(
            "/token",
            &[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("client_id", client),
                ("redirect_uri", REDIRECT),
                ("code_verifier", VERIFIER),
            ],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    tokens
}

async fn listed(app: &Router, token: &str) -> Vec<String> {
    let (status, _, answer) = send(
        app,
        rpc(
            token,
            &json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    answer["result"]["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .map(|tool| tool["name"].as_str().expect("name").to_owned())
        .collect()
}

#[tokio::test]
async fn the_http_transport_signs_each_person_in_on_their_own() {
    let world = world().await;
    let authority = Arc::new(Authority::default());
    let app = http::router(
        Server::new(&world.base).expect("client"),
        PUBLIC,
        Vec::new(),
        Vec::new(),
        Arc::clone(&authority),
    )
    .expect("router");

    // Discovery points clients at this server's own sign-in.
    let (_, _, resource) = send(&app, get("/.well-known/oauth-protected-resource/mcp")).await;
    assert_eq!(resource["resource"], format!("{PUBLIC}/mcp"));
    assert_eq!(resource["authorization_servers"][0], PUBLIC);
    let (_, _, metadata) = send(&app, get("/.well-known/oauth-authorization-server")).await;
    assert_eq!(
        metadata["code_challenge_methods_supported"],
        json!(["S256"])
    );
    assert_eq!(metadata["token_endpoint"], format!("{PUBLIC}/token"));

    // Any client registers; its id carries the registration.
    let registration = Request::post("/register")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "client_name": "Claude", "redirect_uris": [REDIRECT] }).to_string(),
        ))
        .expect("request");
    let (status, _, registered) = send(&app, registration).await;
    assert_eq!(status, StatusCode::CREATED, "{registered}");
    let client = registered["client_id"]
        .as_str()
        .expect("client id")
        .to_owned();

    // The sign-in page checks the request first and never redirects a bad one.
    let authorize = |redirect: &str| {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("client_id", client.as_str()),
                ("redirect_uri", redirect),
                ("response_type", "code"),
                ("code_challenge", CHALLENGE),
                ("code_challenge_method", "S256"),
                ("state", "xyz"),
            ])
            .finish();
        get(&format!("/authorize?{query}"))
    };
    let (status, headers, page) = send(&app, authorize(REDIRECT)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        page.as_str()
            .expect("html")
            .contains("Connect to Headquarter")
    );
    assert!(
        headers[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .expect("policy")
            .contains("frame-ancestors 'none'")
    );
    let (status, headers, _) = send(&app, authorize("https://evil.example/callback")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(headers.get(header::LOCATION).is_none());

    // Without a token the client is pointed at the sign-in.
    let initialize = json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} });
    let (status, headers, _) = send(&app, rpc("not-a-token", &initialize)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(
        headers[header::WWW_AUTHENTICATE]
            .to_str()
            .expect("challenge")
            .contains("oauth-protected-resource/mcp")
    );

    // A code needs its PKCE verifier and works once; a refused code's session is signed out.
    let approval = Approval {
        client: client.clone(),
        redirect: REDIRECT.to_owned(),
        challenge: CHALLENGE.to_owned(),
        grant: Grant {
            credential: Credential {
                token: Zeroizing::new("spent-session".to_owned()),
                read_only: false,
            },
            client: client.clone(),
            account: "spent".to_owned(),
        },
    };
    let code = authority.approve(approval).expect("room");
    let wrong = VERIFIER.replace('d', "e");
    let exchange = |verifier: &str| {
        form(
            "/token",
            &[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("client_id", &client),
                ("redirect_uri", REDIRECT),
                ("code_verifier", verifier),
            ],
        )
    };
    let (status, _, refused) = send(&app, exchange(&wrong)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(refused["error"], "invalid_grant");
    let (status, _, _) = send(&app, exchange(VERIFIER)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "a refused code is used up");

    // The owner's connection acts as the owner: their device, no send_command.
    let user = connect(&app, &authority, &client, &world.user, false).await;
    let user_token = user["access_token"].as_str().expect("access token");
    let (status, _, answer) = send(&app, rpc(user_token, &initialize)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(answer["result"]["serverInfo"]["name"], "headquarter");
    let tools = listed(&app, user_token).await;
    assert!(!tools.contains(&"approve_command".to_owned()));
    assert!(tools.contains(&"decline_command".to_owned()));
    assert!(!tools.contains(&"send_command".to_owned()));
    let devices = json!({
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": { "name": "list_devices", "arguments": {} },
    });
    let (_, _, answer) = send(&app, rpc(user_token, &devices)).await;
    assert_eq!(
        answer["result"]["structuredContent"]["total"], 1,
        "{answer}"
    );
    assert_eq!(
        answer["result"]["structuredContent"]["items"][0]["id"],
        world.device.to_string()
    );

    // A batch gets an array; a notification alone gets 202.
    let (_, _, answer) = send(&app, rpc(user_token, &json!([devices]))).await;
    assert!(answer.is_array(), "{answer}");
    let notification = json!({ "jsonrpc": "2.0", "method": "notifications/initialized" });
    let (status, _, _) = send(&app, rpc(user_token, &notification)).await;
    assert_eq!(status, StatusCode::ACCEPTED);

    // Web pages cannot reach it through a browser.
    let mut from_page = rpc(user_token, &devices);
    from_page.headers_mut().insert(
        header::ORIGIN,
        "https://evil.example".parse().expect("origin"),
    );
    let (status, _, _) = send(&app, from_page).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // An administrator's connection lists send_command, unless it is read only.
    let admin = connect(&app, &authority, &client, &world.admin, false).await;
    let admin_tools = listed(&app, admin["access_token"].as_str().expect("token")).await;
    assert!(admin_tools.contains(&"send_command".to_owned()));
    let read_token = world.read_token(&world.manager).await;
    let watcher = connect(&app, &authority, &client, &read_token, true).await;
    let watcher_token = watcher["access_token"].as_str().expect("token");
    let watcher_tools = listed(&app, watcher_token).await;
    assert!(watcher_tools.contains(&"list_devices".to_owned()));
    assert!(!watcher_tools.contains(&"approve_command".to_owned()));
    let decline = json!({
        "jsonrpc": "2.0", "id": 3, "method": "tools/call",
        "params": { "name": "decline_command", "arguments": { "commandId": Uuid::now_v7() } },
    });
    let (_, _, answer) = send(&app, rpc(watcher_token, &decline)).await;
    assert_eq!(answer["result"]["isError"], true);

    // Refresh tokens rotate.
    let refresh = |token: &str| {
        form(
            "/token",
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", token),
                ("client_id", &client),
            ],
        )
    };
    let watcher_refresh = watcher["refresh_token"]
        .as_str()
        .expect("watcher refresh token");
    let (status, _, rotated) = send(&app, refresh(watcher_refresh)).await;
    assert_eq!(status, StatusCode::OK);
    let upstream = Server::new(&world.base).expect("client");
    signin::end_credential(&upstream, &read_token, true)
        .await
        .expect("self revoke");
    let rotated_refresh = rotated["refresh_token"]
        .as_str()
        .expect("new watcher refresh token");
    let (status, _, refused) = send(&app, refresh(rotated_refresh)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(refused["error"], "invalid_grant");

    let old = user["refresh_token"].as_str().expect("refresh token");
    let (status, _, fresh) = send(&app, refresh(old)).await;
    assert_eq!(status, StatusCode::OK, "{fresh}");
    let (status, _, _) = send(&app, refresh(old)).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a refresh token works once"
    );
    let (status, _, _) = send(&app, rpc(user_token, &devices)).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "the old access token stopped"
    );
    let user_token = fresh["access_token"].as_str().expect("access token");

    // Signing the session out in Headquarter ends the grant at the next request.
    let grants = authority.grants();
    let signed_out = Server::new(&world.base)
        .expect("client")
        .send(
            Method::POST,
            "api/auth/logout",
            &[],
            Some(&world.user),
            None,
        )
        .await
        .expect("signed out");
    assert!(signed_out.ok(), "{}", signed_out.status);
    let (status, _, _) = send(&app, rpc(user_token, &devices)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(authority.grants(), grants - 1);
    let refresh_token = fresh["refresh_token"].as_str().expect("refresh token");
    let (_, _, refused) = send(&app, refresh(refresh_token)).await;
    assert_eq!(refused["error"], "invalid_grant");
}

#[tokio::test]
async fn exchanging_a_session_keeps_only_a_revocable_read_credential() {
    let world = world().await;
    let server = Server::new(&world.base).expect("client");
    let unrelated = world.read_token(&world.manager).await;
    let read = signin::read_credential(&server, &world.admin, "fixture")
        .await
        .expect("exchange");

    for token in [&world.admin, read.as_str()] {
        let account = signin::account(&server, token, false)
            .await
            .expect("session route");
        assert_eq!(account.status, 401);
    }

    let mut bridge = world.bridge(&read, true);
    assert!(call(&mut bridge, "list_devices", json!({})).await.is_ok());
    let me = call(&mut bridge, "whoami", json!({}))
        .await
        .expect("scoped account");
    assert_eq!(me["role"], "administrator");
    let from_env = |token: &str| {
        Bridge::new(Store::Environment {
            server: world.base.clone(),
            token: token.to_owned(),
            read_only: false,
        })
        .read_only(true)
    };
    assert!(
        call(&mut from_env(&read), "list_devices", json!({}))
            .await
            .is_ok()
    );
    assert!(
        call(&mut from_env(&world.manager), "list_devices", json!({}))
            .await
            .is_err()
    );

    let mut full_token = world.bridge(&world.manager, true);
    assert!(
        call(&mut full_token, "list_devices", json!({}))
            .await
            .is_err()
    );

    signin::end_credential(&server, &read, true)
        .await
        .expect("self revoke");
    assert!(call(&mut bridge, "list_devices", json!({})).await.is_err());
    signin::end_credential(&server, &read, true)
        .await
        .expect("repeat logout");
    let account = signin::account(&server, &unrelated, true)
        .await
        .expect("unrelated credential");
    assert_eq!(account.status, 200);
}

#[tokio::test]
async fn logout_ends_a_session_from_an_earlier_read_only_profile() {
    let world = world().await;
    let server = Server::new(&world.base).expect("client");
    let store = Store::File(world.folder.join("earlier.json"));
    let legacy = serde_json::from_value::<Profile>(json!({
        "server": world.base, "token": world.user, "readOnly": true
    }))
    .expect("earlier profile");
    store.save(&legacy).expect("save");
    let mut bridge = Bridge::new(Store::File(world.folder.join("earlier.json")));
    let listed = tools(&mut bridge).await;
    assert!(!listed.contains(&"decline_command".to_owned()));
    assert!(call(&mut bridge, "list_devices", json!({})).await.is_err());
    headquarter_mcp::commands::logout(&store)
        .await
        .expect("end original session");
    assert!(store.load().expect("read profile").is_none());
    let me = signin::account(&server, &world.user, false)
        .await
        .expect("session response");
    assert_eq!(me.status, 401);
}

/// A hub reached at an internal address takes a password sign-in only when it was made for the
/// address people open it at.
#[tokio::test]
async fn a_password_sign_in_is_made_for_the_hubs_public_address() {
    let config = AuthConfig::builder()
        .public_url(SERVER)
        .setup_token(SETUP_TOKEN)
        .opaque_setup(generate_setup())
        .build()
        .expect("test auth config");
    // The real OPAQUE server and hashes, for the real client.
    let mut ports = Fakes::new().ports().opaque(Arc::new(OpaqueServer::new()));
    ports.tokens = Arc::new(RandomTokens);
    let auth = RsAuth::builder()
        .ports(ports)
        .config(config)
        .build()
        .await
        .expect("in-memory RSAuth");
    register_first(&auth, "admin", PASSPHRASE, SETUP_TOKEN)
        .await
        .expect("first administrator");
    let app = Router::new().nest("/api", Router::from(auth.router()));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let base = format!("http://{}", listener.local_addr().expect("address"));
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .expect("serve");
    });

    let internal = Server::new(&base).expect("client");
    signin::password(&internal, "admin", PASSPHRASE, "test", None)
        .await
        .expect_err("made for the internal address");
    let hub = internal.opened_at(SERVER).expect("public address");
    let token = signin::password(&hub, "admin", PASSPHRASE, "test", None)
        .await
        .expect("signed in");
    auth.service().verify(&token).await.expect("session");
}

//! Every route of the API document, called by nobody, a member, a manager, the owner of a device
//! and an administrator, against a table. A route that is not in the table fails the test, so a
//! new one cannot arrive without saying who may call it.

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE};
use axum::http::{Method, Request, StatusCode};
use headquarter_core::testing::MemoryHubKeys;
use headquarter_core::{DeviceService, Enroll};
use headquarter_protocol::{KeyHash, Platform, Token};
use jiff::SignedDuration;
use rsauth::Role;
use rsauth::testing::Fakes;
use serde_json::json;

use crate::helpers::accounts::AuthAccounts;
use crate::helpers::testing::{
    Account, PIN, Services, account, administrator, auth, config, send, services, test_auth,
    with_services,
};
use crate::routes::router;

/// Calls `method path` in a fresh hub with one device, as each caller, and returns the statuses.
async fn statuses(method: &str, path: &str) -> Vec<u16> {
    let scoped = path.starts_with("/api/mcp/");
    let mut statuses = Vec::new();
    for caller in 0..5 {
        let fakes = Fakes::new();
        let auth = test_auth(&fakes, scoped, false).await;
        let admin = administrator(&auth).await;
        let member = account(&auth, &admin, "member", Role::User).await;
        let manager = account(&auth, &admin, "manager", Role::Manager).await;
        let owner = account(&auth, &admin, "owner", Role::User).await;
        let services = services();
        let app = with_services(config(), auth.clone(), services.clone());

        let device = enroll_device(&app, &services, &owner, &admin, Platform::OpenWrt).await;
        let grant = path.ends_with("/firewall/grants/{accountId}");
        let mut path = fill(path, &device);
        if grant && method == "DELETE" {
            path.push_str("?revision=0");
        }
        let account: [Option<&Account>; 5] = [
            None,
            Some(&member),
            Some(&manager),
            Some(&owner),
            Some(&admin),
        ];
        // An empty object, except where it would be refused before anyone asks who calls.
        let body = match (method, path.ends_with("/log-paths"), grant) {
            ("GET" | "DELETE", _, _) => None,
            (_, true, _) => Some(json!({ "pattern": "/var/log/app.log" })),
            ("PUT", _, true) => Some(grant_input("0")),
            ("POST", _, _) if path.ends_with("/firewall/policy/preview") => Some(json!({
                "target": {"kind": "application", "id": "/opt/preview"},
                "expected_revision": "fixture:rules:1", "expected_incarnation": null,
                "rule": {"mode": "block"}
            })),
            _ => Some(json!({})),
        };
        let mut caller = account[caller];
        let reader;
        if scoped && let Some(session) = caller {
            // Credential creation must be strictly after password enrollment ended prior access.
            fakes.clock.advance(SignedDuration::from_secs(1));
            reader = issue(&app, session).await;
            caller = Some(&reader);
        }
        let response = send(app, build(method, &path, caller, body)).await;
        statuses.push(response.status.as_u16());
    }
    statuses
}

async fn enroll_device(
    app: &Router,
    services: &Services,
    owner: &Account,
    admin: &Account,
    platform: Platform,
) -> String {
    let request = json!({ "name": "Fixture", "platform": platform, "ownerId": owner.id });
    let token = send(
        app.clone(),
        build(
            "POST",
            "/api/v1/enrollment-tokens",
            Some(admin),
            Some(request),
        ),
    )
    .await;
    let token: Token = token.body["data"]["token"]
        .as_str()
        .expect("token")
        .parse()
        .expect("valid token");
    services
        .devices
        .enroll(Enroll {
            message: headquarter_protocol::Enroll {
                token: token.id,
                secret: token.secret,
                platform,
                hostname: "fixture".to_owned(),
                agent: "0.1.0".to_owned(),
                supported: Default::default(),
                policy: Default::default(),
                sent: 0,
            },
            key: KeyHash([1; 32]),
            address: None,
        })
        .await
        .expect("enrolled")
        .id
        .to_string()
}

fn grant_input(revision: &str) -> serde_json::Value {
    json!({
        "revision": revision,
        "scope": { "policy": false, "activity": true, "destinations": true },
        "expiresAt": null
    })
}

#[tokio::test]
async fn a_device_owner_can_grant_and_revoke_with_the_current_revision() {
    let auth = auth().await;
    let reader = administrator(&auth).await;
    let owner = account(&auth, &reader, "owner", Role::User).await;
    let member = account(&auth, &reader, "member", Role::User).await;
    let mut services = services();
    services.devices = DeviceService::new(
        services.repository.clone(),
        Arc::new(AuthAccounts(auth.clone())),
        services.clock.clone(),
        Arc::new(MemoryHubKeys::new(PIN)),
    );
    let app = with_services(config(), auth, services.clone());
    let device = enroll_device(&app, &services, &owner, &reader, Platform::Linux).await;
    let approve = format!("/api/v1/devices/{device}/approve");
    assert_eq!(
        send(app.clone(), build("POST", &approve, Some(&reader), None))
            .await
            .status,
        StatusCode::OK
    );
    let grants = format!("/api/v1/devices/{device}/firewall/grants");
    let grant = format!("{grants}/{}", reader.id);
    let other = format!("{grants}/{}", member.id);

    let initial = send(app.clone(), build("GET", &grants, Some(&owner), None)).await;
    assert_eq!(initial.status, StatusCode::OK);
    assert_eq!(initial.headers[CACHE_CONTROL], "no-store");
    assert_eq!(
        initial.body["data"],
        json!({ "revision": "0", "grants": [] })
    );
    let forbidden = send(app.clone(), build("GET", &grants, Some(&reader), None)).await;
    assert_eq!(forbidden.status, StatusCode::FORBIDDEN);
    let not_administrator = send(
        app.clone(),
        build("PUT", &other, Some(&owner), Some(grant_input("0"))),
    )
    .await;
    assert_eq!(not_administrator.status, StatusCode::BAD_REQUEST);

    let created = send(
        app.clone(),
        build("PUT", &grant, Some(&owner), Some(grant_input("0"))),
    )
    .await;
    assert_eq!(created.status, StatusCode::OK);
    assert_eq!(created.headers[CACHE_CONTROL], "no-store");
    let mut revision = created.body["data"]
        .as_str()
        .expect("grant revision")
        .to_owned();
    let listed = send(app.clone(), build("GET", &grants, Some(&owner), None)).await;
    assert_eq!(listed.body["data"]["revision"], revision);
    let entry = &listed.body["data"]["grants"][0];
    assert_eq!(entry["accountId"], reader.id.to_string());
    let mut default_scope = grant_input("0")["scope"].clone();
    default_scope["management"] = json!(false);
    default_scope["policyDestinations"] = json!(false);
    assert_eq!(entry["scope"], default_scope);

    for scope in [
        json!({"policy": false, "activity": false, "destinations": false,
            "policyDestinations": false, "management": true}),
        json!({"policy": true, "activity": false, "destinations": false,
            "policyDestinations": true, "management": false}),
    ] {
        let replaced = send(
            app.clone(),
            build(
                "PUT",
                &grant,
                Some(&owner),
                Some(json!({
                    "revision": revision, "scope": scope, "expiresAt": null
                })),
            ),
        )
        .await;
        assert_eq!(replaced.status, StatusCode::OK);
        revision = replaced.body["data"]
            .as_str()
            .expect("replacement revision")
            .to_owned();
        let listed = send(app.clone(), build("GET", &grants, Some(&owner), None)).await;
        assert_eq!(listed.body["data"]["grants"][0]["scope"], scope);
    }

    let revoke = format!("{grant}?revision={revision}");
    let revoked = send(app.clone(), build("DELETE", &revoke, Some(&owner), None)).await;
    assert_eq!(revoked.status, StatusCode::NO_CONTENT);
    assert_eq!(revoked.headers[CACHE_CONTROL], "no-store");
    let stale = send(
        app.clone(),
        build("PUT", &grant, Some(&owner), Some(grant_input(&revision))),
    )
    .await;
    assert_eq!(stale.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(stale.body["code"], "FIREWALL_GRANTS_CHANGED");
    let empty = send(app, build("GET", &grants, Some(&owner), None)).await;
    assert_ne!(empty.body["data"]["revision"], revision);
    assert_eq!(empty.body["data"]["grants"], json!([]));
}

fn build(
    method: &str,
    path: &str,
    account: Option<&Account>,
    body: Option<serde_json::Value>,
) -> Request<Body> {
    let mut request = Request::builder()
        .method(Method::from_bytes(method.as_bytes()).expect("method"))
        .uri(path);
    if let Some(account) = account {
        request = request.header(AUTHORIZATION, format!("Bearer {}", account.token));
    }
    let body = match body {
        Some(body) => {
            request = request.header(CONTENT_TYPE, "application/json");
            Body::from(body.to_string())
        }
        None => Body::empty(),
    };
    request.body(body).expect("request")
}

/// The device of the hub for the ids of devices, and something that names nothing for the rest.
fn fill(path: &str, device: &str) -> String {
    let mut path = path.to_owned();
    if path.starts_with("/api/v1/devices/{") || path.starts_with("/api/mcp/v1/devices/{") {
        let from = path.find('{').expect("parameter");
        let to = path.find('}').expect("parameter");
        path.replace_range(from..=to, device);
    }
    path = path.replace("{fieldId}", "health.cpu");
    while let (Some(from), Some(to)) = (path.find('{'), path.find('}')) {
        path.replace_range(from..=to, "00000000-0000-7000-8000-000000000000");
    }
    path
}

#[tokio::test]
async fn every_route_answers_each_caller_as_the_table_says() {
    let auth = auth().await;
    let (_, document) = router(&auth).split_for_parts();
    let mut answers = String::new();
    for (path, item) in &document.paths.paths {
        let operations = [
            ("GET", &item.get),
            ("POST", &item.post),
            ("PUT", &item.put),
            ("PATCH", &item.patch),
            ("DELETE", &item.delete),
        ];
        for (method, operation) in operations {
            if operation.is_none() {
                continue;
            }
            let statuses = statuses(method, path)
                .await
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(" ");
            answers.push_str(&format!("{statuses}  {method} {path}\n"));
        }
    }
    let table = include_str!("access.txt");
    assert!(
        answers == table,
        "Who may call what changed. The answers now:\n{answers}"
    );
}

/// Nothing a signed-in caller sends to a documented route is the hub's own failure.
#[tokio::test]
async fn broken_requests_are_refused_and_never_fail_the_hub() {
    let auth = auth().await;
    let admin = administrator(&auth).await;
    let services = services();
    let app = with_services(config(), auth.clone(), services);
    let (_, document) = router(&auth).split_for_parts();
    let long = "x".repeat(10_000);
    let bodies = [
        String::new(),
        "{".to_owned(),
        "null".to_owned(),
        "[]".to_owned(),
        "[".repeat(100_000),
        json!({ "name": long, "ownerId": long, "platform": 1, "interval": u64::MAX }).to_string(),
        json!({ "deviceIds": [long], "capability": long, "arguments": long }).to_string(),
        json!({ "pattern": long, "minutes": -1, "keepDays": u64::MAX }).to_string(),
    ];
    let query = format!(
        "?limit={0}&page={0}&from=never&to=%00&q={long}&action=%ff&range=1&level={0}",
        u64::MAX
    );
    for (path, item) in &document.paths.paths {
        // Readiness answers 503 without a database, as it should; sign-out ends the session
        // the others need.
        if path == "/health/ready" || path.starts_with("/api/auth/logout") {
            continue;
        }
        let parameter = |value: &str| {
            let mut path = path.clone();
            while let (Some(from), Some(to)) = (path.find('{'), path.find('}')) {
                path.replace_range(from..=to, value);
            }
            path
        };
        let paths = [parameter("%ff"), parameter(&long), parameter("-1") + &query];
        let mut methods = Vec::new();
        if item.get.is_some() {
            methods.push("GET");
        }
        if item.post.is_some() {
            methods.push("POST");
        }
        if item.put.is_some() {
            methods.push("PUT");
        }
        if item.patch.is_some() {
            methods.push("PATCH");
        }
        if item.delete.is_some() {
            methods.push("DELETE");
        }
        for method in methods {
            for path in &paths {
                for body in &bodies {
                    let mut request = build(method, path, Some(&admin), None);
                    request.headers_mut().insert(
                        CONTENT_TYPE,
                        "application/json".parse().expect("content type"),
                    );
                    *request.body_mut() = Body::from(body.clone());
                    let response = send(app.clone(), request).await;
                    assert!(
                        !response.status.is_server_error(),
                        "{method} {path:.100} {}: {}",
                        response.status,
                        response.body
                    );
                }
            }
        }
    }
}

async fn issue(app: &axum::Router, session: &Account) -> Account {
    let body = json!({ "name": "MCP", "scopes": ["read"], "expiresInDays": 1 });
    let response = send(
        app.clone(),
        build(
            "POST",
            "/api/auth/read-credentials",
            Some(session),
            Some(body),
        ),
    )
    .await;
    assert_eq!(response.status, 201);
    Account {
        id: session.id,
        token: response.body["data"]["token"]
            .as_str()
            .expect("access token")
            .to_owned(),
    }
}

#[tokio::test]
async fn mcp_readers_keep_the_same_device_and_role_limits() {
    let auth = test_auth(&Fakes::new(), true, false).await;
    let (_, document) = router(&auth).split_for_parts();
    let mut reads = std::collections::BTreeSet::from([
        "activity",
        "apps/{appKey}/logs",
        "commands/{commandId}",
        "devices",
        "devices/{deviceId}",
        "devices/{deviceId}/commands",
        "devices/{deviceId}/sharing",
        "devices/{deviceId}/telemetry",
        "devices/{deviceId}/telemetry/{fieldId}",
        "me",
    ]);
    for (path, item) in &document.paths.paths {
        let Some(suffix) = path.strip_prefix("/api/mcp/v1/") else {
            continue;
        };
        assert!(reads.remove(suffix), "unexpected MCP read {path}");
        let get = item.get.as_ref().expect("GET");
        assert!(
            get.operation_id
                .as_deref()
                .is_some_and(|id| id.starts_with("mcp_"))
        );
        assert!(get.security.is_some());
        assert!(
            item.post.is_none()
                && item.patch.is_none()
                && item.put.is_none()
                && item.delete.is_none(),
            "{path}"
        );
        let session = if suffix == "me" {
            "/api/auth/me".to_owned()
        } else {
            format!("/api/v1/{suffix}")
        };
        assert_eq!(
            statuses("GET", path).await,
            statuses("GET", &session).await,
            "{path}"
        );
    }
    assert!(reads.is_empty(), "missing MCP reads {reads:?}");
}

#[tokio::test]
async fn mcp_reads_require_scoped_tokens_and_cannot_change_anything() {
    let me = "/api/mcp/v1/me";
    let disabled = crate::helpers::testing::app().await;
    assert_eq!(
        send(disabled, build("GET", me, None, None)).await.status,
        404
    );
    let fakes = Fakes::new();
    let auth = test_auth(&fakes, true, false).await;
    let admin = administrator(&auth).await;
    let app = crate::helpers::testing::with_auth(auth.clone());
    fakes.clock.advance(SignedDuration::from_secs(1));
    let reader = issue(&app, &admin).await;
    let result = send(app.clone(), build("GET", me, Some(&reader), None)).await;
    assert_eq!(result.status, 200);
    assert_eq!(result.headers[CACHE_CONTROL], "no-store");
    assert_eq!(
        result.body["data"],
        json!({ "username": "admin", "role": "administrator", "readOnly": true })
    );
    for (method, path, caller, expected) in [
        ("GET", me, &admin, 401),
        ("GET", "/api/mcp/v1/devices", &admin, 401),
        ("GET", "/api/v1/devices", &reader, 401),
        ("GET", "/api/auth/me", &reader, 401),
        ("GET", "/api/admin/users", &reader, 401),
        ("POST", "/api/v1/commands", &reader, 401),
        ("POST", "/api/auth/read-credentials", &reader, 401),
        ("POST", "/api/mcp/v1/commands", &reader, 404),
        (
            "DELETE",
            "/api/mcp/v1/devices/00000000-0000-7000-8000-000000000000",
            &reader,
            405,
        ),
        (
            "PATCH",
            "/api/mcp/v1/devices/00000000-0000-7000-8000-000000000000/sharing",
            &reader,
            405,
        ),
    ] {
        assert_eq!(
            send(app.clone(), build(method, path, Some(caller), None))
                .await
                .status,
            expected,
            "{method} {path}"
        );
    }
    let revoke = "/api/auth/read-credentials/current";
    assert_eq!(
        send(app.clone(), build("DELETE", revoke, Some(&reader), None))
            .await
            .status,
        204
    );
    assert_eq!(
        send(app, build("GET", me, Some(&reader), None))
            .await
            .status,
        401
    );
}

#[tokio::test]
async fn mcp_refuses_broad_tokens_when_personal_tokens_are_enabled() {
    let fakes = Fakes::new();
    let auth = test_auth(&fakes, true, true).await;
    let admin = administrator(&auth).await;
    fakes.clock.advance(SignedDuration::from_secs(1));
    let app = crate::helpers::testing::with_auth(auth);
    let issued = send(
        app.clone(),
        build(
            "POST",
            "/api/auth/tokens",
            Some(&admin),
            Some(json!({
                "name": "operator", "scopes": ["read", "write"], "expiresInDays": 1
            })),
        ),
    )
    .await;
    assert_eq!(issued.status, 201);
    let token = Account {
        id: admin.id,
        token: issued.body["data"]["token"]
            .as_str()
            .expect("personal token")
            .to_owned(),
    };
    let result = send(app, build("GET", "/api/mcp/v1/devices", Some(&token), None)).await;
    assert_eq!(result.status, 403);
}

#[tokio::test]
async fn mcp_log_reads_stop_after_the_administrator_loses_access() {
    let fakes = Fakes::new();
    let auth = test_auth(&fakes, true, false).await;
    let admin = administrator(&auth).await;
    let operator = account(&auth, &admin, "operator", Role::Administrator).await;
    let manager = account(&auth, &admin, "manager", Role::Manager).await;
    let services = services();
    let file = "apps:\n  wiki:\n    name: Wiki\n    address: https://wiki.example.test\n    access: public\n";
    assert_eq!(services.apps.load(file).await.expect("apps"), None);
    let app = with_services(config(), auth, services);
    fakes.clock.advance(SignedDuration::from_secs(1));
    let reader = issue(&app, &operator).await;
    let limited = issue(&app, &manager).await;
    let logs = "/api/mcp/v1/apps/wiki/logs";
    for (caller, status) in [(&reader, 200), (&limited, 403)] {
        assert_eq!(
            send(app.clone(), build("GET", logs, Some(caller), None))
                .await
                .status,
            status
        );
    }
    fakes.clock.advance(SignedDuration::from_secs(1));
    let path = format!("/api/admin/users/{}", operator.id);
    let demote = build(
        "PATCH",
        &path,
        Some(&admin),
        Some(json!({ "role": "user" })),
    );
    assert_eq!(send(app.clone(), demote).await.status, 200);
    assert_eq!(
        send(app, build("GET", logs, Some(&reader), None))
            .await
            .status,
        401
    );
}

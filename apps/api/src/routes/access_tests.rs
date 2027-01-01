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
use rsauth::Role;
use serde_json::json;

use crate::helpers::accounts::AuthAccounts;
use crate::helpers::testing::{
    Account, PIN, Services, account, administrator, auth, config, send, services, with_services,
};
use crate::routes::router;

/// Calls `method path` in a fresh hub with one device, as each caller, and returns the statuses.
async fn statuses(method: &str, path: &str) -> Vec<u16> {
    let mut statuses = Vec::new();
    for caller in 0..5 {
        let auth = auth().await;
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
        let response = send(app, build(method, &path, account[caller], body)).await;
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
    if path.starts_with("/api/v1/devices/{") {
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

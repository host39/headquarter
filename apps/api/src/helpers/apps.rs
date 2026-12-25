//! The apps file and the apps' health checks while the server runs (#35, #39).
//!
//! The hub reads the file every few seconds and loads it when its bytes change, so an edit takes
//! effect with no restart. A file that cannot be read or parsed leaves the last good list in place
//! and shows its error on App Configuration. Health checks are plain `GET`s of each app's health
//! path, at most [`PARALLEL`] at a time, with no redirects followed.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::header::USER_AGENT;
use axum::http::{Method, Request};
use headquarter_core::{AppRepository, AppService, DomainError, FileError, Probe, SystemClock};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use rustls::{ClientConfig, RootCertStore};
use tokio::task::JoinSet;

/// How often the hub looks at the apps file.
const RELOAD: Duration = Duration::from_secs(5);

/// How often each app's health is checked, and how long one check may take.
const CHECK: Duration = Duration::from_secs(60);
const TIMEOUT: Duration = Duration::from_secs(10);

/// Health checks running at once.
const PARALLEL: usize = 16;

/// What the last read found, so an unchanged file or the same error is not handled again.
#[derive(Default, Eq, PartialEq)]
pub struct Seen(Option<Result<Vec<u8>, String>>);

/// The apps service on `repository` for the apps file at `path`, loaded once, and what that read
/// found for [`watch`]; `None` without a file.
pub async fn open(
    repository: Arc<dyn AppRepository>,
    path: Option<&Path>,
) -> (AppService, Option<(PathBuf, Seen)>) {
    let apps = AppService::new(
        repository,
        Arc::new(SystemClock),
        path.map(|path| path.display().to_string()),
    );
    let Some(path) = path else {
        tracing::info!("api.apps.off");
        return (apps, None);
    };
    let mut seen = Seen::default();
    reload(&apps, path, &mut seen).await;
    (apps, Some((path.to_path_buf(), seen)))
}

/// Reads the apps file and loads it when it changed since `seen`.
pub async fn reload(apps: &AppService, path: &Path, seen: &mut Seen) {
    let current = read(path).await;
    if seen.0.as_ref() == Some(&current) {
        return;
    }
    let outcome = match &current {
        Ok(bytes) => match std::str::from_utf8(bytes) {
            Ok(text) => apps.load(text).await,
            Err(_) => fail(apps, FileError::new("The file is not UTF-8 text.", None)),
        },
        Err(message) => fail(apps, FileError::new(message.clone(), None)),
    };
    if report(path, outcome) {
        seen.0 = Some(current);
    } else {
        // Retried on the next look: the file did not change, the database failed.
        seen.0 = None;
    }
}

/// The bytes of a file, or why it cannot be read, for people.
pub(crate) async fn read(path: &Path) -> Result<Vec<u8>, String> {
    let owned = path.to_path_buf();
    tokio::task::spawn_blocking(move || std::fs::read(&owned))
        .await
        .map_err(|error| error.to_string())
        .and_then(|read| read.map_err(|error| error.to_string()))
        .map_err(|error| format!("The hub cannot read {}: {error}.", path.display()))
}

/// Logs a load; `false` when it failed for a reason other than the file.
fn report(path: &Path, outcome: Result<Option<FileError>, DomainError>) -> bool {
    match outcome {
        Ok(None) => tracing::info!(path = %path.display(), "api.apps.loaded"),
        Ok(Some(error)) => tracing::warn!(
            path = %path.display(),
            line = error.line,
            error = error.message,
            "api.apps.file.invalid"
        ),
        Err(error) => {
            tracing::warn!(path = %path.display(), error = %error, "api.apps.load.failed");
            return false;
        }
    }
    true
}

fn fail(apps: &AppService, error: FileError) -> Result<Option<FileError>, DomainError> {
    apps.fail(error.clone())?;
    Ok(Some(error))
}

/// Reloads the apps file whenever it changes.
pub async fn watch(apps: AppService, path: PathBuf, mut seen: Seen) {
    let mut every = tokio::time::interval(RELOAD);
    loop {
        every.tick().await;
        reload(&apps, &path, &mut seen).await;
    }
}

/// Checks each app's health every minute.
pub async fn check(apps: AppService) {
    let client = Arc::new(client());
    let mut every = tokio::time::interval(CHECK);
    loop {
        every.tick().await;
        let checks = apps.checks();
        for chunk in checks.chunks(PARALLEL) {
            let mut running = JoinSet::new();
            for (key, url) in chunk.iter().cloned() {
                let client = client.clone();
                running.spawn(async move { (key, probe(&client, &url).await) });
            }
            while let Some(done) = running.join_next().await {
                if let Ok((key, probe)) = done
                    && let Err(error) = apps.record(&key, probe)
                {
                    tracing::warn!(app = key, error = %error, "api.apps.health.failed");
                }
            }
        }
    }
}

type HealthClient = Client<HttpsConnector<HttpConnector>, Body>;

/// An HTTP and HTTPS client on Mozilla's roots; rustls gets its provider explicitly.
fn client() -> HealthClient {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("aws-lc-rs supports the default protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut http = HttpConnector::new();
    http.enforce_http(false);
    http.set_connect_timeout(Some(TIMEOUT));
    let https = HttpsConnectorBuilder::new()
        .with_tls_config(tls)
        .https_or_http()
        .enable_http1()
        .wrap_connector(http);
    Client::builder(TokioExecutor::new()).build(https)
}

async fn probe(client: &HealthClient, url: &str) -> Probe {
    let started = Instant::now();
    let request = Request::builder()
        .method(Method::GET)
        .uri(url)
        .header(USER_AGENT, "Headquarter health check")
        .body(Body::empty());
    let answer = match request {
        Ok(request) => tokio::time::timeout(TIMEOUT, client.request(request))
            .await
            .map_err(|_| "No answer within 10 seconds.".to_owned())
            .and_then(|answer| answer.map_err(|error| error.to_string())),
        Err(error) => Err(error.to_string()),
    };
    let millis = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    match answer {
        Ok(response) => Probe {
            code: Some(response.status().as_u16()),
            millis,
            error: None,
        },
        Err(error) => Probe {
            code: None,
            millis,
            error: Some(error),
        },
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::Router;
    use axum::http::StatusCode;
    use axum::routing::get;
    use headquarter_core::testing::{FixedClock, MemoryApps};
    use headquarter_core::{Caller, HealthStatus, Level};
    use tokio::net::TcpListener;
    use uuid::Uuid;

    use super::*;

    fn service(path: &Path) -> AppService {
        AppService::new(
            Arc::new(MemoryApps::default()),
            Arc::new(FixedClock::new()),
            Some(path.display().to_string()),
        )
    }

    fn admin() -> Caller {
        Caller::Account {
            id: Uuid::now_v7(),
            level: Level::Administrator,
        }
    }

    #[tokio::test]
    async fn reloads_on_change_and_keeps_the_last_good_list() {
        let folder = std::env::temp_dir().join(format!("headquarter-apps-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&folder).expect("folder");
        let path = folder.join("apps.yaml");
        let apps = service(&path);
        let mut seen = Seen::default();

        reload(&apps, &path, &mut seen).await;
        let configuration = apps.configuration(&admin()).await.expect("config");
        assert!(configuration.file.error.is_some(), "missing file");

        std::fs::write(
            &path,
            "apps:\n  wiki:\n    name: Wiki\n    address: http://wiki\n",
        )
        .expect("write");
        reload(&apps, &path, &mut seen).await;
        assert_eq!(apps.list(&admin()).await.expect("list").len(), 1);

        std::fs::write(
            &path,
            "apps:\n  wiki:\n    name: Wiki\n    adress: http://wiki\n",
        )
        .expect("write");
        reload(&apps, &path, &mut seen).await;
        let configuration = apps.configuration(&admin()).await.expect("config");
        assert_eq!(configuration.apps.len(), 1, "the last good list stays");
        assert_eq!(
            configuration.file.error.and_then(|error| error.line),
            Some(4)
        );
        std::fs::remove_dir_all(&folder).expect("cleanup");
    }

    #[tokio::test]
    async fn probes_answers_and_silence() {
        let server = Router::new()
            .route("/ok", get(|| async { "ok" }))
            .route("/broken", get(|| async { StatusCode::SERVICE_UNAVAILABLE }));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        tokio::spawn(async move { axum::serve(listener, server).await });
        let client = client();

        let up = probe(&client, &format!("http://{address}/ok")).await;
        assert_eq!(up.code, Some(200));
        let down = probe(&client, &format!("http://{address}/broken")).await;
        assert_eq!(down.code, Some(503));
        let closed = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let unused = closed.local_addr().expect("address");
        drop(closed);
        let silent = probe(&client, &format!("http://{unused}/")).await;
        assert_eq!(silent.code, None);
        assert!(silent.error.is_some());

        let apps = service(Path::new("/unused"));
        apps.load(&format!(
            "apps:\n  web:\n    name: Web\n    address: http://{address}\n    health: /ok\n"
        ))
        .await
        .expect("load");
        apps.record("web", up).expect("record");
        let view = apps.get(&admin(), "web").await.expect("get");
        assert_eq!(
            view.health.map(|health| health.status),
            Some(HealthStatus::Up)
        );
    }
}

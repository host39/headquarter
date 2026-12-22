//! Serves the administration API, with a limit on the time a shutdown takes.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use axum::Router;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

/// Time open requests have to finish once the server is asked to stop. Below the 10 seconds
/// `docker stop` waits before it kills the process, with room to close the pool.
pub const SHUTDOWN: Duration = Duration::from_secs(8);

/// Serves `app` on `listener` until `shutdown` resolves, then gives open requests `limit` to
/// finish, so a log stream or a slow client cannot keep the server running. Requests that are
/// still open then end with the process.
///
/// Each request carries its peer as `ConnectInfo<SocketAddr>`, which feeds RSAuth's per-IP limits
/// and `AUTH_TRUSTED_PROXIES`.
pub async fn serve(
    listener: TcpListener,
    app: Router,
    limit: Duration,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> io::Result<()> {
    let (stop, stopping) = oneshot::channel();
    let served = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        shutdown.await;
        let _ = stop.send(());
    });
    let late = async {
        if stopping.await.is_err() {
            std::future::pending::<()>().await;
        }
        tokio::time::sleep(limit).await;
    };
    tokio::select! {
        served = served.into_future() => served,
        () = late => {
            tracing::warn!("api.server.shutdown.requests-dropped");
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::routing::get;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpStream;

    use super::*;

    #[tokio::test]
    async fn stops_while_a_request_never_finishes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        let (entered, running) = oneshot::channel();
        let entered = Arc::new(Mutex::new(Some(entered)));
        let app = Router::new().route(
            "/",
            get(move || async move {
                if let Some(entered) = entered.lock().expect("lock").take() {
                    let _ = entered.send(());
                }
                std::future::pending::<()>().await;
            }),
        );
        let (stop, stopped) = oneshot::channel::<()>();
        let server = tokio::spawn(serve(listener, app, Duration::from_millis(200), async {
            let _ = stopped.await;
        }));

        let mut client = TcpStream::connect(address).await.expect("connect");
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .expect("send");
        running.await.expect("the request reached its handler");
        stop.send(()).expect("server is running");

        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("the server kept waiting for the request")
            .expect("task")
            .expect("served");
    }
}

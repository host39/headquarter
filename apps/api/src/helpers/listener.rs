//! The device listener's own TLS accept loop (ADR-009, "Device Identity on the Wire").
//!
//! - TLS 1.3 only, on aws-lc-rs with hybrid post-quantum key exchange preferred; no session
//!   resumption and no 0-RTT data.
//! - Every connection must present a client certificate with an Ed25519 key. The handshake proves
//!   possession; the certificate's names and dates are ignored. Handlers get the key's pin and the
//!   peer address as a [`Peer`] extension and authorize each request against the database.
//! - Connections from outside the configured networks are closed before the handshake, each
//!   address (an IPv6 /64) may start a limited number of handshakes, and at most [`CONNECTIONS`]
//!   are open at once; the listener stops accepting while that many are.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use headquarter_core::BoxError;
use headquarter_protocol::KeyHash;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{NoServerSessionStorage, ResolvesServerCert};
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, PeerIncompatible, ServerConfig,
    SignatureScheme,
};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;
use tower::Service;

use crate::helpers::certificate::pin;
use crate::helpers::limits::{Buckets, Network, source};

/// Handshakes an address may start at once, and how often it gets one more.
const HANDSHAKES: u32 = 30;
const HANDSHAKE_EVERY: Duration = Duration::from_secs(2);
/// Connections open at once, across every peer.
const CONNECTIONS: usize = 1024;
/// Time a peer gets to finish the TLS handshake.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Time a peer gets to send a request's headers; an idle keep-alive connection closes after it.
const HEADER_TIMEOUT: Duration = Duration::from_secs(60);

/// Who sent a request: the pin of its client certificate's key and its address.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Peer {
    pub key: KeyHash,
    pub address: IpAddr,
}

/// The listener's TLS configuration, serving the certificate `certificates` resolves.
pub fn tls(
    provider: Arc<CryptoProvider>,
    certificates: Arc<dyn ResolvesServerCert>,
) -> Result<ServerConfig, rustls::Error> {
    let verifier = DeviceKeys {
        algorithms: provider.signature_verification_algorithms,
    };
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(Arc::new(verifier))
        .with_cert_resolver(certificates);
    config.session_storage = Arc::new(NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    config.max_early_data_size = 0;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

/// Accepts device connections until the future is dropped.
pub async fn serve(
    listener: TcpListener,
    config: Arc<ServerConfig>,
    networks: Arc<[Network]>,
    router: Router,
) {
    let acceptor = TlsAcceptor::from(config);
    let handshakes = Buckets::new(HANDSHAKES, HANDSHAKE_EVERY);
    let open = Arc::new(Semaphore::new(CONNECTIONS));
    loop {
        let Ok(permit) = open.clone().acquire_owned().await else {
            return;
        };
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(error) => {
                // Usually out of file descriptors: wait instead of spinning.
                tracing::warn!(error = %error, "api.device-listener.accept.failed");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let address = peer.ip().to_canonical();
        if !admit(&networks, &handshakes, address) {
            continue;
        }
        let (acceptor, router) = (acceptor.clone(), router.clone());
        tokio::spawn(async move {
            if let Err(error) = connection(stream, address, acceptor, router).await {
                tracing::debug!(%address, error = %error, "api.device-listener.connection.closed");
            }
            drop(permit);
        });
    }
}

/// Whether `address` may start a handshake: inside the networks and within its budget.
fn admit(networks: &[Network], handshakes: &Buckets<IpAddr>, address: IpAddr) -> bool {
    if !networks.iter().any(|network| network.contains(address)) {
        tracing::debug!(%address, "api.device-listener.address.refused");
        false
    } else if handshakes.take(source(address), Instant::now()).is_err() {
        tracing::debug!(%address, "api.device-listener.handshake.limited");
        false
    } else {
        true
    }
}

async fn connection(
    stream: tokio::net::TcpStream,
    address: IpAddr,
    acceptor: TlsAcceptor,
    router: Router,
) -> Result<(), BoxError> {
    let tls = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await??;
    let key = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(<[CertificateDer<'_>]>::first)
        .and_then(pin)
        .ok_or("no Ed25519 client certificate")?;
    let peer = Peer { key, address };
    let service = service_fn(move |mut request: hyper::Request<Incoming>| {
        request.extensions_mut().insert(peer);
        let mut router = router.clone();
        async move { router.call(request).await }
    });
    http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT)
        .serve_connection(TokioIo::new(tls), service)
        .await?;
    Ok(())
}

/// Accepts any well-formed certificate with an Ed25519 key; the TLS 1.3 `CertificateVerify`
/// signature proves the peer holds the key.
#[derive(Debug)]
struct DeviceKeys {
    algorithms: WebPkiSupportedAlgorithms,
}

impl ClientCertVerifier for DeviceKeys {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        pin(end_entity)
            .map(|_| ClientCertVerified::assertion())
            .ok_or(rustls::Error::InvalidCertificate(
                CertificateError::BadEncoding,
            ))
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _certificate: &CertificateDer<'_>,
        _signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, certificate, signature, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

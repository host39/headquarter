//! The device listener's own TLS accept loop (ADR-009, "Device Identity on the Wire").
//!
//! - TLS 1.3 only, on aws-lc-rs with hybrid post-quantum key exchange preferred; no session
//!   resumption and no 0-RTT data.
//! - Every connection must present a client certificate with an Ed25519 key. The handshake proves
//!   possession; the certificate's names and dates are ignored. Handlers get the key's pin and the
//!   peer address as a [`Peer`] extension and authorize each request against the database.
//! - Only configured TCP proxies must supply a PROXY v2 preface within the handshake deadline.
//! - Device sources outside the configured networks are closed before the handshake, and each
//!   address (an IPv6 /64) may start a limited number of handshakes.
//! - A connection is a stranger until a request on it comes from an enrolled key ([`Place`]).
//!   Strangers share a few places and a few seconds each; when the share is full, the oldest one
//!   makes room, so they can never keep a device out. A refused key's connection closes.
//! - Each enrolled key may hold a few connections; a further one closes its oldest.

use std::collections::{BTreeMap, HashMap};
use std::convert::Infallible;
use std::net::IpAddr;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use axum::Router;
use headquarter_core::BoxError;
use headquarter_protocol::KeyHash;
use hyper::body::Incoming;
use hyper::header::{CONNECTION, HeaderValue};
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
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant as TokioInstant, sleep_until, timeout_at};
use tokio_rustls::TlsAcceptor;
use tower::Service;

use crate::helpers::certificate::pin;
use crate::helpers::firewall_reads::{ConnectionId, FirewallReads};
use crate::helpers::limits::{Buckets, Network, source};

mod proxy;

/// How often an address gets one more handshake.
const HANDSHAKE_EVERY: Duration = Duration::from_secs(2);
/// Pending proxy prefaces have their own small allowance, separate from handshakes.
const MAX_PREFACES: usize = 32;
/// Time a peer gets to finish the TLS handshake.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Time a peer gets to send a request's headers; an idle keep-alive connection closes after it.
const HEADER_TIMEOUT: Duration = Duration::from_secs(60);

/// How many connections the listener holds, and for how long.
#[derive(Clone, Copy, Debug)]
pub struct DeviceLimits {
    /// Handshakes an address may start at once.
    pub handshakes: u32,
    /// Connections open at once that no enrolled key has used yet, handshakes included.
    pub strangers: usize,
    /// Time such a connection gets to show an enrolled key, handshake included.
    pub stranger_time: Duration,
    /// Connections open at once across enrolled keys.
    pub enrolled: usize,
    /// Connections one enrolled key may hold; agents use one.
    pub per_key: usize,
}

impl Default for DeviceLimits {
    fn default() -> Self {
        Self {
            handshakes: 30,
            strangers: 256,
            stranger_time: Duration::from_secs(10),
            enrolled: 1024,
            per_key: 4,
        }
    }
}

/// Who sent a request: the pin of its client certificate's key, its address, and the place its
/// connection holds.
#[derive(Clone)]
pub struct Peer {
    pub key: KeyHash,
    pub address: IpAddr,
    pub place: Place,
    pub connection: ConnectionId,
}

/// The place one connection holds among the open ones.
#[derive(Clone)]
pub struct Place {
    places: Arc<Places>,
    proxy_started: Option<TokioInstant>,
    id: u64,
    refused: Arc<AtomicBool>,
}

impl Place {
    fn deadline(&self, duration: Duration) -> TokioInstant {
        self.proxy_started.unwrap_or_else(TokioInstant::now) + duration
    }

    /// Moves the connection out of the strangers' share: a request on it came from the enrolled
    /// `key`. It stays a stranger while the enrolled keys' places are all taken.
    pub fn enrolled(&self, key: KeyHash) {
        let mut open = self.places.lock();
        let Some(close) = open.strangers.remove(&self.id) else {
            return;
        };
        let limits = self.places.limits;
        if let Some(held) = open.keys.get_mut(&key)
            && held.len() >= limits.per_key
            && let Some((_, oldest)) = held.pop_first()
        {
            oldest.notify_one();
            open.enrolled -= 1;
        }
        if open.enrolled >= limits.enrolled {
            open.strangers.insert(self.id, close);
            return;
        }
        open.keys.entry(key).or_default().insert(self.id, close);
        open.enrolled += 1;
    }

    /// Closes the connection after the answer: the hub refused its key.
    pub fn refuse(&self) {
        self.refused.store(true, Ordering::Relaxed);
    }

    /// The same for a refusal that says nothing about a connection an enrolled key already uses.
    pub fn refuse_stranger(&self) {
        if self.is_stranger() {
            self.refuse();
        }
    }

    fn is_stranger(&self) -> bool {
        self.places.lock().strangers.contains_key(&self.id)
    }
}

/// The open connections, each with the signal that closes it. Ids rise, so the first entry of a
/// map is its oldest connection.
struct Places {
    limits: DeviceLimits,
    open: Mutex<Open>,
}

#[derive(Default)]
struct Open {
    next: u64,
    strangers: BTreeMap<u64, Arc<Notify>>,
    keys: HashMap<KeyHash, BTreeMap<u64, Arc<Notify>>>,
    enrolled: usize,
}

impl Places {
    fn lock(&self) -> MutexGuard<'_, Open> {
        self.open.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A new connection's place, closing the oldest stranger when their share is full.
    fn enter(self: &Arc<Self>, proxy_started: Option<TokioInstant>) -> (Place, Arc<Notify>) {
        let close = Arc::new(Notify::new());
        let mut open = self.lock();
        if open.strangers.len() >= self.limits.strangers
            && let Some((_, oldest)) = open.strangers.pop_first()
        {
            oldest.notify_one();
        }
        let id = open.next;
        open.next += 1;
        open.strangers.insert(id, close.clone());
        let places = self.clone();
        let refused = Arc::default();
        let place = Place {
            places,
            proxy_started,
            id,
            refused,
        };
        (place, close)
    }

    fn leave(&self, id: u64, key: Option<KeyHash>) {
        let mut open = self.lock();
        open.strangers.remove(&id);
        let Some(key) = key else {
            return;
        };
        if let Some(held) = open.keys.get_mut(&key) {
            let removed = held.remove(&id).is_some();
            if held.is_empty() {
                open.keys.remove(&key);
            }
            open.enrolled -= usize::from(removed);
        }
    }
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
    trusted_proxies: Arc<[Network]>,
    limits: DeviceLimits,
    router: Router,
    firewall: Arc<FirewallReads>,
) {
    let acceptor = TlsAcceptor::from(config);
    let handshakes = Arc::new(Buckets::new(limits.handshakes, HANDSHAKE_EVERY));
    let prefaces = Arc::new(Semaphore::new(limits.strangers.min(MAX_PREFACES)));
    let places = Arc::new(Places {
        limits,
        open: Mutex::default(),
    });
    loop {
        let (mut stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(error) => {
                // Usually out of file descriptors: wait instead of spinning.
                tracing::warn!(error = %error, "api.device-listener.accept.failed");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let address = peer.ip().to_canonical();
        let origin = if trusted_proxies
            .iter()
            .any(|network| network.contains(address))
        {
            let Ok(permit) = prefaces.clone().try_acquire_owned() else {
                continue;
            };
            Origin::Proxy {
                permit,
                started: TokioInstant::now(),
                places: places.clone(),
                networks: networks.clone(),
                handshakes: handshakes.clone(),
            }
        } else if admit(&networks, &handshakes, address) {
            Origin::Direct(places.enter(None))
        } else {
            continue;
        };
        let (acceptor, router) = (acceptor.clone(), router.clone());
        let firewall = firewall.clone();
        tokio::spawn(async move {
            let (address, (place, close)) = match origin {
                Origin::Direct(slot) => (address, slot),
                Origin::Proxy {
                    permit,
                    started,
                    places,
                    networks,
                    handshakes,
                } => {
                    let deadline = started + limits.stranger_time.min(HANDSHAKE_TIMEOUT);
                    let Ok(Ok(source)) = timeout_at(deadline, proxy::source(&mut stream)).await
                    else {
                        return;
                    };
                    if TokioInstant::now() >= deadline || !admit(&networks, &handshakes, source) {
                        return;
                    }
                    drop(permit);
                    (source, places.enter(Some(started)))
                }
            };
            let mut key = None;
            let lifetime = Arc::new(());
            let id = ConnectionId::new(&lifetime);
            // A block, so that the connection lets go of `key` before the place is left.
            {
                let served = connection(
                    stream,
                    address,
                    acceptor,
                    router,
                    place.clone(),
                    id.clone(),
                    &mut key,
                );
                let served = pin!(served);
                if let Err(error) = hold(served, &place, &close).await {
                    tracing::debug!(%address, error = %error, "api.device-listener.connection.closed");
                }
            }
            drop(lifetime);
            firewall.leave_connection(&id);
            place.places.leave(place.id, key);
        });
    }
}

/// Serves a connection until it ends, its place is taken, or it stays a stranger for too long.
async fn hold(
    mut served: Pin<&mut impl Future<Output = Result<(), BoxError>>>,
    place: &Place,
    close: &Notify,
) -> Result<(), BoxError> {
    tokio::select! {
        result = &mut served => return result,
        () = close.notified() => return Err("its place was taken".into()),
        () = sleep_until(place.deadline(place.places.limits.stranger_time)) => {
            if place.is_stranger() {
                return Err("no enrolled key in time".into());
            }
        }
    }
    tokio::select! {
        result = served => result,
        () = close.notified() => Err("its place was taken".into()),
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

/// Only an admitted source may displace a stranger. Pending proxies hold
/// a separate permit and share the original deadline with the TLS handshake.
enum Origin {
    Direct((Place, Arc<Notify>)),
    Proxy {
        permit: OwnedSemaphorePermit,
        started: TokioInstant,
        places: Arc<Places>,
        networks: Arc<[Network]>,
        handshakes: Arc<Buckets<IpAddr>>,
    },
}

async fn connection(
    stream: tokio::net::TcpStream,
    address: IpAddr,
    acceptor: TlsAcceptor,
    router: Router,
    place: Place,
    connection_id: ConnectionId,
    used: &mut Option<KeyHash>,
) -> Result<(), BoxError> {
    let tls = timeout_at(place.deadline(HANDSHAKE_TIMEOUT), acceptor.accept(stream)).await??;
    let key = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(<[CertificateDer<'_>]>::first)
        .and_then(pin)
        .ok_or("no Ed25519 client certificate")?;
    *used = Some(key);
    let peer = Peer {
        key,
        address,
        place,
        connection: connection_id,
    };
    let service = service_fn(move |mut request: hyper::Request<Incoming>| {
        request.extensions_mut().insert(peer.clone());
        let place = peer.place.clone();
        let mut router = router.clone();
        async move {
            let mut response = router.call(request).await?;
            if place.refused.load(Ordering::Relaxed) {
                response
                    .headers_mut()
                    .insert(CONNECTION, HeaderValue::from_static("close"));
            }
            Ok::<_, Infallible>(response)
        }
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

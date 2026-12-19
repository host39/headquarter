//! The agent's TLS ([ADR-007], [ADR-009]): TLS 1.3 on aws-lc-rs with hybrid post-quantum key
//! exchange preferred, the device certificate as client certificate, and the hub accepted only
//! when the SHA-256 of its key is pinned. Names and dates are ignored, so the device clock and
//! the hub's address play no part in trust. No session resumption.
//!
//! [ADR-007]: https://github.com/host39/headquarter/blob/main/docs/adr/007-agent-language-and-footprint.md
//! [ADR-009]: https://github.com/host39/headquarter/blob/main/docs/adr/009-device-enrollment-identity-and-trust.md

use std::sync::Arc;

use headquarter_protocol::KeyHash;
use rustls::client::Resumption;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, PeerIncompatible, SignatureScheme,
};

use crate::identity::{Identity, hash};

/// The client configuration for `identity`, accepting a hub whose key hash is in `pins`.
pub fn client(identity: &Identity, pins: &[KeyHash]) -> Result<Arc<ClientConfig>, rustls::Error> {
    // Passed to this configuration only, never installed process-wide.
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = Pinned {
        pins: pins.to_vec(),
        algorithms: provider.signature_verification_algorithms,
    };
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(identity.pkcs8().to_vec()));
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_client_auth_cert(
            vec![CertificateDer::from(identity.certificate().to_vec())],
            key,
        )?;
    config.resumption = Resumption::disabled();
    config.enable_sni = false;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// Accepts the hub when the hash of its certificate's key is pinned and its TLS 1.3 signature
/// checks out with that key.
#[derive(Debug)]
struct Pinned {
    pins: Vec<KeyHash>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let parsed = webpki::EndEntityCert::try_from(end_entity)
            .map_err(|_| rustls::Error::InvalidCertificate(CertificateError::BadEncoding))?;
        let key = hash(parsed.subject_public_key_info().as_ref());
        if self.pins.contains(&key) {
            Ok(ServerCertVerified::assertion())
        } else {
            tracing::warn!(key = %key, "agent.hub.pin-mismatch");
            Err(rustls::Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ))
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn provider() -> rustls::crypto::CryptoProvider {
        rustls::crypto::aws_lc_rs::default_provider()
    }

    #[test]
    fn post_quantum_key_exchange_comes_first() {
        let first = provider().kx_groups[0].name();
        assert_eq!(first, rustls::NamedGroup::X25519MLKEM768);
    }

    #[test]
    fn accepts_only_pinned_keys() {
        let hub = Identity::generate().expect("hub key");
        let certificate = CertificateDer::from(hub.certificate().to_vec());
        let name = ServerName::try_from("headquarter").expect("name");
        let verifier = |pins: Vec<KeyHash>| Pinned {
            pins,
            algorithms: provider().signature_verification_algorithms,
        };
        let check = |verifier: Pinned| {
            verifier.verify_server_cert(&certificate, &[], &name, &[], UnixTime::now())
        };
        assert!(check(verifier(vec![KeyHash([1; 32]), hub.key])).is_ok());
        assert!(check(verifier(vec![KeyHash([1; 32])])).is_err());
    }
}

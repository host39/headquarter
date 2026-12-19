//! Enrollment ([ADR-009], "Enrollment Flow"): a new key from the OS random generator, a TLS
//! connection that accepts only the hub pinned in the token, and the Enroll message. The key
//! replaces the old one only once the hub accepted it.
//!
//! [ADR-009]: https://github.com/host39/headquarter/blob/main/docs/adr/009-device-enrollment-identity-and-trust.md

use std::io;
use std::time::Duration;

use headquarter_protocol::{Enroll, Enrolled, Token, paths};

use crate::VERSION;
use crate::agent::route;
use crate::config::Config;
use crate::error::Failure;
use crate::http::{Connection, encode};
use crate::identity::Identity;
use crate::modules::Modules;
use crate::store::{ENROLL_KEY, KEY, NEXT_KEY, Saved, Store};
use crate::system::{hostname, now, platform};
use crate::tls;

const TIMEOUT: Duration = Duration::from_secs(30);

/// Redeems `token` and stores the new identity, the hub pins and the settings.
pub fn enroll(config: &Config, modules: &Modules, token: Token) -> Result<Enrolled, Failure> {
    let platform = platform();
    let message = Enroll {
        token: token.id,
        secret: token.secret,
        platform,
        hostname: hostname(),
        agent: VERSION.to_owned(),
        supported: modules.capabilities(platform),
        policy: modules.policy(config, platform),
        sent: now(),
    };
    message.validate()?;
    let store = Store::open(&config.state).map_err(Failure::State)?;
    let identity = Identity::generate()?;
    store
        .write(ENROLL_KEY, identity.pkcs8())
        .map_err(Failure::State)?;
    let tls = tls::client(&identity, &[token.pin]).map_err(io::Error::other)?;
    let mut connection = Connection::open(route(config), tls)?;
    let (body, gzip) = encode(&message);
    let body = connection
        .post(paths::ENROLL, &body, gzip, TIMEOUT)?
        .into_body()?;
    let enrolled: Enrolled =
        serde_json::from_slice(&body).map_err(|error| Failure::Answer(error.to_string()))?;
    enrolled
        .settings
        .validate()
        .map_err(|error| Failure::Answer(error.to_string()))?;
    store
        .save(&Saved {
            device: enrolled.device,
            pins: enrolled.settings.pins.clone(),
            settings: enrolled.settings.clone(),
        })
        .and_then(|()| store.rename(ENROLL_KEY, KEY))
        .and_then(|()| store.remove(NEXT_KEY))
        .map_err(Failure::State)?;
    tracing::info!(
        device = %enrolled.device,
        fingerprint = %identity.key.fingerprint(),
        state = ?enrolled.state,
        "agent.enrolled"
    );
    Ok(enrolled)
}

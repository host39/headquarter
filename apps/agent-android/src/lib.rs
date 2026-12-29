//! The Headquarter agent on Android ([ADR-013]): the agent core behind one JNI call. The app in
//! this folder gathers the fields through Android's APIs, unwraps the state directory's seal key
//! with the Keystore, and calls [`call`] with one JSON request; the core does the rest (identity,
//! pinned TLS, the consent filter, the buffer) exactly as on Linux and OpenWrt.
//!
//! A request names its `method`:
//!
//! - `enroll`: writes the config with `hub` and the keys of `policy`, if any, and redeems `token`.
//! - `cycle`: one run of the periodic job; answers the report interval for the next and whether
//!   the hub still waits for an administrator's approval.
//! - `status`: the device id, key fingerprint, hub and settings, or that it is not enrolled.
//! - `policy-get`: the device policy (the config's `fields`, `read_only` and `interval`), what it
//!   allows on this phone, every field the app reads (`supported`) and those the owner shares on
//!   the hub (`shared`).
//! - `policy-set`: changes those keys of the config; `null` sets a key back to its default.
//! - `disconnect`: discards the local enrollment and buffered samples without contacting the hub.
//!
//! The answer is `{"ok": ...}` or `{"error": "..."}`, with a `reason` where the app tells the
//! person what to do about it ([`Problem`]). Calls run one at a time.
//!
//! [ADR-013]: https://github.com/host39/headquarter/blob/main/docs/adr/013-android-agent-without-ui.md

mod jni;
mod snapshot;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use headquarter_agent::identity::Identity;
use headquarter_agent::store::{KEY, Seal, Store};
use headquarter_agent::system::platform;
use headquarter_agent::{Agent, Config, Failure, Modules, Timing, enroll};
use headquarter_protocol::{Background, Keys, Token};
use serde::Deserialize;
use serde_json::{Map, Value, json};

pub use crate::snapshot::{FIELDS, Snapshot};

/// The config file in the app's private files directory.
const CONFIG: &str = "config.json";
/// The error of a call that needs an enrollment; the app stops its job on it.
const NOT_ENROLLED: &str = "Not enrolled";

/// Why a request failed.
#[derive(Debug)]
struct Problem {
    message: String,
    /// `unreachable` (no answer over TLS from the pinned hub) or `removed` (the hub refuses this
    /// device, since an administrator rejected or revoked it).
    reason: Option<&'static str>,
}

impl From<String> for Problem {
    fn from(message: String) -> Self {
        Self {
            message,
            reason: None,
        }
    }
}

impl From<&str> for Problem {
    fn from(message: &str) -> Self {
        message.to_owned().into()
    }
}

impl From<Failure> for Problem {
    fn from(failure: Failure) -> Self {
        Self {
            reason: match &failure {
                Failure::Network(_) | Failure::Closed => Some("unreachable"),
                Failure::Status { status: 403, .. } => Some("removed"),
                _ => None,
            },
            message: failure.to_string(),
        }
    }
}

/// The config keys `policy-set` may change.
const POLICY: &[&str] = &["fields", "read_only", "interval"];

/// One call at a time: the periodic job and a control call share the state directory.
static CALLS: Mutex<()> = Mutex::new(());

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Method {
    Enroll,
    Cycle,
    Status,
    PolicyGet,
    PolicySet,
    Disconnect,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    method: Method,
    /// The app's files directory, which holds the config.
    files: PathBuf,
    /// The app's `noBackupFilesDir`, the state directory of a new enrollment.
    state: PathBuf,
    /// The state directory's seal key, base64. Disconnect does not require it.
    #[serde(default)]
    seal: String,
    #[serde(default)]
    snapshot: Snapshot,
    #[serde(default)]
    background: Option<Background>,
    #[serde(default)]
    hub: Option<String>,
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    policy: Option<Map<String, Value>>,
}

/// Runs one request and returns the answer, both JSON.
pub fn call(request: &[u8]) -> Vec<u8> {
    let _turn = CALLS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let answer = serde_json::from_slice::<Request>(request)
        .map_err(|error| format!("The request is invalid: {error}").into())
        .and_then(Request::run);
    let body = match answer {
        Ok(value) => json!({ "ok": value }),
        Err(Problem {
            message,
            reason: None,
        }) => json!({ "error": message }),
        Err(Problem { message, reason }) => json!({ "error": message, "reason": reason }),
    };
    serde_json::to_vec(&body).unwrap_or_default()
}

impl Request {
    fn run(self) -> Result<Value, Problem> {
        match self.method {
            Method::Enroll => self.enroll(),
            Method::Cycle => self.cycle(),
            Method::Status => Ok(self.status()?),
            Method::PolicyGet => Ok(self.policy()?),
            Method::PolicySet => Ok(self.set_policy()?),
            Method::Disconnect => Ok(self.disconnect()?),
        }
    }

    fn disconnect(&self) -> Result<Value, String> {
        let path = self.path();
        remove_file(&path)?;
        remove_file(&path.with_extension("tmp"))?;
        if self.state.is_dir() {
            Store::open(&self.state, None)
                .and_then(|store| store.forget())
                .map_err(|error| error.to_string())?;
            remove_file(&self.state.join("seal"))?;
            remove_file(&self.state.join("seal.tmp"))?;
        }
        Ok(json!({ "enrolled": false }))
    }

    fn path(&self) -> PathBuf {
        self.files.join(CONFIG)
    }

    fn seal(&self) -> Result<Seal, String> {
        let bytes = STANDARD
            .decode(&self.seal)
            .map_err(|_| "The seal key is not base64".to_owned())?;
        let key: [u8; 32] = bytes
            .try_into()
            .map_err(|_| "The seal key is not 32 bytes".to_owned())?;
        Ok(Seal::new(key))
    }

    /// The config, sealed; an error when there is none yet.
    fn config(&self) -> Result<Config, String> {
        let path = self.path();
        if !path.exists() {
            return Err(NOT_ENROLLED.to_owned());
        }
        let mut config = Config::load(&path).map_err(|error| error.to_string())?;
        config.seal = Some(self.seal()?);
        Ok(config)
    }

    /// The config file's JSON, empty when there is none.
    fn config_json(&self) -> Result<Map<String, Value>, String> {
        match fs::read(self.path()) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|error| error.to_string()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Map::new()),
            Err(error) => Err(error.to_string()),
        }
    }

    /// Checks `json` as a config and replaces the file with it.
    fn write_config(&self, json: Map<String, Value>) -> Result<Config, String> {
        let mut config: Config = serde_json::from_value(Value::Object(json.clone()))
            .map_err(|error| format!("The config is invalid: {error}"))?;
        config.check().map_err(|error| error.to_string())?;
        let bytes = serde_json::to_vec_pretty(&json).map_err(|error| error.to_string())?;
        replace(&self.path(), &bytes)?;
        config.seal = Some(self.seal()?);
        Ok(config)
    }

    fn modules(&self) -> Modules {
        Modules {
            collectors: vec![Box::new(Snapshot {
                values: self.snapshot.values.clone(),
                unavailable: self.snapshot.unavailable.clone(),
            })],
            ..Modules::default()
        }
    }

    fn enroll(&self) -> Result<Value, Problem> {
        let hub = self.hub.clone().ok_or("Enroll needs the hub address")?;
        let token: Token = self
            .token
            .as_deref()
            .ok_or("Enroll needs the token")?
            .trim()
            .parse()
            .map_err(|_| "The token is malformed".to_owned())?;
        let mut json = self.config_json()?;
        json.insert("hub".to_owned(), Value::String(hub));
        json.insert("state".to_owned(), json!(self.state));
        self.apply_policy(&mut json)?;
        let config = self.write_config(json)?;
        let enrolled = enroll(&config, &mut self.modules(), token)?;
        Ok(json!({
            "device": enrolled.device,
            "fingerprint": fingerprint(&config)?,
            "state": enrolled.state,
            "interval": enrolled.settings.interval,
        }))
    }

    fn cycle(&self) -> Result<Value, Problem> {
        let config = self.config()?;
        let mut agent =
            match Agent::start(config, self.modules(), Timing::default(), Keys::builtin()) {
                Err(Failure::NotEnrolled) => return Err(NOT_ENROLLED.into()),
                other => other?,
            };
        if let Some(background) = self.background {
            agent.set_background(background);
        }
        let run = agent.cycle()?;
        Ok(json!({ "interval": run.interval.as_secs(), "state": run.state }))
    }

    fn status(&self) -> Result<Value, String> {
        let config = match self.config() {
            Err(error) if error == NOT_ENROLLED => return Ok(json!({ "enrolled": false })),
            other => other?,
        };
        let store = config.store().map_err(|error| error.to_string())?;
        let Some(saved) = store.load().map_err(|error| error.to_string())? else {
            return Ok(json!({ "enrolled": false, "hub": config.address() }));
        };
        Ok(json!({
            "enrolled": true,
            "device": saved.device,
            "fingerprint": fingerprint(&config)?,
            "hub": config.address(),
            "settings": saved.settings.version,
            "interval": saved.settings.interval,
        }))
    }

    fn policy(&self) -> Result<Value, String> {
        let config = self.config()?;
        let saved = config
            .store()
            .and_then(|store| store.load())
            .map_err(|error| error.to_string())?;
        Ok(json!({
            "supported": FIELDS,
            "shared": saved.map(|saved| saved.settings.policy.fields).unwrap_or_default(),
            "fields": config.fields,
            "read_only": config.read_only,
            "interval": config.interval,
            "device": self.modules().policy(&config, platform()),
        }))
    }

    fn set_policy(&self) -> Result<Value, String> {
        if self.policy.is_none() {
            return Err("policy-set needs the policy".to_owned());
        }
        self.config()?;
        let mut json = self.config_json()?;
        self.apply_policy(&mut json)?;
        self.write_config(json)?;
        self.policy()
    }

    /// Changes the keys of the request's policy in the config's JSON; `null` removes a key.
    fn apply_policy(&self, json: &mut Map<String, Value>) -> Result<(), String> {
        for (key, value) in self.policy.iter().flatten() {
            if !POLICY.contains(&key.as_str()) {
                return Err(format!("The policy has no key {key}"));
            }
            if value.is_null() {
                json.remove(key);
            } else {
                json.insert(key.clone(), value.clone());
            }
        }
        Ok(())
    }
}

/// The fingerprint of the stored device key, as the portal shows it for approval.
fn fingerprint(config: &Config) -> Result<String, String> {
    let store = config.store().map_err(|error| error.to_string())?;
    let pkcs8 = store
        .read(KEY)
        .map_err(|error| error.to_string())?
        .ok_or("No device key")?;
    let identity = Identity::load(pkcs8).map_err(|error| error.to_string())?;
    Ok(identity.key.fingerprint())
}

fn remove_file(path: &Path) -> Result<(), String> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.to_string()),
    }
}

/// Replaces a file through a temporary file and a rename, so a crash leaves the old or the new.
fn replace(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let temporary = path.with_extension("tmp");
    fs::write(&temporary, bytes)
        .and_then(|()| fs::rename(&temporary, path))
        .map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn directory() -> PathBuf {
        std::env::temp_dir().join(format!("hq-android-{}", uuid::Uuid::now_v7()))
    }

    fn request(files: &Path, mut fields: Value) -> Value {
        fields["files"] = json!(files);
        fields["state"] = json!(files.join("no_backup"));
        fields["seal"] = json!(STANDARD.encode([3; 32]));
        let answer = call(&serde_json::to_vec(&fields).expect("json"));
        serde_json::from_slice(&answer).expect("answer")
    }

    #[test]
    fn disconnect_discards_only_the_local_agent_state_without_a_seal_key() {
        let files = directory();
        let state = files.join("no_backup");
        fs::create_dir_all(&state).expect("state");
        fs::write(files.join(CONFIG), b"local config").expect("config");
        fs::write(files.join("config.tmp"), b"partial config").expect("config temp");
        for name in [KEY, "state.json", "seal", "seal.tmp", ".buffer.json.tmp"] {
            fs::write(state.join(name), b"agent data").expect("agent file");
        }
        fs::write(state.join("other-app"), b"unrelated").expect("host file");
        let body = json!({ "method": "disconnect", "files": files, "state": state });
        for _ in 0..2 {
            let bytes = serde_json::to_vec(&body).expect("request");
            let reply: Value = serde_json::from_slice(&call(&bytes)).expect("answer");
            assert_eq!(reply, json!({ "ok": { "enrolled": false } }));
        }
        assert!(!files.join(CONFIG).exists());
        assert!(!files.join("config.tmp").exists());
        assert_eq!(state.read_dir().expect("state files").count(), 1);
        assert!(state.join("other-app").exists());
        fs::remove_dir_all(files).expect("cleanup");
    }

    #[test]
    fn answers_errors_as_json() {
        let files = directory();
        fs::create_dir_all(&files).expect("files");
        assert_eq!(
            request(&files, json!({ "method": "status" })),
            json!({ "ok": { "enrolled": false } })
        );
        assert_eq!(
            request(&files, json!({ "method": "cycle" })),
            json!({ "error": NOT_ENROLLED })
        );
        let answer = call(b"{\"method\": \"lights\"}");
        assert!(
            String::from_utf8_lossy(&answer).starts_with("{\"error\":\"The request is invalid")
        );
        let malformed = request(
            &files,
            json!({ "method": "enroll", "hub": "hub.lan:3443", "token": "nope" }),
        );
        assert_eq!(malformed, json!({ "error": "The token is malformed" }));
        fs::remove_dir_all(&files).expect("cleanup");
    }

    #[test]
    fn enrolling_applies_the_policy_before_the_hub_answers() {
        let files = directory();
        fs::create_dir_all(&files).expect("files");
        let part = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let token = format!(
            "hq1.{}.{}.{}",
            part(&[1; 9]),
            part(&[2; 16]),
            part(&[3; 32])
        );
        let enroll = |policy: Value| {
            request(
                &files,
                json!({ "method": "enroll", "hub": "127.0.0.1:1", "token": token, "policy": policy }),
            )
        };
        let refused = enroll(json!({ "hub": "elsewhere:1" }));
        assert_eq!(refused, json!({ "error": "The policy has no key hub" }));
        assert!(!files.join(CONFIG).exists(), "nothing is saved");

        let answer = enroll(json!({ "read_only": true }));
        assert_eq!(answer["reason"], json!("unreachable"), "{answer}");
        let policy = request(&files, json!({ "method": "policy-get" }));
        assert_eq!(policy["ok"]["read_only"], json!(true));
        fs::remove_dir_all(&files).expect("cleanup");
    }

    #[test]
    fn the_policy_narrows_and_resets() {
        let files = directory();
        fs::create_dir_all(&files).expect("files");
        fs::write(
            files.join(CONFIG),
            json!({ "hub": "hub.lan:3443", "state": files.join("no_backup") }).to_string(),
        )
        .expect("config");
        let snapshot = json!({ "values": {}, "unavailable": ["health.battery"] });
        let all = request(
            &files,
            json!({ "method": "policy-get", "snapshot": snapshot }),
        );
        assert_eq!(all["ok"]["supported"], json!(FIELDS));
        assert_eq!(all["ok"]["shared"], json!([]));
        let device = &all["ok"]["device"];
        assert_eq!(device["unavailable"], json!(["health.battery"]));
        assert!(
            device["fields"]
                .as_array()
                .is_some_and(|fields| fields.contains(&json!("device.model")))
        );

        let narrowed = request(
            &files,
            json!({ "method": "policy-set", "policy": { "fields": ["device.uptime"], "read_only": true } }),
        );
        assert_eq!(narrowed["ok"]["device"]["fields"], json!(["device.uptime"]));
        assert_eq!(narrowed["ok"]["read_only"], json!(true));

        let refused = request(
            &files,
            json!({ "method": "policy-set", "policy": { "hub": "elsewhere:1" } }),
        );
        assert_eq!(refused, json!({ "error": "The policy has no key hub" }));
        let invalid = request(
            &files,
            json!({ "method": "policy-set", "policy": { "interval": 5 } }),
        );
        assert!(invalid["error"].is_string());

        let reset = request(
            &files,
            json!({ "method": "policy-set", "policy": { "fields": null, "read_only": null } }),
        );
        assert_eq!(reset["ok"]["fields"], Value::Null);
        assert_eq!(reset["ok"]["read_only"], json!(false));
        fs::remove_dir_all(&files).expect("cleanup");
    }
}

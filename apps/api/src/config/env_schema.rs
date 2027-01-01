//! API configuration parsed from environment variables. See `docs/env.md`.

use headquarter_middleware::origin;
use std::path::{Path, PathBuf};

use headquarter_core::{Environment, LogLevel, MAX_LOG_DAYS};
use headquarter_database::{DbConfig, Env, EnvError, EnvParser};

use crate::config::{FirewallCacheConfig, FirewallWorker, PalladiumConfig};
use crate::helpers::limits::Network;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AppConfig {
    pub environment: Environment,
    pub host: String,
    pub port: u16,
    pub log_level: LogLevel,
    pub auto_migrate: bool,
    /// Hostnames (or `.suffix` patterns) browsers may call the API from, besides localhost.
    pub cors_allowed_origins: Vec<String>,
    /// The device listener's key file, created on first start (ADR-009).
    pub device_key_file: PathBuf,
    /// Address and port of the device listener, which agents dial with mutual TLS.
    pub device_host: String,
    pub device_port: u16,
    /// Allowed device sources, checked before TLS.
    pub device_networks: Vec<Network>,
    /// TCP peers required to supply a PROXY v2 source address before device TLS.
    pub device_trusted_proxies: Vec<Network>,
    /// Device logs (ADR-011): on only with a VictoriaLogs address.
    pub logs: LogsConfig,
    pub firewall_cache: FirewallCacheConfig,
    pub firewall_worker: FirewallWorker,
    /// The apps file (#39), such as `/etc/headquarter/apps.yaml`; without one the hub lists no
    /// apps.
    pub apps_file: Option<PathBuf>,
    pub alerts: AlertsConfig,
    pub palladium: PalladiumConfig,
    /// The built web app, which the server then serves; it holds `index.html`.
    pub web_dir: Option<PathBuf>,
    pub db: DbConfig,
}

/// Device log storage (#36, ADR-011).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LogsConfig {
    /// VictoriaLogs on the compose network, such as `http://victorialogs:9428`; logs are off
    /// without it.
    pub url: Option<String>,
    /// The password of VictoriaLogs' user `headquarter`; required with `url`.
    pub password: String,
    /// Days a log source keeps its lines unless its owner chose otherwise, 1 to 90.
    pub days: u16,
    /// Bytes the stored lines may take before the oldest day is deleted; at least 100 MiB.
    pub cap: u64,
}

/// Alert rules and channels (#167, ADR-019). Each channel is off without its address.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AlertsConfig {
    /// Changes to the built-in rules, such as `/etc/headquarter/alerts.yaml`.
    pub file: Option<PathBuf>,
    /// A topic of an ntfy server, such as `https://ntfy.example.com/headquarter`.
    pub ntfy_url: Option<String>,
    pub ntfy_token: Option<String>,
    /// `smtps://user:password@host` or `smtp://user:password@host:587?tls=required`.
    pub smtp_url: Option<String>,
    pub smtp_from: String,
    pub email_to: Vec<String>,
}

/// Bytes in a MiB, for `LOGS_MAX_MB`.
const MIB: u64 = 1024 * 1024;

impl Default for LogsConfig {
    /// Logs off; 14 days and 1 GiB once a VictoriaLogs address is set.
    fn default() -> Self {
        Self {
            url: None,
            password: String::new(),
            days: 14,
            cap: 1024 * MIB,
        }
    }
}

impl AppConfig {
    pub fn parse(env: &Env) -> Result<Self, EnvError> {
        let mut parser = EnvParser::new(env);
        let environment = parser.parse::<Environment>("ENVIRONMENT");
        let host = parser
            .optional("HOST")
            .unwrap_or_else(|| "127.0.0.1".to_owned());
        let port = parser.parse_or::<u16>("PORT", 3000);
        let log_level = parser.parse_or("LOG_LEVEL", LogLevel::Info);
        let auto_migrate = parser.parse_or("AUTO_MIGRATE", true);
        let firewall_worker = FirewallWorker::parse(env, &mut parser);
        let entries = parser
            .optional("CORS_ALLOWED_ORIGINS")
            .map(|value| comma_list(&value))
            .unwrap_or_default();
        let cors_allowed_origins: Vec<String> =
            entries.iter().filter_map(|entry| origin(entry)).collect();
        if cors_allowed_origins.len() != entries.len() {
            parser.reject("CORS_ALLOWED_ORIGINS");
        }
        let default_key_path = if firewall_worker.is_forwarder() {
            "data/status-worker-key.der"
        } else {
            "data/device-key.der"
        };
        let device_key_file = parser
            .optional("DEVICE_KEY_FILE")
            .map_or_else(|| PathBuf::from(default_key_path), PathBuf::from);
        let device_host = parser
            .optional("DEVICE_HOST")
            .unwrap_or_else(|| "0.0.0.0".to_owned());
        let device_port = parser.parse_or::<u16>("DEVICE_PORT", 3443);
        let device_networks = Network::list(
            parser
                .optional("DEVICE_NETWORKS")
                .as_deref()
                .unwrap_or(Network::PRIVATE),
        )
        .filter(|networks| !networks.is_empty());
        let device_trusted_proxies = parser.optional("DEVICE_TRUSTED_PROXIES").map_or_else(
            || Some(Vec::new()),
            |value| {
                value
                    .split(',')
                    .map(|entry| Network::proxy(entry.trim()))
                    .collect()
            },
        );
        if device_trusted_proxies.is_none() {
            parser.reject("DEVICE_TRUSTED_PROXIES");
        }
        let logs_url = parser
            .optional("VICTORIALOGS_URL")
            .filter(|url| !url.trim().is_empty());
        let logs_password = parser.optional("VICTORIALOGS_PASSWORD").unwrap_or_default();
        if logs_url.is_some() && logs_password.is_empty() {
            parser.reject("VICTORIALOGS_PASSWORD");
        }
        let logs_days = parser.parse_or::<u16>("LOGS_RETENTION_DAYS", 14);
        let logs_cap = parser.parse_or::<u64>("LOGS_MAX_MB", 1024);
        let firewall_cache = FirewallCacheConfig::parse(env, &mut parser);
        let apps_file = parser
            .optional("APPS_FILE")
            .filter(|path| !path.trim().is_empty())
            .map(PathBuf::from);
        let alerts = AlertsConfig {
            file: parser.optional("ALERTS_FILE").map(PathBuf::from),
            ntfy_url: parser.optional("ALERTS_NTFY_URL"),
            ntfy_token: parser.optional("ALERTS_NTFY_TOKEN"),
            smtp_url: parser.optional("ALERTS_SMTP_URL"),
            smtp_from: parser.optional("ALERTS_SMTP_FROM").unwrap_or_default(),
            email_to: parser
                .optional("ALERTS_EMAIL_TO")
                .map(|value| comma_list(&value))
                .unwrap_or_default(),
        };
        let palladium = PalladiumConfig::parse(&mut parser);
        let web_dir = parser.optional("WEB_DIR").map(PathBuf::from);

        if alerts.smtp_url.is_some() {
            if alerts.smtp_from.is_empty() {
                parser.reject("ALERTS_SMTP_FROM");
            }
            if alerts.email_to.is_empty() {
                parser.reject("ALERTS_EMAIL_TO");
            }
        }
        if web_dir.as_deref().is_some_and(|dir| !is_bundle(dir)) {
            parser.reject("WEB_DIR");
        }
        if !(1..=MAX_LOG_DAYS).contains(&logs_days) {
            parser.reject("LOGS_RETENTION_DAYS");
        }
        if logs_cap < 100 {
            parser.reject("LOGS_MAX_MB");
        }
        if port == 0 {
            parser.reject("PORT");
        }
        if device_port == 0 || device_port == port {
            parser.reject("DEVICE_PORT");
        }
        if device_networks.is_none() {
            parser.reject("DEVICE_NETWORKS");
        }
        parser.finish("api.config.env.invalid")?;

        Ok(Self {
            environment,
            host,
            port,
            log_level,
            auto_migrate: auto_migrate && !firewall_worker.is_forwarder(),
            cors_allowed_origins,
            device_key_file,
            device_host,
            device_port,
            device_networks: device_networks.unwrap_or_default(),
            device_trusted_proxies: device_trusted_proxies.unwrap_or_default(),
            logs: LogsConfig {
                url: logs_url,
                password: logs_password,
                days: logs_days,
                cap: logs_cap.saturating_mul(MIB),
            },
            firewall_cache,
            firewall_worker,
            apps_file,
            alerts,
            palladium,
            web_dir,
            db: DbConfig::parse(env)?,
        })
    }
}

fn is_bundle(dir: &Path) -> bool {
    dir.join("index.html").is_file()
}

fn comma_list(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(str::to_owned)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const DB: [(&str, &str); 5] = [
        ("DB_HOST", "localhost"),
        ("DB_PORT", "5432"),
        ("DB_NAME", "headquarter"),
        ("DB_USER", "postgres"),
        ("DB_PASSWORD", "postgres"),
    ];

    fn env(extra: &[(&str, &str)]) -> Env {
        DB.iter()
            .chain(extra)
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect()
    }

    #[test]
    fn applies_defaults() {
        let config = AppConfig::parse(&env(&[("ENVIRONMENT", "local")])).expect("valid");
        assert_eq!(config.host, "127.0.0.1");
        assert_eq!(config.port, 3000);
        assert_eq!(config.log_level, LogLevel::Info);
        assert!(config.auto_migrate);
        assert!(config.cors_allowed_origins.is_empty());
        assert_eq!(config.device_key_file, PathBuf::from("data/device-key.der"));
        assert_eq!(
            (config.device_host.as_str(), config.device_port),
            ("0.0.0.0", 3443)
        );
        assert_eq!(
            Some(config.device_networks),
            Network::list(Network::PRIVATE)
        );
        assert!(config.device_trusted_proxies.is_empty());
        assert_eq!(config.logs, LogsConfig::default());
        assert_eq!(config.logs.cap, 1024 * MIB);
        assert_eq!(config.firewall_cache, FirewallCacheConfig::Memory);
        assert_eq!(config.firewall_worker, FirewallWorker::Standalone);
        assert_eq!(config.apps_file, None);
        assert_eq!(config.palladium, PalladiumConfig::default());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn firewall_forwarder_disables_migrations_and_requires_an_absolute_socket() {
        let parse = |socket| {
            AppConfig::parse(&env(&[
                ("ENVIRONMENT", "local"),
                ("FIREWALL_WORKER_ROLE", "forwarder"),
                ("FIREWALL_WORKER_SOCKET", socket),
            ]))
        };
        let config = parse("/run/headquarter-workers/status.sock").expect("valid");
        assert!(config.firewall_worker.is_forwarder());
        assert!(!config.auto_migrate);
        assert_eq!(
            config.device_key_file,
            PathBuf::from("data/status-worker-key.der")
        );
        for invalid in [
            "./status.sock",
            "/status.sock",
            "/run/../status.sock",
            "/run/",
        ] {
            assert!(parse(invalid).is_err());
        }
    }

    #[test]
    fn selects_firewall_cache_backend() {
        let parse = |backend, url| {
            AppConfig::parse(&env(&[
                ("ENVIRONMENT", "local"),
                ("FIREWALL_CACHE_BACKEND", backend),
                ("FIREWALL_VALKEY_URL", url),
            ]))
        };
        assert_eq!(
            parse("memory", "invalid").expect("valid").firewall_cache,
            FirewallCacheConfig::Memory
        );
        assert_eq!(
            parse("valkey", "").expect("valid").firewall_cache,
            FirewallCacheConfig::Valkey(None)
        );
        assert_eq!(
            parse("valkey", "redis://default:pass@cache")
                .expect("valid")
                .firewall_cache,
            FirewallCacheConfig::Valkey(None)
        );
        assert_eq!(
            parse("other", "").expect_err("invalid backend").fields,
            ["FIREWALL_CACHE_BACKEND"]
        );
    }

    #[test]
    fn reads_the_apps_file_path() {
        let config = AppConfig::parse(&env(&[
            ("ENVIRONMENT", "local"),
            ("APPS_FILE", "/etc/headquarter/apps.yaml"),
        ]))
        .expect("valid");
        assert_eq!(
            config.apps_file,
            Some(PathBuf::from("/etc/headquarter/apps.yaml"))
        );
    }

    #[test]
    fn reads_only_valid_palladium_urls_when_enabled() {
        use uuid::Uuid;

        let http = Uuid::from_u128(1);
        let https = Uuid::from_u128(2);
        let bad_url = Uuid::from_u128(3);
        let bad_value = Uuid::from_u128(4);
        let unknown = Uuid::from_u128(5);
        let map = serde_json::json!({
            http.to_string(): "http://[fd00::1]:8080/dash/",
            https.to_string(): "https://dash.example/infra/palladium",
            bad_url.to_string(): "https://dash.example/palladium?",
            bad_value.to_string(): 3,
            "not-a-uuid": "https://other.example/palladium",
        })
        .to_string();
        let parse = |enabled, urls| {
            AppConfig::parse(&env(&[
                ("ENVIRONMENT", "local"),
                ("PALLADIUM_ENABLED", enabled),
                ("PALLADIUM_URLS", urls),
            ]))
            .expect("valid environment")
            .palladium
        };

        let off = parse("false", &map);
        assert!(!off.enabled);
        assert_eq!(off.browser_url(http), None);

        let on = parse("true", &map);
        assert!(on.enabled);
        assert_eq!(on.browser_url(http), Some("http://[fd00::1]:8080/dash/"));
        assert_eq!(
            on.browser_url(https),
            Some("https://dash.example/infra/palladium")
        );
        for id in [bad_url, bad_value, unknown] {
            assert_eq!(on.browser_url(id), None);
        }
        assert!(!format!("{on:?}").contains("dash.example"));

        for invalid in ["", "{", "[]", "null"] {
            let config = parse("true", invalid);
            assert!(config.enabled);
            assert_eq!(config.browser_url(http), None);
        }
    }

    #[test]
    fn alert_mail_needs_a_sender_and_a_recipient() {
        let parse = |extra: &[(&str, &str)]| {
            let mut values = vec![("ENVIRONMENT", "local")];
            values.extend_from_slice(extra);
            AppConfig::parse(&env(&values))
        };
        assert_eq!(
            parse(&[("ALERTS_NTFY_URL", " ")]).expect("off").alerts,
            AlertsConfig::default()
        );
        let url = ("ALERTS_SMTP_URL", "smtps://user:pass@mail.example.com");
        let error = parse(&[url]).expect_err("nobody to write to");
        assert_eq!(error.fields, ["ALERTS_SMTP_FROM", "ALERTS_EMAIL_TO"]);
        let config = parse(&[
            url,
            ("ALERTS_SMTP_FROM", "hq@example.com"),
            ("ALERTS_EMAIL_TO", "one@example.com, two@example.com"),
        ])
        .expect("valid");
        assert_eq!(
            config.alerts.email_to,
            ["one@example.com", "two@example.com"]
        );
    }

    #[test]
    fn web_dir_must_hold_the_web_app() {
        let dir = std::env::temp_dir().join(format!("headquarter-web-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.to_str().expect("utf-8 path");
        let vars = env(&[("ENVIRONMENT", "local"), ("WEB_DIR", path)]);
        let error = AppConfig::parse(&vars).expect_err("no index.html");
        assert_eq!(error.fields, ["WEB_DIR"]);

        std::fs::write(dir.join("index.html"), "<!doctype html>").expect("index");
        let config = AppConfig::parse(&vars).expect("valid");
        assert_eq!(config.web_dir.as_deref(), Some(dir.as_path()));
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn parses_log_storage() {
        let parse = |extra: &[(&str, &str)]| {
            let mut values = vec![("ENVIRONMENT", "local")];
            values.extend_from_slice(extra);
            AppConfig::parse(&env(&values))
        };
        let config = parse(&[
            ("VICTORIALOGS_URL", "http://victorialogs:9428"),
            ("VICTORIALOGS_PASSWORD", "secret"),
            ("LOGS_RETENTION_DAYS", "30"),
            ("LOGS_MAX_MB", "200"),
        ])
        .expect("valid");
        assert_eq!(config.logs.url.as_deref(), Some("http://victorialogs:9428"));
        assert_eq!((config.logs.days, config.logs.cap), (30, 200 * MIB));
        assert_eq!(
            parse(&[("VICTORIALOGS_URL", "")]).expect("off").logs.url,
            None
        );
        parse(&[("VICTORIALOGS_URL", "http://victorialogs:9428")])
            .expect_err("a log store needs its password");
        for invalid in [
            [("LOGS_RETENTION_DAYS", "0")],
            [("LOGS_RETENTION_DAYS", "91")],
            [("LOGS_MAX_MB", "99")],
        ] {
            let error = parse(&invalid).expect_err("invalid");
            assert_eq!(error.fields, [invalid[0].0], "{invalid:?}");
        }
    }

    #[test]
    fn parses_the_device_listener() {
        let parse = |extra: &[(&str, &str)]| {
            let mut values = vec![("ENVIRONMENT", "local")];
            values.extend_from_slice(extra);
            AppConfig::parse(&env(&values))
        };
        let config = parse(&[
            ("DEVICE_HOST", "10.8.0.1"),
            ("DEVICE_PORT", "8443"),
            ("DEVICE_NETWORKS", "10.8.0.0/24"),
            (
                "DEVICE_TRUSTED_PROXIES",
                "192.0.2.1, 2001:db8::1, 192.0.2.8/30",
            ),
        ])
        .expect("valid");
        assert_eq!(
            (config.device_host.as_str(), config.device_port),
            ("10.8.0.1", 8443)
        );
        assert_eq!(
            config.device_networks,
            Network::list("10.8.0.0/24").expect("valid")
        );
        assert_eq!(
            config.device_trusted_proxies,
            Network::list("192.0.2.1/32,2001:db8::1/128,192.0.2.8/30").expect("valid")
        );
        for invalid in [
            [("DEVICE_TRUSTED_PROXIES", "192.0.2.1,invalid")],
            [("DEVICE_TRUSTED_PROXIES", "192.0.2.1/33")],
            [("DEVICE_NETWORKS", "lan")],
            [("DEVICE_NETWORKS", " , ")],
            [("DEVICE_PORT", "3000")],
        ] {
            let error = parse(&invalid).expect_err("invalid");
            assert_eq!(error.fields, [invalid[0].0], "{invalid:?}");
        }
    }

    #[test]
    fn parses_auto_migrate() {
        let parse = |value| {
            AppConfig::parse(&env(&[
                ("ENVIRONMENT", "production"),
                ("AUTO_MIGRATE", value),
            ]))
        };
        assert!(parse("true").expect("enabled").auto_migrate);
        assert!(!parse("false").expect("manual mode").auto_migrate);
        assert_eq!(
            parse("never").expect_err("invalid").fields,
            ["AUTO_MIGRATE"]
        );
    }

    #[test]
    fn reports_invalid_values() {
        let error = AppConfig::parse(&env(&[
            ("ENVIRONMENT", "qa"),
            ("PORT", "http"),
            ("LOG_LEVEL", "loud"),
        ]))
        .expect_err("invalid");
        assert_eq!(error.fields, vec!["ENVIRONMENT", "PORT", "LOG_LEVEL"]);
    }

    #[test]
    fn splits_cors_origins() {
        let config = AppConfig::parse(&env(&[
            ("ENVIRONMENT", "local"),
            (
                "CORS_ALLOWED_ORIGINS",
                "https://app.example.com, http://hq.example.org:8080,",
            ),
        ]))
        .expect("valid");
        assert_eq!(
            config.cors_allowed_origins,
            vec!["https://app.example.com", "http://hq.example.org:8080"]
        );
        AppConfig::parse(&env(&[
            ("ENVIRONMENT", "local"),
            ("CORS_ALLOWED_ORIGINS", "app.example.com"),
        ]))
        .expect_err("a host name is not an origin");
    }
}

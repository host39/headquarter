//! API configuration parsed from environment variables. See `docs/env.md`.

use std::path::PathBuf;

use headquarter_core::{Environment, LogLevel};
use headquarter_database::{DbConfig, Env, EnvError, EnvParser};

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
    /// Networks the device listener accepts connections from; others are closed at once.
    pub device_networks: Vec<Network>,
    pub db: DbConfig,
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
        let cors_allowed_origins = parser
            .optional("CORS_ALLOWED_ORIGINS")
            .map(|value| comma_list(&value))
            .unwrap_or_default();
        let device_key_file = parser
            .optional("DEVICE_KEY_FILE")
            .map_or_else(|| PathBuf::from("data/device-key.der"), PathBuf::from);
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
            auto_migrate,
            cors_allowed_origins,
            device_key_file,
            device_host,
            device_port,
            device_networks: device_networks.unwrap_or_default(),
            db: DbConfig::parse(env)?,
        })
    }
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
        for invalid in [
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
            ("CORS_ALLOWED_ORIGINS", "app.example.com, .example.org,"),
        ]))
        .expect("valid");
        assert_eq!(
            config.cors_allowed_origins,
            vec!["app.example.com", ".example.org"]
        );
    }
}

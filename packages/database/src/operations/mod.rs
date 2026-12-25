//! Database operations for API startup and the one-shot migration and seed commands.

pub mod describe;
pub mod migrate;
pub mod readonly;
pub mod restored;

use headquarter_core::{BoxError, Environment, LogLevel};
use headquarter_logger::{LoggerOptions, Output};

use crate::env::{Env, EnvParser};

/// Parses `ENVIRONMENT` and `LOG_LEVEL` and installs the logger for a one-shot binary.
pub fn start(env: &Env) -> Result<Environment, BoxError> {
    let mut parser = EnvParser::new(env);
    let environment = parser.parse::<Environment>("ENVIRONMENT");
    let level = parser.parse_or("LOG_LEVEL", LogLevel::Info);
    parser.finish("database.env.invalid")?;
    headquarter_logger::init(LoggerOptions {
        environment,
        level,
        output: Output::Stdout,
    })?;
    Ok(environment)
}

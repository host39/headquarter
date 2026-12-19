//! Numbers both sides enforce ([ADR-008], Limits and Cadence).
//!
//! [ADR-008]: https://github.com/host39/headquarter/blob/main/docs/adr/008-agent-transport-and-wire-protocol.md

/// Largest request body as sent; the hub answers 413 above it.
pub const BODY_BYTES: usize = 256 * 1024;

/// Largest request body after gzip decompression; the hub stops decompressing here.
pub const INFLATED_BYTES: usize = 1024 * 1024;

/// Request bodies larger than this are sent with `Content-Encoding: gzip`.
pub const GZIP_ABOVE: usize = 1024;

/// Most commands in one poll answer.
pub const POLL_COMMANDS: usize = 16;

/// Most results in one results message; the agent keeps at most this many waiting.
pub const MAX_RESULTS: usize = 256;

/// Largest poll answer body.
pub const POLL_BYTES: usize = 64 * 1024;

/// Default long poll wait in seconds; below the 60 second read timeout of common proxies.
pub const DEFAULT_WAIT: u32 = 45;

/// Longest long poll wait the agent accepts from the hub, in seconds.
pub const MAX_WAIT: u32 = 600;

/// Default report interval in seconds.
pub const DEFAULT_INTERVAL: u32 = 15 * 60;

/// Shortest report interval in seconds.
pub const MIN_INTERVAL: u32 = 60;

/// Longest report interval in seconds (one day).
pub const MAX_INTERVAL: u32 = 24 * 60 * 60;

/// Hub key pins in [`Settings`](crate::Settings): the current key and, during a rotation, the next.
pub const MAX_PINS: usize = 2;

/// Longest text in a message: hostnames, versions, failure reasons, catalog text values.
pub const TEXT_BYTES: usize = 256;

/// Most entries in a list, gauge or record value.
pub const VALUE_ITEMS: usize = 512;

/// Largest file of a release: an artifact, the manifest or its signature.
pub const ARTIFACT_BYTES: usize = 16 * 1024 * 1024;

/// Longest log message in bytes; the agent cuts longer ones (#36).
pub const LINE_BYTES: usize = 4096;

/// Most extra fields on one log line.
pub const LINE_EXTRAS: usize = 8;

/// Most lines in one [`Logs`](crate::Logs) message.
pub const LOG_LINES: usize = 2048;

/// Longest log file pattern or resolved file path (the text limit of a name).
pub const PATH_BYTES: usize = TEXT_BYTES;

/// Most log file patterns in a device or owner policy.
pub const MAX_PATHS: usize = 32;

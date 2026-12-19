//! `headquarter-mcp`: Headquarter's tools for AI clients (`docs/mcp.md`).
//!
//! An app of its own and a client of the API like any other: it signs in with the person's
//! account and runs every tool as one API request with that session, so the API scopes what the
//! tools read and refuses what the account may not change. It runs on the person's machine over
//! stdio, never on the hub, and nothing on the hub depends on it.

pub mod client;
pub mod commands;
pub mod error;
pub mod profile;
pub mod rpc;
pub mod serve;
pub mod signin;
pub mod tools;

pub use crate::error::{McpError, McpResult};
pub use crate::profile::{Profile, Store};
pub use crate::serve::Bridge;

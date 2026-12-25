//! Business domains (bounded contexts).
//!
//! One module per domain, following the layout in `README.md` next to this file. Re-export each
//! domain's public API from `lib.rs`.

pub mod alerts;
pub mod apps;
pub mod commands;
pub mod devices;
pub mod logs;
pub mod releases;
pub mod telemetry;

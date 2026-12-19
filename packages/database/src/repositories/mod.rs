//! `sqlx` implementations of the repository traits (ports) defined in `headquarter-core`.
//!
//! One module per aggregate, re-exported here. Driver errors map to
//! `DomainError::internal("database.<area>.<operation>.failed", error)`.

mod devices;

pub use crate::repositories::devices::SqlxDeviceRepository;

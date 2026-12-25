//! `alerts` (#167, [ADR-019]): rules over what devices report, the alerts they raise, and telling
//! people about them. A job of the hub evaluates every rule each minute on the latest readings
//! and then tells each channel (push, email) what it has not heard yet.
//!
//! [ADR-019]: https://github.com/host39/headquarter/blob/main/docs/adr/019-alerts.md

pub mod entities;
pub mod repositories;
pub mod services;

pub use crate::domains::alerts::entities::{
    Alert, Check, Notice, Resolution, Rule, RulesFile, Severity, Silence,
};
pub use crate::domains::alerts::repositories::{AlertQuery, AlertRepository};
pub use crate::domains::alerts::services::{AlertService, AlertView, NewSilence, RulesView};

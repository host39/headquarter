//! `apps`: the apps Headquarter lists (#35, #39, #46). The operator defines them in the apps file
//! (for example `/etc/headquarter/apps.yaml`), never in the UI. Each app has one of the four access
//! levels; people see the apps at their level and below, and nothing about the others. The hub
//! reloads the file when it changes, keeps the last good list when it has an error, measures each
//! app's health, keeps pins per person, and lets an app's `keep_days` override its device's log
//! retention for the app's lines.

pub mod entities;
pub mod repositories;
pub mod services;

pub use crate::domains::apps::entities::{
    App, AppFile, AppLogs, Configured, Container, Detected, FileError, Health, HealthStatus, Icon,
    Link, LinkStatus, Links, MAX_APPS, Probe, Report, parse, tags,
};
pub use crate::domains::apps::repositories::{AppRepository, PinEnvelope, PinPreference};
pub use crate::domains::apps::services::{AppService, AppView, Configuration, ContainerService};

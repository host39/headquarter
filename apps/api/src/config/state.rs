use std::sync::Arc;

use headquarter_core::{
    AppService, CommandService, DeviceService, LogService, ReleaseService, TelemetryService,
};
use headquarter_database::DbPool;

use crate::config::AppConfig;
use crate::helpers::polls::Polls;

/// Shared state handed to every handler via `State<AppState>`.
#[derive(Clone)]
pub struct AppState {
    pub config: Arc<AppConfig>,
    pub db: DbPool,
    pub devices: DeviceService,
    pub telemetry: TelemetryService,
    pub logs: LogService,
    pub commands: CommandService,
    pub releases: ReleaseService,
    pub apps: AppService,
    /// Held long polls of the device listener, woken when an administrator changes a device.
    pub polls: Arc<Polls>,
}

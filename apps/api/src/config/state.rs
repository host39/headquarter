use std::sync::Arc;

use headquarter_core::{
    AlertService, AppService, CommandService, ContainerService, DeviceService, LogService,
    ReleaseService, TelemetryService,
};
use headquarter_database::DbPool;
use headquarter_middleware::RsAuth;
use tokio::sync::Semaphore;

use crate::config::AppConfig;
use crate::helpers::jobs::Jobs;
use crate::helpers::polls::Polls;

/// Shared state handed to every handler via `State<AppState>`.
#[derive(Clone)]
pub struct AppState {
    pub config: Arc<AppConfig>,
    pub db: DbPool,
    /// For streams, which check their session again while they are open.
    pub auth: RsAuth,
    pub devices: DeviceService,
    pub telemetry: TelemetryService,
    pub logs: LogService,
    pub commands: CommandService,
    pub releases: ReleaseService,
    pub apps: AppService,
    pub alerts: AlertService,
    /// Where apps run and their containers' logs (#99).
    pub containers: ContainerService,
    /// Live app log streams that may be open at once.
    pub streams: Arc<Semaphore>,
    /// Held long polls of the device listener, woken when an administrator changes a device.
    pub polls: Arc<Polls>,
    /// How the upkeep jobs did.
    pub jobs: Arc<Jobs>,
}

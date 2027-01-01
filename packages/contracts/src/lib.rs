//! Transport contracts: request and response DTOs shared by the API and the web app.
//!
//! - The API serializes these types and documents them in OpenAPI (`utoipa::ToSchema`).
//! - `cargo test -p headquarter-contracts` exports TypeScript bindings to `ts/generated/`, which the
//!   Zod schemas in `ts/index.ts` must satisfy. Run `make contracts` after changing a type.
//!
//! JSON fields are camelCase on the wire. This crate must not depend on core, database, or
//! HTTP framework crates.

pub mod activity;
pub mod alerts;
pub mod apps;
pub mod commands;
pub mod devices;
pub mod envelopes;
pub mod error;
pub mod firewall;
pub mod health;
pub mod logs;
pub mod releases;
pub mod telemetry;

pub use crate::activity::ActivityDto;
pub use crate::alerts::{
    AlertChannelTestDto, AlertDto, AlertResolution, AlertRuleDto, AlertRulesDto, AlertSeverity,
    AlertSilenceDto, CreateAlertSilenceRequest,
};
pub use crate::apps::{
    AppAccess, AppConfigurationDto, AppContainerDto, AppContainerStatus, AppCountsDto,
    AppDetailsDto, AppDto, AppFileErrorDto, AppHealthDto, AppLogsDto, AppStatus, ContainerDto,
    DetectedContainerDto,
};
pub use crate::commands::{CommandDto, CommandState, CreateCommandRequest};
pub use crate::devices::{
    BackgroundDto, CreateEnrollmentTokenRequest, CreatedEnrollmentTokenDto, DeviceDetailsDto,
    DeviceDto, DevicePalladiumDto, DevicePlatform, DeviceState, EnrollmentTokenDto,
    FirewallStatusDetailsDto, FirewallStatusDto, HubKeyDto, JobDto, StandbyBucket, TokenExpiry,
    UpdateDeviceRequest,
};
pub use crate::envelopes::{DetailsResponse, ListResponse};
pub use crate::error::ErrorResponse;
pub use crate::firewall::{
    FirewallPolicyCoverageDto, FirewallPolicyCoverageReasonDto, FirewallPolicyDto,
    FirewallPolicyImageRuleDto, FirewallPolicyModeDto, FirewallPolicyNetworksDto,
    FirewallPolicyRevisionsDto, FirewallPolicyRuleDestinationsDto, FirewallPolicyRuleDto,
    FirewallPolicyRuntimeDto, FirewallPolicySnapshotDto, FirewallPolicyTargetDto,
    FirewallPolicyTargetKindDto, FirewallPolicyWorkloadDto, FirewallReadGrantDto,
    FirewallReadGrantsDto, FirewallReadScopeDto, SetFirewallReadGrantRequest,
};
pub use crate::health::{HealthResponse, ReadyResponse};
pub use crate::logs::{
    AddLogPathRequest, AppLogsResponseDto, DeviceLogStorageDto, DeviceLogsDto, HubLogsDto,
    LogLineDto, LogStorageDto, LogVolumeDto, LogsStatus,
};
pub use crate::releases::{ReleaseArtifactDto, ReleaseDto, ReleasePackage};
pub use crate::telemetry::{
    FieldCategory, FieldClass, FieldStatus, HistoryChoice, HistoryPointDto, HistoryRange,
    HistorySeriesDto, LogLevel, LogSettingsDto, SharingCapabilityDto, SharingDto,
    SharingFieldChange, SharingFieldDto, SharingLogPathChange, SharingLogPathDto, TelemetryDto,
    TelemetryFieldDto, TelemetryHistoryDto, TelemetryValue, UpdateSharingRequest,
};

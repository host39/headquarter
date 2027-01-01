// Zod schemas for the API contracts. The Rust structs in `packages/contracts/src/` are the source
// of truth: `make contracts` regenerates the types in `ts/generated/`, and each schema below must
// satisfy its generated type, so drift fails `pnpm type-check`.

import type { ActivityDto } from "@contracts/generated/ActivityDto";
import type { AddLogPathRequest } from "@contracts/generated/AddLogPathRequest";
import type { AlertChannelTestDto } from "@contracts/generated/AlertChannelTestDto";
import type { AlertDto } from "@contracts/generated/AlertDto";
import type { AlertResolution } from "@contracts/generated/AlertResolution";
import type { AlertRuleDto } from "@contracts/generated/AlertRuleDto";
import type { AlertRulesDto } from "@contracts/generated/AlertRulesDto";
import type { AlertSeverity } from "@contracts/generated/AlertSeverity";
import type { AlertSilenceDto } from "@contracts/generated/AlertSilenceDto";
import type { AppAccess } from "@contracts/generated/AppAccess";
import type { AppConfigurationDto } from "@contracts/generated/AppConfigurationDto";
import type { AppContainerDto } from "@contracts/generated/AppContainerDto";
import type { AppContainerStatus } from "@contracts/generated/AppContainerStatus";
import type { AppCountsDto } from "@contracts/generated/AppCountsDto";
import type { AppDetailsDto } from "@contracts/generated/AppDetailsDto";
import type { AppDto } from "@contracts/generated/AppDto";
import type { AppFileErrorDto } from "@contracts/generated/AppFileErrorDto";
import type { AppHealthDto } from "@contracts/generated/AppHealthDto";
import type { AppLogsDto } from "@contracts/generated/AppLogsDto";
import type { AppLogsResponseDto } from "@contracts/generated/AppLogsResponseDto";
import type { AppPinEnvelopeDto } from "@contracts/generated/AppPinEnvelopeDto";
import type { AppPinPreferenceDto } from "@contracts/generated/AppPinPreferenceDto";
import type { AppPinRevision } from "@contracts/generated/AppPinRevision";
import type { AppStatus } from "@contracts/generated/AppStatus";
import type { BackgroundDto } from "@contracts/generated/BackgroundDto";
import type { CommandDto } from "@contracts/generated/CommandDto";
import type { CommandState } from "@contracts/generated/CommandState";
import type { ContainerDto } from "@contracts/generated/ContainerDto";
import type { CreateAlertSilenceRequest } from "@contracts/generated/CreateAlertSilenceRequest";
import type { CreateCommandRequest } from "@contracts/generated/CreateCommandRequest";
import type { CreatedEnrollmentTokenDto } from "@contracts/generated/CreatedEnrollmentTokenDto";
import type { CreateEnrollmentTokenRequest } from "@contracts/generated/CreateEnrollmentTokenRequest";
import type { DetectedContainerDto } from "@contracts/generated/DetectedContainerDto";
import type { DeviceDetailsDto } from "@contracts/generated/DeviceDetailsDto";
import type { DeviceDto } from "@contracts/generated/DeviceDto";
import type { DeviceLogStorageDto } from "@contracts/generated/DeviceLogStorageDto";
import type { DeviceLogsDto } from "@contracts/generated/DeviceLogsDto";
import type { DevicePalladiumDto } from "@contracts/generated/DevicePalladiumDto";
import type { DevicePlatform } from "@contracts/generated/DevicePlatform";
import type { DeviceState } from "@contracts/generated/DeviceState";
import type { EnrollmentTokenDto } from "@contracts/generated/EnrollmentTokenDto";
import type { ErrorResponse } from "@contracts/generated/ErrorResponse";
import type { FieldCategory } from "@contracts/generated/FieldCategory";
import type { FieldClass } from "@contracts/generated/FieldClass";
import type { FieldStatus } from "@contracts/generated/FieldStatus";
import type { FirewallPolicyDto } from "@contracts/generated/FirewallPolicyDto";
import type { FirewallReadGrantDto } from "@contracts/generated/FirewallReadGrantDto";
import type { FirewallReadGrantsDto } from "@contracts/generated/FirewallReadGrantsDto";
import type { FirewallReadScopeDto } from "@contracts/generated/FirewallReadScopeDto";
import type { FirewallStatusDto } from "@contracts/generated/FirewallStatusDto";
import type { HealthResponse } from "@contracts/generated/HealthResponse";
import type { HistoryChoice } from "@contracts/generated/HistoryChoice";
import type { HistoryPointDto } from "@contracts/generated/HistoryPointDto";
import type { HistoryRange } from "@contracts/generated/HistoryRange";
import type { HistorySeriesDto } from "@contracts/generated/HistorySeriesDto";
import type { HubKeyDto } from "@contracts/generated/HubKeyDto";
import type { HubLogsDto } from "@contracts/generated/HubLogsDto";
import type { JobDto } from "@contracts/generated/JobDto";
import type { LogLevel } from "@contracts/generated/LogLevel";
import type { LogLineDto } from "@contracts/generated/LogLineDto";
import type { LogSettingsDto } from "@contracts/generated/LogSettingsDto";
import type { LogStorageDto } from "@contracts/generated/LogStorageDto";
import type { LogsStatus } from "@contracts/generated/LogsStatus";
import type { LogVolumeDto } from "@contracts/generated/LogVolumeDto";
import type { ReadyResponse } from "@contracts/generated/ReadyResponse";
import type { ReleaseArtifactDto } from "@contracts/generated/ReleaseArtifactDto";
import type { ReleaseDto } from "@contracts/generated/ReleaseDto";
import type { ReleasePackage } from "@contracts/generated/ReleasePackage";
import type { SaveAppPinPreference } from "@contracts/generated/SaveAppPinPreference";
import type { SetFirewallReadGrantRequest } from "@contracts/generated/SetFirewallReadGrantRequest";
import type { SharingCapabilityDto } from "@contracts/generated/SharingCapabilityDto";
import type { SharingDto } from "@contracts/generated/SharingDto";
import type { SharingFieldChange } from "@contracts/generated/SharingFieldChange";
import type { SharingFieldDto } from "@contracts/generated/SharingFieldDto";
import type { SharingLogPathChange } from "@contracts/generated/SharingLogPathChange";
import type { SharingLogPathDto } from "@contracts/generated/SharingLogPathDto";
import type { StandbyBucket } from "@contracts/generated/StandbyBucket";
import type { TelemetryDto } from "@contracts/generated/TelemetryDto";
import type { TelemetryFieldDto } from "@contracts/generated/TelemetryFieldDto";
import type { TelemetryHistoryDto } from "@contracts/generated/TelemetryHistoryDto";
import type { TelemetryValue } from "@contracts/generated/TelemetryValue";
import type { TokenExpiry } from "@contracts/generated/TokenExpiry";
import type { UpdateDeviceRequest } from "@contracts/generated/UpdateDeviceRequest";
import type { UpdateSharingRequest } from "@contracts/generated/UpdateSharingRequest";
import { z } from "zod";

export type { ActivityDto } from "@contracts/generated/ActivityDto";
export type { AddLogPathRequest } from "@contracts/generated/AddLogPathRequest";
export type { AlertChannelTestDto } from "@contracts/generated/AlertChannelTestDto";
export type { AlertDto } from "@contracts/generated/AlertDto";
export type { AlertResolution } from "@contracts/generated/AlertResolution";
export type { AlertRuleDto } from "@contracts/generated/AlertRuleDto";
export type { AlertRulesDto } from "@contracts/generated/AlertRulesDto";
export type { AlertSeverity } from "@contracts/generated/AlertSeverity";
export type { AlertSilenceDto } from "@contracts/generated/AlertSilenceDto";
export type { AppAccess } from "@contracts/generated/AppAccess";
export type { AppConfigurationDto } from "@contracts/generated/AppConfigurationDto";
export type { AppContainerDto } from "@contracts/generated/AppContainerDto";
export type { AppContainerStatus } from "@contracts/generated/AppContainerStatus";
export type { AppCountsDto } from "@contracts/generated/AppCountsDto";
export type { AppDetailsDto } from "@contracts/generated/AppDetailsDto";
export type { AppDto } from "@contracts/generated/AppDto";
export type { AppFileErrorDto } from "@contracts/generated/AppFileErrorDto";
export type { AppHealthDto } from "@contracts/generated/AppHealthDto";
export type { AppLogsDto } from "@contracts/generated/AppLogsDto";
export type { AppLogsResponseDto } from "@contracts/generated/AppLogsResponseDto";
export type { AppPinEnvelopeDto } from "@contracts/generated/AppPinEnvelopeDto";
export type { AppPinPreferenceDto } from "@contracts/generated/AppPinPreferenceDto";
export type { AppPinRevision } from "@contracts/generated/AppPinRevision";
export type { AppStatus } from "@contracts/generated/AppStatus";
export type { BackgroundDto } from "@contracts/generated/BackgroundDto";
export type { CommandDto } from "@contracts/generated/CommandDto";
export type { CommandState } from "@contracts/generated/CommandState";
export type { ContainerDto } from "@contracts/generated/ContainerDto";
export type { CreateAlertSilenceRequest } from "@contracts/generated/CreateAlertSilenceRequest";
export type { CreateCommandRequest } from "@contracts/generated/CreateCommandRequest";
export type { CreatedEnrollmentTokenDto } from "@contracts/generated/CreatedEnrollmentTokenDto";
export type { CreateEnrollmentTokenRequest } from "@contracts/generated/CreateEnrollmentTokenRequest";
export type { DetailsResponse } from "@contracts/generated/DetailsResponse";
export type { DetectedContainerDto } from "@contracts/generated/DetectedContainerDto";
export type { DeviceDetailsDto } from "@contracts/generated/DeviceDetailsDto";
export type { DeviceDto } from "@contracts/generated/DeviceDto";
export type { DeviceLogStorageDto } from "@contracts/generated/DeviceLogStorageDto";
export type { DeviceLogsDto } from "@contracts/generated/DeviceLogsDto";
export type { DevicePlatform } from "@contracts/generated/DevicePlatform";
export type { DeviceState } from "@contracts/generated/DeviceState";
export type { EnrollmentTokenDto } from "@contracts/generated/EnrollmentTokenDto";
export type { ErrorResponse } from "@contracts/generated/ErrorResponse";
export type { FieldCategory } from "@contracts/generated/FieldCategory";
export type { FieldClass } from "@contracts/generated/FieldClass";
export type { FieldStatus } from "@contracts/generated/FieldStatus";
export type { FirewallPolicyDto } from "@contracts/generated/FirewallPolicyDto";
export type { FirewallReadGrantDto } from "@contracts/generated/FirewallReadGrantDto";
export type { FirewallReadGrantsDto } from "@contracts/generated/FirewallReadGrantsDto";
export type { FirewallReadScopeDto } from "@contracts/generated/FirewallReadScopeDto";
export type { FirewallStatusDetailsDto } from "@contracts/generated/FirewallStatusDetailsDto";
export type { FirewallStatusDto } from "@contracts/generated/FirewallStatusDto";
export type { HealthResponse } from "@contracts/generated/HealthResponse";
export type { HistoryChoice } from "@contracts/generated/HistoryChoice";
export type { HistoryPointDto } from "@contracts/generated/HistoryPointDto";
export type { HistoryRange } from "@contracts/generated/HistoryRange";
export type { HistorySeriesDto } from "@contracts/generated/HistorySeriesDto";
export type { HubKeyDto } from "@contracts/generated/HubKeyDto";
export type { HubLogsDto } from "@contracts/generated/HubLogsDto";
export type { JobDto } from "@contracts/generated/JobDto";
export type { ListResponse } from "@contracts/generated/ListResponse";
export type { LogLevel } from "@contracts/generated/LogLevel";
export type { LogLineDto } from "@contracts/generated/LogLineDto";
export type { LogSettingsDto } from "@contracts/generated/LogSettingsDto";
export type { LogStorageDto } from "@contracts/generated/LogStorageDto";
export type { LogsStatus } from "@contracts/generated/LogsStatus";
export type { LogVolumeDto } from "@contracts/generated/LogVolumeDto";
export type { ReadyResponse } from "@contracts/generated/ReadyResponse";
export type { ReleaseArtifactDto } from "@contracts/generated/ReleaseArtifactDto";
export type { ReleaseDto } from "@contracts/generated/ReleaseDto";
export type { ReleasePackage } from "@contracts/generated/ReleasePackage";
export type { SaveAppPinPreference } from "@contracts/generated/SaveAppPinPreference";
export type { SetFirewallReadGrantRequest } from "@contracts/generated/SetFirewallReadGrantRequest";
export type { SharingCapabilityDto } from "@contracts/generated/SharingCapabilityDto";
export type { SharingDto } from "@contracts/generated/SharingDto";
export type { SharingFieldChange } from "@contracts/generated/SharingFieldChange";
export type { SharingFieldDto } from "@contracts/generated/SharingFieldDto";
export type { SharingLogPathChange } from "@contracts/generated/SharingLogPathChange";
export type { SharingLogPathDto } from "@contracts/generated/SharingLogPathDto";
export type { StandbyBucket } from "@contracts/generated/StandbyBucket";
export type { TelemetryDto } from "@contracts/generated/TelemetryDto";
export type { TelemetryFieldDto } from "@contracts/generated/TelemetryFieldDto";
export type { TelemetryHistoryDto } from "@contracts/generated/TelemetryHistoryDto";
export type { TelemetryValue } from "@contracts/generated/TelemetryValue";
export type { TokenExpiry } from "@contracts/generated/TokenExpiry";
export type { UpdateDeviceRequest } from "@contracts/generated/UpdateDeviceRequest";
export type { UpdateSharingRequest } from "@contracts/generated/UpdateSharingRequest";

export const REQUEST_ID_HEADER = "X-Request-Id";

export const healthResponseSchema = z.object({
  status: z.string(),
}) satisfies z.ZodType<HealthResponse>;

export const readyResponseSchema = z.object({
  status: z.string(),
  database: z.string(),
}) satisfies z.ZodType<ReadyResponse>;

export const errorResponseSchema = z.object({
  error: z.string(),
  code: z.string().optional(),
  field: z.string().optional(),
  details: z.record(z.string(), z.json()).optional(),
  requestId: z.string().optional(),
}) satisfies z.ZodType<ErrorResponse>;

/** `{ items, total }` list envelope around `item`. */
export function listResponseSchema<T extends z.ZodType>(item: T) {
  return z.object({
    items: z.array(item),
    total: z.number().int().nonnegative(),
  });
}

/** `{ data }` details envelope around `data`. Pass `schema.nullable()` when absence is valid. */
export function detailsResponseSchema<T extends z.ZodType>(data: T) {
  return z.object({ data });
}

export const devicePlatformSchema = z.enum([
  "linux",
  "openwrt",
  "android",
  "windows",
  "macos",
]) satisfies z.ZodType<DevicePlatform>;

export const standbyBucketSchema = z.enum([
  "exempted",
  "active",
  "working_set",
  "frequent",
  "rare",
  "restricted",
]) satisfies z.ZodType<StandbyBucket>;

export const backgroundSchema = z.object({
  bucket: standbyBucketSchema,
  exempt: z.boolean(),
}) satisfies z.ZodType<BackgroundDto>;

export const deviceStateSchema = z.enum([
  "pending",
  "active",
  "rejected",
  "revoked",
]) satisfies z.ZodType<DeviceState>;

export const tokenExpirySchema = z.enum(["1h", "24h", "7d"]) satisfies z.ZodType<TokenExpiry>;

export const createEnrollmentTokenRequestSchema = z.strictObject({
  name: z.string().optional(),
  platform: devicePlatformSchema.optional(),
  ownerId: z.uuid().optional(),
  expiry: tokenExpirySchema.optional(),
  readOnly: z.boolean().optional(),
  requireApproval: z.boolean().optional(),
  replaces: z.uuid().optional(),
}) satisfies z.ZodType<CreateEnrollmentTokenRequest>;

export const enrollmentTokenSchema = z.object({
  id: z.string(),
  name: z.string(),
  platform: devicePlatformSchema,
  ownerId: z.uuid(),
  readOnly: z.boolean(),
  requireApproval: z.boolean(),
  replaces: z.uuid().nullable(),
  createdBy: z.uuid(),
  createdAt: z.iso.datetime({ offset: true }),
  expiresAt: z.iso.datetime({ offset: true }),
}) satisfies z.ZodType<EnrollmentTokenDto>;

export const createdEnrollmentTokenSchema = z.object({
  token: z.string().startsWith("hq1."),
  enrollment: enrollmentTokenSchema,
}) satisfies z.ZodType<CreatedEnrollmentTokenDto>;

export const deviceDetailsSchema = z.object({
  hostname: z.string(),
  agentVersion: z.string(),
  needsUpdate: z.boolean().nullable(),
  address: z.string().nullable(),
  fingerprint: z.string(),
  keyRotationRequestedAt: z.iso.datetime({ offset: true }).nullable(),
  keyConflictAt: z.iso.datetime({ offset: true }).nullable(),
  background: backgroundSchema.nullable(),
}) satisfies z.ZodType<DeviceDetailsDto>;

const devicePalladiumSchema = z.object({
  browserUrl: z.string().nullable(),
  policy: z.boolean(),
  policyDestinations: z.boolean(),
  activity: z.boolean(),
}) satisfies z.ZodType<DevicePalladiumDto>;

export const deviceSchema = z.object({
  id: z.uuid(),
  name: z.string(),
  platform: devicePlatformSchema,
  state: deviceStateSchema,
  ownerId: z.uuid().nullable(),
  readOnly: z.boolean(),
  replaces: z.uuid().nullable(),
  createdAt: z.iso.datetime({ offset: true }),
  updatedAt: z.iso.datetime({ offset: true }),
  lastSeenAt: z.iso.datetime({ offset: true }),
  online: z.boolean(),
  approvedAt: z.iso.datetime({ offset: true }).nullable(),
  archivedAt: z.iso.datetime({ offset: true }).nullable(),
  details: deviceDetailsSchema.nullable(),
  palladium: devicePalladiumSchema.optional(),
  firewallPreview: z.boolean().optional(),
}) satisfies z.ZodType<DeviceDto>;

export const firewallStatusSchema = z.discriminatedUnion("state", [
  z.object({
    state: z.literal("available"),
    status: z.object({
      on: z.boolean(),
      enforcing: z.boolean(),
      statusRevision: z.string(),
    }),
  }),
  z.object({ state: z.literal("stopped") }),
  z.object({ state: z.literal("denied") }),
  z.object({ state: z.literal("incompatible") }),
  z.object({ state: z.literal("unavailable") }),
  z.object({ state: z.literal("timedOut") }),
  z.object({ state: z.literal("offline") }),
  z.object({ state: z.literal("unsupportedAgent") }),
]) satisfies z.ZodType<FirewallStatusDto>;

const firewallTargetSchema = z.object({
  kind: z.enum(["application", "container"]),
  id: z.string(),
});
const firewallModeSchema = z.enum(["allow", "block", "limit", "except"]);
const firewallCoverageSchema = z.enum(["active", "inactive", "unsupported", "offline"]);
const firewallCoverageReasonSchema = z.enum([
  "firstPacketUnverified",
  "containerStopped",
  "runtimeOffline",
  "missingContainer",
  "repairBinding",
  "unbound",
]);

export const firewallPolicySchema = z.discriminatedUnion("state", [
  z.object({
    state: z.literal("available"),
    policy: z.object({
      revisions: z.object({
        rulesRevision: z.string(),
        statusRevision: z.string(),
        inventoryRevision: z.string().nullable(),
      }),
      policyVersion: z.number().int(),
      savedPolicyVersion: z.number().int(),
      withDestinations: z.boolean().optional(),
      rules: z.array(
        z.object({
          target: firewallTargetSchema,
          savedMode: firewallModeSchema.nullable(),
          effectiveMode: firewallModeSchema.nullable(),
          coverage: firewallCoverageSchema,
          pending: z.boolean(),
          reason: firewallCoverageReasonSchema.optional(),
          destinations: z
            .object({
              savedSites: z.array(z.string()).nullable(),
              effectiveSites: z.array(z.string()).nullable(),
              savedNetworks: z.object({ wifi: z.boolean(), mobile: z.boolean() }).nullable(),
              savedSkipExit: z.boolean().nullable(),
            })
            .optional(),
        })
      ),
      imageRules: z
        .array(
          z.object({
            repository: z.string(),
            savedMode: firewallModeSchema.nullable(),
            pending: z.boolean(),
            savedSites: z.array(z.string()).optional(),
          })
        )
        .optional(),
      workloads: z.array(
        z.object({
          target: firewallTargetSchema,
          displayName: z.string(),
          runtime: z.enum(["docker", "podman"]).nullable(),
          instance: z.string().nullable(),
          ownerUid: z.number().int().nonnegative().nullable(),
          incarnation: z.string().nullable(),
          coverage: firewallCoverageSchema.nullable(),
          reason: firewallCoverageReasonSchema.nullable(),
        })
      ),
    }),
  }),
  z.object({ state: z.literal("changed") }),
  z.object({ state: z.literal("stopped") }),
  z.object({ state: z.literal("denied") }),
  z.object({ state: z.literal("incompatible") }),
  z.object({ state: z.literal("oversized") }),
  z.object({ state: z.literal("unavailable") }),
  z.object({ state: z.literal("timedOut") }),
  z.object({ state: z.literal("offline") }),
  z.object({ state: z.literal("unsupportedAgent") }),
]) satisfies z.ZodType<FirewallPolicyDto>;

export const firewallGrantRevisionSchema = z.string().regex(/^[0-9]+$/);

export const firewallReadScopeSchema = z.strictObject({
  policy: z.boolean(),
  activity: z.boolean(),
  destinations: z.boolean(),
  policyDestinations: z.boolean().default(false),
  management: z.boolean().default(false),
}) satisfies z.ZodType<FirewallReadScopeDto>;

export const firewallReadGrantSchema = z.object({
  accountId: z.uuid(),
  scope: firewallReadScopeSchema,
  issuedAt: z.iso.datetime({ offset: true }),
  expiresAt: z.iso.datetime({ offset: true }).nullable(),
}) satisfies z.ZodType<FirewallReadGrantDto>;

export const firewallReadGrantsSchema = z.object({
  revision: firewallGrantRevisionSchema,
  grants: z.array(firewallReadGrantSchema),
}) satisfies z.ZodType<FirewallReadGrantsDto>;

export const setFirewallReadGrantRequestSchema = z.strictObject({
  revision: firewallGrantRevisionSchema,
  scope: firewallReadScopeSchema,
  expiresAt: z.iso.datetime({ offset: true }).nullable(),
}) satisfies z.ZodType<SetFirewallReadGrantRequest>;

export const hubKeySchema = z.object({
  pin: z.string(),
  fingerprint: z.string(),
  nextPin: z.string().nullable(),
  nextFingerprint: z.string().nullable(),
  behind: z.array(z.uuid()),
  announced: z.boolean(),
}) satisfies z.ZodType<HubKeyDto>;

export const jobSchema = z.object({
  job: z.string(),
  lastSucceededAt: z.iso.datetime({ offset: true }).nullable(),
  failures: z.number(),
}) satisfies z.ZodType<JobDto>;

export const releasePackageSchema = z.enum([
  "tarball",
  "deb",
  "apk",
  "android",
  "exe",
  "pkg",
]) satisfies z.ZodType<ReleasePackage>;

export const releaseArtifactSchema = z.object({
  file: z.string(),
  kind: releasePackageSchema,
  isa: z.string(),
  arch: z.string().nullable(),
  size: z.number().int().nonnegative(),
  mirrored: z.boolean(),
}) satisfies z.ZodType<ReleaseArtifactDto>;

export const releaseSchema = z.object({
  version: z.string(),
  latest: z.boolean(),
  importedAt: z.iso.datetime({ offset: true }),
  artifacts: z.array(releaseArtifactSchema),
}) satisfies z.ZodType<ReleaseDto>;

export const updateDeviceRequestSchema = z.strictObject({
  name: z.string().optional(),
  ownerId: z.uuid().optional(),
  readOnly: z.boolean().optional(),
}) satisfies z.ZodType<UpdateDeviceRequest>;

export const fieldCategorySchema = z.enum([
  "device",
  "health",
  "network",
  "apps",
  "containers",
  "services",
  "router",
  "logs",
]) satisfies z.ZodType<FieldCategory>;

export const fieldClassSchema = z.enum(["standard", "personal"]) satisfies z.ZodType<FieldClass>;

export const fieldStatusSchema = z.enum([
  "notSupported",
  "unavailable",
  "deviceOff",
  "ownerOff",
  "shared",
]) satisfies z.ZodType<FieldStatus>;

export const historyChoiceSchema = z.enum([
  "latest",
  "7d",
  "30d",
  "90d",
]) satisfies z.ZodType<HistoryChoice>;

export const historyRangeSchema = z.enum([
  "24h",
  "7d",
  "30d",
  "90d",
]) satisfies z.ZodType<HistoryRange>;

export const telemetryValueSchema = z.union([
  z.number(),
  z.string(),
  z.array(z.string()),
  z.record(z.string(), z.number()),
  z.array(z.record(z.string(), z.string())),
]) satisfies z.ZodType<TelemetryValue>;

export const telemetryFieldSchema = z.object({
  id: z.string(),
  category: fieldCategorySchema,
  status: fieldStatusSchema,
  history: historyChoiceSchema,
  value: telemetryValueSchema.nullable(),
  sampledAt: z.iso.datetime({ offset: true }).nullable(),
  stale: z.boolean(),
}) satisfies z.ZodType<TelemetryFieldDto>;

export const telemetrySchema = z.object({
  deviceId: z.uuid(),
  online: z.boolean(),
  lastSeenAt: z.iso.datetime({ offset: true }),
  interval: z.number().int().positive(),
  fields: z.array(telemetryFieldSchema),
}) satisfies z.ZodType<TelemetryDto>;

export const historyPointSchema = z.object({
  time: z.iso.datetime({ offset: true }),
  minimum: z.number(),
  maximum: z.number(),
  average: z.number(),
}) satisfies z.ZodType<HistoryPointDto>;

export const historySeriesSchema = z.object({
  instance: z.string().nullable(),
  points: z.array(historyPointSchema),
}) satisfies z.ZodType<HistorySeriesDto>;

export const telemetryHistorySchema = z.object({
  field: z.string(),
  range: historyRangeSchema,
  series: z.array(historySeriesSchema),
}) satisfies z.ZodType<TelemetryHistoryDto>;

export const logLevelSchema = z.enum([
  "debug",
  "info",
  "warning",
  "error",
]) satisfies z.ZodType<LogLevel>;

export const logSettingsSchema = z.object({
  minimum: logLevelSchema,
  keepDays: z.number().int().min(1).max(90),
}) satisfies z.ZodType<LogSettingsDto>;

export const sharingFieldSchema = z.object({
  id: z.string(),
  category: fieldCategorySchema,
  class: fieldClassSchema,
  supported: z.boolean(),
  available: z.boolean(),
  allowedOnDevice: z.boolean(),
  shared: z.boolean(),
  keepsHistory: z.boolean(),
  history: historyChoiceSchema,
  log: logSettingsSchema.nullable(),
}) satisfies z.ZodType<SharingFieldDto>;

export const sharingLogPathSchema = z.object({
  pattern: z.string().startsWith("/"),
  allowedOnDevice: z.boolean(),
  shared: z.boolean(),
  log: logSettingsSchema,
}) satisfies z.ZodType<SharingLogPathDto>;

export const sharingCapabilitySchema = z.object({
  id: z.string(),
  supported: z.boolean(),
  allowedOnDevice: z.boolean(),
  on: z.boolean(),
}) satisfies z.ZodType<SharingCapabilityDto>;

export const sharingSchema = z.object({
  deviceId: z.uuid(),
  interval: z.number().int().positive(),
  readOnly: z.boolean(),
  editable: z.boolean(),
  fields: z.array(sharingFieldSchema),
  capabilities: z.array(sharingCapabilitySchema),
  askBeforeChange: z.boolean(),
  logsEnabled: z.boolean(),
  logPaths: z.array(sharingLogPathSchema),
}) satisfies z.ZodType<SharingDto>;

export const sharingFieldChangeSchema = z.strictObject({
  shared: z.boolean().optional(),
  history: historyChoiceSchema.optional(),
  minimum: logLevelSchema.optional(),
  keepDays: z.number().int().min(1).max(90).optional(),
}) satisfies z.ZodType<SharingFieldChange>;

export const sharingLogPathChangeSchema = z.strictObject({
  shared: z.boolean().optional(),
  minimum: logLevelSchema.optional(),
  keepDays: z.number().int().min(1).max(90).optional(),
}) satisfies z.ZodType<SharingLogPathChange>;

export const updateSharingRequestSchema = z.strictObject({
  interval: z.number().int().min(60).max(86400).optional(),
  fields: z.record(z.string(), sharingFieldChangeSchema).optional(),
  capabilities: z.record(z.string(), z.boolean()).optional(),
  askBeforeChange: z.boolean().optional(),
  logPaths: z.record(z.string(), sharingLogPathChangeSchema).optional(),
}) satisfies z.ZodType<UpdateSharingRequest>;

export const logsStatusSchema = z.enum([
  "off",
  "notShared",
  "sourceOff",
  "notLinked",
  "collecting",
]) satisfies z.ZodType<LogsStatus>;

export const logLineSchema = z.object({
  time: z.iso.datetime({ offset: true }),
  deviceId: z.uuid(),
  level: logLevelSchema,
  source: z.string(),
  name: z.string(),
  path: z.string().nullable(),
  message: z.string(),
  extra: z.record(z.string(), z.string()),
}) satisfies z.ZodType<LogLineDto>;

export const deviceLogsSchema = z.object({
  deviceId: z.uuid(),
  status: logsStatusSchema,
  lines: z.array(logLineSchema),
}) satisfies z.ZodType<DeviceLogsDto>;

export const deviceLogStorageSchema = z.object({
  deviceId: z.uuid(),
  usedMb: z.number().int().nonnegative().nullable(),
}) satisfies z.ZodType<DeviceLogStorageDto>;

export const logVolumeSchema = z.object({
  time: z.iso.datetime({ offset: true }),
  debug: z.number().int().nonnegative(),
  info: z.number().int().nonnegative(),
  warning: z.number().int().nonnegative(),
  error: z.number().int().nonnegative(),
}) satisfies z.ZodType<LogVolumeDto>;

export const hubLogsSchema = z.object({
  status: logsStatusSchema,
  lines: z.array(logLineSchema),
  total: z.number().int().nonnegative(),
  step: z.number().int().positive(),
  volume: z.array(logVolumeSchema),
}) satisfies z.ZodType<HubLogsDto>;

export const appLogsResponseSchema = z.object({
  appKey: z.string(),
  status: logsStatusSchema,
  lines: z.array(logLineSchema),
}) satisfies z.ZodType<AppLogsResponseDto>;

export const logStorageSchema = z.object({
  enabled: z.boolean(),
  defaultDays: z.number().int().min(1).max(90),
  capMb: z.number().int().nonnegative(),
  usedMb: z.number().int().nonnegative().nullable(),
}) satisfies z.ZodType<LogStorageDto>;

export const appAccessSchema = z.enum([
  "public",
  "signed-in",
  "managers",
  "administrators",
]) satisfies z.ZodType<AppAccess>;

export const appStatusSchema = z.enum(["up", "degraded", "down"]) satisfies z.ZodType<AppStatus>;

export const appHealthSchema = z.object({
  status: appStatusSchema,
  code: z.number().int().nullable(),
  millis: z.number().int().nonnegative(),
  error: z.string().nullable(),
  checkedAt: z.iso.datetime({ offset: true }),
}) satisfies z.ZodType<AppHealthDto>;

export const appLogsSchema = z.object({
  deviceId: z.uuid(),
  source: z.enum(["docker", "podman", "journal", "file"]),
  name: z.string(),
  keepDays: z.number().int().min(1).max(90).nullable(),
}) satisfies z.ZodType<AppLogsDto>;

export const containerSchema = z.object({
  engine: z.enum(["docker", "podman"]),
  name: z.string(),
  image: z.string(),
  state: z.string(),
  restarts: z.number().int().nonnegative().nullable(),
}) satisfies z.ZodType<ContainerDto>;

export const appContainerStatusSchema = z.enum([
  "found",
  "notFound",
  "unknown",
]) satisfies z.ZodType<AppContainerStatus>;

export const appContainerSchema = z.object({
  deviceId: z.uuid(),
  deviceName: z.string().nullable(),
  status: appContainerStatusSchema,
  container: containerSchema.nullable(),
}) satisfies z.ZodType<AppContainerDto>;

export const detectedContainerSchema = z.object({
  deviceId: z.uuid(),
  deviceName: z.string(),
  container: containerSchema,
}) satisfies z.ZodType<DetectedContainerDto>;

export const appDetailsSchema = z.object({
  access: appAccessSchema,
  healthCheck: z.string().nullable(),
  health: appHealthSchema.nullable(),
  logs: appLogsSchema.nullable(),
  containers: z.array(appContainerSchema),
}) satisfies z.ZodType<AppDetailsDto>;

export const appSchema = z.object({
  key: z.string(),
  name: z.string(),
  description: z.string(),
  address: z.url(),
  icon: z.string().nullable(),
  iconUrl: z.string().nullable(),
  newTab: z.boolean(),
  status: appStatusSchema.nullable(),
  pinned: z.boolean(),
  details: appDetailsSchema.nullable(),
}) satisfies z.ZodType<AppDto>;

export const appPinEnvelopeSchema = z.object({
  version: z.literal(1),
  epoch: z.number().int().positive(),
  kid: z.string().min(1),
  sealed: z.string().min(1),
}) satisfies z.ZodType<AppPinEnvelopeDto>;

export const appPinRevisionSchema = z.object({
  revision: z.number().int().nonnegative(),
}) satisfies z.ZodType<AppPinRevision>;

export const appPinPreferenceSchema = appPinRevisionSchema.extend({
  encrypted: z.boolean(),
  envelope: appPinEnvelopeSchema.nullable(),
  legacyPins: z.array(z.string()),
}) satisfies z.ZodType<AppPinPreferenceDto>;

export const saveAppPinPreferenceSchema = appPinRevisionSchema.extend({
  encrypted: z.boolean(),
  envelope: appPinEnvelopeSchema,
}) satisfies z.ZodType<SaveAppPinPreference>;

export const appFileErrorSchema = z.object({
  message: z.string(),
  line: z.number().int().positive().nullable(),
}) satisfies z.ZodType<AppFileErrorDto>;

export const appCountsSchema = z.object({
  public: z.number().int().nonnegative(),
  signedIn: z.number().int().nonnegative(),
  managers: z.number().int().nonnegative(),
  administrators: z.number().int().nonnegative(),
}) satisfies z.ZodType<AppCountsDto>;

export const appConfigurationSchema = z.object({
  path: z.string().nullable(),
  loadedAt: z.iso.datetime({ offset: true }).nullable(),
  error: appFileErrorSchema.nullable(),
  logsEnabled: z.boolean(),
  counts: appCountsSchema,
  apps: z.array(appSchema),
}) satisfies z.ZodType<AppConfigurationDto>;

export const addLogPathRequestSchema = z.strictObject({
  pattern: z.string().startsWith("/").max(256),
}) satisfies z.ZodType<AddLogPathRequest>;

export const commandStateSchema = z.enum([
  "awaitingOwner",
  "queued",
  "sent",
  "applied",
  "failed",
  "refused",
  "expired",
  "noResult",
  "cancelled",
]) satisfies z.ZodType<CommandState>;

export const createCommandRequestSchema = z.strictObject({
  deviceIds: z.array(z.uuid()).min(1).max(50),
  capability: z.string(),
  arguments: z.json(),
}) satisfies z.ZodType<CreateCommandRequest>;

export const commandSchema = z.object({
  id: z.uuid(),
  deviceId: z.uuid(),
  capability: z.string(),
  arguments: z.json(),
  state: commandStateSchema,
  reason: z.string().nullable(),
  requestedBy: z.uuid(),
  requestedByName: z.string().nullable(),
  approvedBy: z.uuid().nullable(),
  createdAt: z.iso.datetime({ offset: true }),
  approvedAt: z.iso.datetime({ offset: true }).nullable(),
  sentAt: z.iso.datetime({ offset: true }).nullable(),
  finishedAt: z.iso.datetime({ offset: true }).nullable(),
  expiresAt: z.iso.datetime({ offset: true }).nullable(),
}) satisfies z.ZodType<CommandDto>;

export const activitySchema = z.object({
  id: z.uuid(),
  at: z.iso.datetime({ offset: true }),
  actorId: z.uuid().nullable(),
  deviceId: z.uuid().nullable(),
  action: z.string(),
  details: z.json(),
  senderName: z.string().nullable(),
}) satisfies z.ZodType<ActivityDto>;

export const alertSeveritySchema = z.enum([
  "warning",
  "critical",
]) satisfies z.ZodType<AlertSeverity>;

export const alertResolutionSchema = z.enum([
  "recovered",
  "unwatched",
]) satisfies z.ZodType<AlertResolution>;

export const alertSchema = z.object({
  id: z.uuid(),
  rule: z.string(),
  severity: alertSeveritySchema,
  deviceId: z.uuid(),
  deviceName: z.string(),
  summary: z.string(),
  firedAt: z.iso.datetime({ offset: true }),
  acknowledgedAt: z.iso.datetime({ offset: true }).nullable(),
  acknowledgedBy: z.string().nullable(),
  resolvedAt: z.iso.datetime({ offset: true }).nullable(),
  resolution: alertResolutionSchema.nullable(),
  silenced: z.boolean(),
}) satisfies z.ZodType<AlertDto>;

export const alertRuleSchema = z.object({
  key: z.string(),
  severity: alertSeveritySchema,
  enabled: z.boolean(),
  condition: z.string(),
}) satisfies z.ZodType<AlertRuleDto>;

export const alertRulesSchema = z.object({
  path: z.string().nullable(),
  error: appFileErrorSchema.nullable(),
  rules: z.array(alertRuleSchema),
  channels: z.array(z.string()),
}) satisfies z.ZodType<AlertRulesDto>;

export const alertSilenceSchema = z.object({
  id: z.uuid(),
  deviceId: z.uuid().nullable(),
  rule: z.string().nullable(),
  createdAt: z.iso.datetime({ offset: true }),
  endsAt: z.iso.datetime({ offset: true }),
}) satisfies z.ZodType<AlertSilenceDto>;

export const createAlertSilenceRequestSchema = z.strictObject({
  deviceId: z.uuid().nullable(),
  rule: z.string().nullable(),
  minutes: z.number().int().min(1).max(525_600),
}) satisfies z.ZodType<CreateAlertSilenceRequest>;

export const alertChannelTestSchema = z.object({
  channel: z.string(),
  sent: z.boolean(),
}) satisfies z.ZodType<AlertChannelTestDto>;

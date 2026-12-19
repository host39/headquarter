// Zod schemas for the API contracts. The Rust structs in `packages/contracts/src/` are the source
// of truth: `make contracts` regenerates the types in `ts/generated/`, and each schema below must
// satisfy its generated type, so drift fails `make type-check`.

import type { CreatedEnrollmentTokenDto } from "@contracts/generated/CreatedEnrollmentTokenDto";
import type { CreateEnrollmentTokenRequest } from "@contracts/generated/CreateEnrollmentTokenRequest";
import type { DeviceDetailsDto } from "@contracts/generated/DeviceDetailsDto";
import type { DeviceDto } from "@contracts/generated/DeviceDto";
import type { DevicePlatform } from "@contracts/generated/DevicePlatform";
import type { DeviceState } from "@contracts/generated/DeviceState";
import type { EnrollmentTokenDto } from "@contracts/generated/EnrollmentTokenDto";
import type { ErrorResponse } from "@contracts/generated/ErrorResponse";
import type { HealthResponse } from "@contracts/generated/HealthResponse";
import type { HubKeyDto } from "@contracts/generated/HubKeyDto";
import type { ReadyResponse } from "@contracts/generated/ReadyResponse";
import type { RootResponse } from "@contracts/generated/RootResponse";
import type { TokenExpiry } from "@contracts/generated/TokenExpiry";
import type { UpdateDeviceRequest } from "@contracts/generated/UpdateDeviceRequest";
import { z } from "zod";

export type { CreatedEnrollmentTokenDto } from "@contracts/generated/CreatedEnrollmentTokenDto";
export type { CreateEnrollmentTokenRequest } from "@contracts/generated/CreateEnrollmentTokenRequest";

export type { DetailsResponse } from "@contracts/generated/DetailsResponse";
export type { DeviceDetailsDto } from "@contracts/generated/DeviceDetailsDto";
export type { DeviceDto } from "@contracts/generated/DeviceDto";
export type { DevicePlatform } from "@contracts/generated/DevicePlatform";
export type { DeviceState } from "@contracts/generated/DeviceState";
export type { EnrollmentTokenDto } from "@contracts/generated/EnrollmentTokenDto";
export type { ErrorResponse } from "@contracts/generated/ErrorResponse";
export type { HealthResponse } from "@contracts/generated/HealthResponse";
export type { HubKeyDto } from "@contracts/generated/HubKeyDto";
export type { ListResponse } from "@contracts/generated/ListResponse";
export type { ReadyResponse } from "@contracts/generated/ReadyResponse";
export type { RootResponse } from "@contracts/generated/RootResponse";
export type { TokenExpiry } from "@contracts/generated/TokenExpiry";
export type { UpdateDeviceRequest } from "@contracts/generated/UpdateDeviceRequest";

export const REQUEST_ID_HEADER = "X-Request-Id";

export const rootResponseSchema = z.object({
  status: z.string(),
  environment: z.string(),
}) satisfies z.ZodType<RootResponse>;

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
]) satisfies z.ZodType<DevicePlatform>;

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
  address: z.string().nullable(),
  fingerprint: z.string(),
  keyRotationRequestedAt: z.iso.datetime({ offset: true }).nullable(),
  keyConflictAt: z.iso.datetime({ offset: true }).nullable(),
}) satisfies z.ZodType<DeviceDetailsDto>;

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
  approvedAt: z.iso.datetime({ offset: true }).nullable(),
  archivedAt: z.iso.datetime({ offset: true }).nullable(),
  details: deviceDetailsSchema.nullable(),
}) satisfies z.ZodType<DeviceDto>;

export const hubKeySchema = z.object({
  pin: z.string(),
  fingerprint: z.string(),
  nextPin: z.string().nullable(),
  nextFingerprint: z.string().nullable(),
  behind: z.array(z.uuid()),
}) satisfies z.ZodType<HubKeyDto>;

export const updateDeviceRequestSchema = z.strictObject({
  name: z.string().optional(),
  ownerId: z.uuid().optional(),
}) satisfies z.ZodType<UpdateDeviceRequest>;

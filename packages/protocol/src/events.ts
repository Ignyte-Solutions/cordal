import { z } from "zod";
import { deviceTypeSchema } from "./devices.js";
import {
  deviceIdSchema,
  inviteIdSchema,
  manifestIdSchema,
  workspaceIdSchema,
} from "./ids.js";

const utcInstantSchema = z.string().datetime({ offset: true });
const generationSchema = z.number().int().nonnegative();

const baseWorkspaceEventSchema = z.object({
  workspaceId: workspaceIdSchema,
});

export const manifestAvailableEventSchema = baseWorkspaceEventSchema.extend({
  type: z.literal("manifest_available"),
  manifestId: manifestIdSchema,
  generation: generationSchema,
  authorDeviceId: deviceIdSchema,
});

export const deviceRevokedEventSchema = baseWorkspaceEventSchema.extend({
  type: z.literal("device_revoked"),
  deviceId: deviceIdSchema,
  keyGeneration: generationSchema,
  revokedAt: utcInstantSchema,
});

export const keyRotationAvailableEventSchema = baseWorkspaceEventSchema.extend({
  type: z.literal("key_rotation_available"),
  keyGeneration: generationSchema,
  rotationManifestId: manifestIdSchema,
});

export const joinRequestedEventSchema = baseWorkspaceEventSchema.extend({
  type: z.literal("join_requested"),
  inviteId: inviteIdSchema,
  deviceId: deviceIdSchema,
  deviceType: deviceTypeSchema,
  fingerprint: z.string().min(16).max(128),
  requestedAt: utcInstantSchema,
});

export const joinApprovedEventSchema = baseWorkspaceEventSchema.extend({
  type: z.literal("join_approved"),
  deviceId: deviceIdSchema,
  approvedAt: utcInstantSchema,
});

export const quotaChangedEventSchema = baseWorkspaceEventSchema.extend({
  type: z.literal("quota_changed"),
  plan: z.enum(["free", "pro", "power", "enterprise"]),
  storageBytesUsed: z.number().int().nonnegative(),
  storageBytesLimit: z.number().int().positive(),
  personalDevicesLimit: z.number().int().positive(),
  temporaryAgentVmDevicesLimit: z.number().int().nonnegative(),
});

export const conflictCountChangedEventSchema = baseWorkspaceEventSchema.extend({
  type: z.literal("conflict_count_changed"),
  unresolvedConflictCount: z.number().int().nonnegative(),
});

export const workspaceEventSchema = z.discriminatedUnion("type", [
  manifestAvailableEventSchema,
  deviceRevokedEventSchema,
  keyRotationAvailableEventSchema,
  joinRequestedEventSchema,
  joinApprovedEventSchema,
  quotaChangedEventSchema,
  conflictCountChangedEventSchema,
]);

export type WorkspaceEvent = z.infer<typeof workspaceEventSchema>;

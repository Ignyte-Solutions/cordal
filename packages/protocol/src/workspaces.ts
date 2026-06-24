import { z } from "zod";
import { accountIdSchema, workspaceIdSchema } from "./ids.js";

export const workspacePlanSchema = z.enum([
  "free",
  "pro",
  "power",
  "enterprise",
]);

export const workspaceSummarySchema = z.object({
  accountId: accountIdSchema,
  workspaceId: workspaceIdSchema,
  plan: workspacePlanSchema,
  currentGeneration: z.number().int().nonnegative(),
  createdAt: z.string().datetime({ offset: true }),
});

export const workspaceUsageSchema = z
  .object({
    workspaceId: workspaceIdSchema,
    plan: z.enum(["free", "pro", "power"]),
    storageBytesUsed: z.number().int().nonnegative(),
    storageBytesLimit: z.number().int().positive(),
    objectCount: z.number().int().nonnegative(),
    personalDevicesUsed: z.number().int().nonnegative(),
    personalDevicesLimit: z.number().int().nonnegative(),
    temporaryAgentVmDevicesUsed: z.number().int().nonnegative(),
    temporaryAgentVmDevicesLimit: z.number().int().nonnegative(),
  })
  .strict();

export const workspaceUsageResponseSchema = z
  .object({
    usage: workspaceUsageSchema,
  })
  .strict();

export const recoveryStatusSchema = z
  .object({
    workspaceId: workspaceIdSchema,
    configured: z.boolean(),
    envelopeVersion: z.literal("recovery_envelope_v1").nullable(),
    kdf: z.literal("argon2id_v1").nullable(),
  })
  .strict();

export const recoveryStatusResponseSchema = z
  .object({
    recoveryStatus: recoveryStatusSchema,
  })
  .strict();

export type WorkspacePlan = z.infer<typeof workspacePlanSchema>;
export type WorkspaceSummary = z.infer<typeof workspaceSummarySchema>;
export type WorkspaceUsage = z.infer<typeof workspaceUsageSchema>;
export type WorkspaceUsageResponse = z.infer<
  typeof workspaceUsageResponseSchema
>;
export type RecoveryStatus = z.infer<typeof recoveryStatusSchema>;
export type RecoveryStatusResponse = z.infer<
  typeof recoveryStatusResponseSchema
>;

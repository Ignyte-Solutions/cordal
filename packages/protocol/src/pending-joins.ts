import { z } from "zod";
import { deviceTypeSchema } from "./devices.js";
import {
  deviceIdSchema,
  inviteIdSchema,
  scopeIdSchema,
  workspaceIdSchema,
} from "./ids.js";

export const pendingJoinVerificationCodeSchema = z
  .string()
  .regex(/^[0123456789ABCDEFGHJKMNPQRSTVWXYZ]{4}$/);

export const pendingJoinSchema = z
  .object({
    inviteId: inviteIdSchema,
    workspaceId: workspaceIdSchema,
    deviceId: deviceIdSchema,
    deviceType: deviceTypeSchema,
    createdByDeviceId: deviceIdSchema.nullable(),
    scopeId: scopeIdSchema,
    keyGeneration: z.number().int().positive(),
    verificationCode: pendingJoinVerificationCodeSchema,
    joinedAt: z.string().datetime({ offset: true }),
    expiresAt: z.string().datetime({ offset: true }).nullable(),
  })
  .strict();

export const pendingJoinsResponseSchema = z
  .object({
    pendingJoins: z.array(pendingJoinSchema),
  })
  .strict();

export type PendingJoin = z.infer<typeof pendingJoinSchema>;
export type PendingJoinsResponse = z.infer<typeof pendingJoinsResponseSchema>;

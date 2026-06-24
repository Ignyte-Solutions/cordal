import { z } from "zod";
import { workspaceIdSchema } from "./ids.js";

export const workspaceEventTypeSchema = z.enum([
  "manifest_available",
  "device_revoked",
  "key_rotation_available",
  "join_requested",
  "join_approved",
  "quota_changed",
  "conflict_count_changed",
]);

export const securityEventSeveritySchema = z.enum([
  "info",
  "warning",
  "critical",
]);

export const securityEventSchema = z
  .object({
    sequence: z.number().int().positive(),
    workspaceId: workspaceIdSchema,
    sourceEventType: workspaceEventTypeSchema,
    severity: securityEventSeveritySchema,
    title: z.string().min(1).max(80),
    detail: z.string().min(1).max(200),
    occurredAt: z.string().datetime({ offset: true }).nullable(),
  })
  .strict();

export const securityEventsResponseSchema = z
  .object({
    securityEvents: z.array(securityEventSchema),
  })
  .strict();

export type WorkspaceEventType = z.infer<typeof workspaceEventTypeSchema>;
export type SecurityEventSeverity = z.infer<typeof securityEventSeveritySchema>;
export type SecurityEvent = z.infer<typeof securityEventSchema>;
export type SecurityEventsResponse = z.infer<
  typeof securityEventsResponseSchema
>;

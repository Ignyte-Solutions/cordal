import { z } from "zod";

export const apiErrorCodeSchema = z.enum([
  "unauthorized",
  "forbidden_device",
  "expired_device",
  "quota_exceeded",
  "invalid_generation",
  "conflict",
  "invalid_invite",
  "rate_limited",
  "server_error",
]);

export const apiErrorSchema = z.object({
  code: apiErrorCodeSchema,
  message: z.string().min(1),
  requestId: z.string().optional(),
});

export type ApiErrorCode = z.infer<typeof apiErrorCodeSchema>;
export type ApiError = z.infer<typeof apiErrorSchema>;

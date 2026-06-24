import { z } from "zod";
import { deviceIdSchema, objectIdSchema, workspaceIdSchema } from "./ids.js";

export const encryptedObjectTypeSchema = z.enum(["pack", "manifest"]);

export const uploadGrantRequestSchema = z.object({
  workspaceId: workspaceIdSchema,
  deviceId: deviceIdSchema,
  objects: z
    .array(
      z.object({
        objectId: objectIdSchema,
        objectType: encryptedObjectTypeSchema,
        encryptedBytes: z.number().int().positive(),
        ciphertextSha256: z.string().regex(/^[a-f0-9]{64}$/),
        encryptedObjectSha256: z.string().regex(/^[a-f0-9]{64}$/),
      }),
    )
    .min(1),
});

const uploadGrantRequiredHeadersSchema = z.record(z.string(), z.string());

const singleUploadGrantObjectResponseSchema = z.object({
  objectId: objectIdSchema,
  uploadMode: z.literal("single").optional().default("single"),
  putUrl: z.string().url(),
  requiredHeaders: uploadGrantRequiredHeadersSchema,
});

const multipartUploadGrantObjectResponseSchema = z.object({
  objectId: objectIdSchema,
  uploadMode: z.literal("multipart"),
  multipart: z.object({
    uploadId: z.string().min(1),
    partSizeBytes: z.number().int().positive(),
    parts: z
      .array(
        z.object({
          partNumber: z.number().int().positive(),
          putUrl: z.string().url(),
          requiredHeaders: uploadGrantRequiredHeadersSchema,
        }),
      )
      .min(1),
    completeUrl: z.string().url(),
    abortUrl: z.string().url(),
  }),
});

export const uploadGrantResponseSchema = z.object({
  uploadBatchId: z.string().min(16),
  expiresAt: z.string().datetime({ offset: true }),
  objects: z
    .array(
      z.union([
        singleUploadGrantObjectResponseSchema,
        multipartUploadGrantObjectResponseSchema,
      ]),
    )
    .min(1),
});

export const downloadGrantRequestSchema = z.object({
  workspaceId: workspaceIdSchema,
  deviceId: deviceIdSchema,
  objectIds: z.array(objectIdSchema).min(1),
});

export const downloadGrantResponseSchema = z.object({
  downloadBatchId: z.string().min(16),
  expiresAt: z.string().datetime({ offset: true }),
  objects: z
    .array(
      z.object({
        objectId: objectIdSchema,
        getUrl: z.string().url(),
      }),
    )
    .min(1),
});

export type UploadGrantRequest = z.infer<typeof uploadGrantRequestSchema>;
export type UploadGrantResponse = z.infer<typeof uploadGrantResponseSchema>;
export type DownloadGrantRequest = z.infer<typeof downloadGrantRequestSchema>;
export type DownloadGrantResponse = z.infer<typeof downloadGrantResponseSchema>;

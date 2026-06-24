import { z } from "zod";
import { manifestIdSchema, objectIdSchema } from "./ids.js";

export const manifestLookupResponseSchema = z
  .object({
    manifestId: manifestIdSchema,
    generation: z.number().int().nonnegative(),
    referencedObjectIds: z.array(objectIdSchema),
  })
  .strict();

export type ManifestLookupResponse = z.infer<
  typeof manifestLookupResponseSchema
>;

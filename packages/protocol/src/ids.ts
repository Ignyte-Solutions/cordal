import { z } from "zod";

const CROCKFORD_26 = "[0123456789ABCDEFGHJKMNPQRSTVWXYZ]{26}";

export function opaqueIdSchema<const Prefix extends string>(prefix: Prefix) {
  return z.string().regex(new RegExp(`^${prefix}_${CROCKFORD_26}$`), {
    message: `Expected opaque ${prefix}_ id`,
  });
}

export const accountIdSchema = opaqueIdSchema("acc");
export const workspaceIdSchema = opaqueIdSchema("wsp");
export const deviceIdSchema = opaqueIdSchema("dev");
export const objectIdSchema = opaqueIdSchema("obj");
export const manifestIdSchema = opaqueIdSchema("man");
export const packIdSchema = opaqueIdSchema("pak");
export const scopeIdSchema = opaqueIdSchema("scp");
export const inviteIdSchema = opaqueIdSchema("inv");
export const securityEventIdSchema = opaqueIdSchema("sev");

export type AccountId = z.infer<typeof accountIdSchema>;
export type WorkspaceId = z.infer<typeof workspaceIdSchema>;
export type DeviceId = z.infer<typeof deviceIdSchema>;
export type ObjectId = z.infer<typeof objectIdSchema>;
export type ManifestId = z.infer<typeof manifestIdSchema>;
export type PackId = z.infer<typeof packIdSchema>;
export type ScopeId = z.infer<typeof scopeIdSchema>;
export type InviteId = z.infer<typeof inviteIdSchema>;
export type SecurityEventId = z.infer<typeof securityEventIdSchema>;

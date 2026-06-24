import { describe, expect, test } from "vitest";
import {
  apiErrorSchema,
  deviceTypeSchema,
  downloadGrantRequestSchema,
  manifestLookupResponseSchema,
  pendingJoinsResponseSchema,
  recoveryStatusResponseSchema,
  securityEventsResponseSchema,
  uploadGrantRequestSchema,
  uploadGrantResponseSchema,
  workspaceEventSchema,
  workspaceUsageResponseSchema,
  workspaceIdSchema,
  type ApiErrorCode,
} from "./index.js";

const manifestAvailable = {
  type: "manifest_available",
  workspaceId: "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
  manifestId: "man_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P",
  generation: 42,
  authorDeviceId: "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6Q",
};

describe("opaque ids", () => {
  test("workspace ids must be opaque and prefix-scoped", () => {
    expect(
      workspaceIdSchema.safeParse("wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").success,
    ).toBe(true);
    expect(workspaceIdSchema.safeParse("my-app").success).toBe(false);
    expect(workspaceIdSchema.safeParse("wsp_my-app").success).toBe(false);
  });
});

describe("workspace events", () => {
  test("manifest_available parses shared vector JSON without plaintext metadata", () => {
    const parsed = workspaceEventSchema.parse(manifestAvailable);
    expect(parsed).toEqual(manifestAvailable);

    const serialized = JSON.stringify(parsed);
    expect(serialized).not.toMatch(/path|filename|envName|plaintextHash/i);
  });

  test("supports every first-release event type", () => {
    const base = {
      workspaceId: "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
    };

    const examples = [
      manifestAvailable,
      {
        type: "device_revoked",
        ...base,
        deviceId: "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6Q",
        keyGeneration: 43,
        revokedAt: "2026-06-19T21:00:00Z",
      },
      {
        type: "key_rotation_available",
        ...base,
        keyGeneration: 44,
        rotationManifestId: "man_01K8Z7VP8Y8H3Y0DXR4Y7K4F6R",
      },
      {
        type: "join_requested",
        ...base,
        inviteId: "inv_01K8Z7VP8Y8H3Y0DXR4Y7K4F6S",
        deviceId: "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6T",
        deviceType: "temporary_agent_vm",
        fingerprint: "SHA256:QzR5H8p4g7m1n0s2t9v6x3z5",
        requestedAt: "2026-06-19T21:00:00Z",
      },
      {
        type: "join_approved",
        ...base,
        deviceId: "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6T",
        approvedAt: "2026-06-19T21:01:00Z",
      },
      {
        type: "quota_changed",
        ...base,
        plan: "free",
        storageBytesUsed: 1024,
        storageBytesLimit: 5_000_000_000,
        personalDevicesLimit: 2,
        temporaryAgentVmDevicesLimit: 1,
      },
      {
        type: "conflict_count_changed",
        ...base,
        unresolvedConflictCount: 2,
      },
    ];

    for (const example of examples) {
      expect(
        workspaceEventSchema.safeParse(example).success,
        example.type,
      ).toBe(true);
    }
  });
});

describe("grants and devices", () => {
  test("device type schema includes temporary agent VM classification", () => {
    expect(deviceTypeSchema.parse("temporary_agent_vm")).toBe(
      "temporary_agent_vm",
    );
    expect(deviceTypeSchema.safeParse("linux-box").success).toBe(false);
  });

  test("grant requests use encrypted object identifiers and ciphertext hashes only", () => {
    const upload = uploadGrantRequestSchema.parse({
      workspaceId: "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
      deviceId: "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6Q",
      objects: [
        {
          objectId: "obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6V",
          objectType: "pack",
          encryptedBytes: 2048,
          ciphertextSha256: "b".repeat(64),
          encryptedObjectSha256: "c".repeat(64),
        },
      ],
    });
    const download = downloadGrantRequestSchema.parse({
      workspaceId: upload.workspaceId,
      deviceId: upload.deviceId,
      objectIds: ["obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6V"],
    });

    const serialized = JSON.stringify({ upload, download });
    expect(serialized).not.toMatch(/path|filename|envName|plaintextHash/i);
  });

  test("upload grant responses can describe multipart direct-R2 uploads without plaintext metadata", () => {
    const parsed = uploadGrantResponseSchema.parse({
      uploadBatchId: "upl_0123456789abcdef",
      expiresAt: "2026-06-19T21:00:00.000Z",
      objects: [
        {
          objectId: "obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6V",
          uploadMode: "multipart",
          multipart: {
            uploadId: "opaque-r2-upload-id",
            partSizeBytes: 5242880,
            parts: [
              {
                partNumber: 1,
                putUrl:
                  "https://signed-r2.test/part/1?X-Amz-Signature=" +
                  "a".repeat(64),
                requiredHeaders: {
                  "content-type": "application/octet-stream",
                },
              },
              {
                partNumber: 2,
                putUrl:
                  "https://signed-r2.test/part/2?X-Amz-Signature=" +
                  "b".repeat(64),
                requiredHeaders: {
                  "content-type": "application/octet-stream",
                },
              },
            ],
            completeUrl:
              "https://signed-r2.test/complete?X-Amz-Signature=" +
              "c".repeat(64),
            abortUrl:
              "https://signed-r2.test/abort?X-Amz-Signature=" + "d".repeat(64),
          },
        },
      ],
    });

    const object = parsed.objects[0];
    expect(object).toBeDefined();
    expect(object!.uploadMode).toBe("multipart");
    if (object!.uploadMode !== "multipart") {
      throw new Error("expected multipart upload grant");
    }
    expect(object!.multipart.parts).toHaveLength(2);
    expect(JSON.stringify(parsed)).not.toMatch(
      /path|filename|envName|plaintextHash|DATABASE_URL|secret-project/i,
    );
  });
});

describe("manifests", () => {
  test("manifest lookup exposes opaque object references without plaintext metadata", () => {
    const parsed = manifestLookupResponseSchema.parse({
      manifestId: "man_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
      generation: 1,
      referencedObjectIds: ["obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P"],
    });

    expect(JSON.stringify(parsed)).not.toMatch(
      /path|filename|envName|plaintextHash|DATABASE_URL/i,
    );
  });

  test("manifest lookup rejects accidental plaintext fields", () => {
    const parsed = manifestLookupResponseSchema.safeParse({
      manifestId: "man_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
      generation: 1,
      referencedObjectIds: ["obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P"],
      path: "src/remote.ts",
    });

    expect(parsed.success).toBe(false);
  });
});

describe("pending joins", () => {
  const pendingJoin = {
    inviteId: "inv_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
    workspaceId: "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
    deviceId: "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P",
    deviceType: "temporary_agent_vm",
    createdByDeviceId: "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
    scopeId: "scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
    keyGeneration: 4,
    verificationCode: "B41Q",
    joinedAt: "2026-06-19T20:00:00.000Z",
    expiresAt: "2026-06-20T20:00:00.000Z",
  };

  test("pending join responses expose only opaque approval metadata", () => {
    const parsed = pendingJoinsResponseSchema.parse({
      pendingJoins: [pendingJoin],
    });

    expect(parsed.pendingJoins.at(0)?.verificationCode).toBe("B41Q");
    expect(JSON.stringify(parsed)).not.toMatch(
      /inviteToken|tokenHash|publicSigningKey|publicWrappingKey|envelopeCiphertext|path|filename/i,
    );
  });

  test("pending join responses reject secret-bearing accidental fields", () => {
    const parsed = pendingJoinsResponseSchema.safeParse({
      pendingJoins: [
        {
          ...pendingJoin,
          inviteToken: "ddj_this-should-never-be-here",
          envelopeCiphertext: "AAECAwQFBgcICQoLDA0ODw",
        },
      ],
    });

    expect(parsed.success).toBe(false);
  });
});

describe("workspace usage", () => {
  test("workspace usage exposes quota counters and plan limits without plaintext metadata", () => {
    const parsed = workspaceUsageResponseSchema.parse({
      usage: {
        workspaceId: "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
        plan: "free",
        storageBytesUsed: 2_000_000_000,
        storageBytesLimit: 5_000_000_000,
        objectCount: 3,
        personalDevicesUsed: 1,
        personalDevicesLimit: 2,
        temporaryAgentVmDevicesUsed: 1,
        temporaryAgentVmDevicesLimit: 1,
      },
    });

    expect(parsed.usage.storageBytesUsed).toBe(2_000_000_000);
    expect(JSON.stringify(parsed)).not.toMatch(
      /path|filename|envName|plaintextHash|DATABASE_URL|publicSigningKey|envelopeCiphertext/i,
    );
  });

  test("workspace usage rejects extra secret-bearing fields", () => {
    const parsed = workspaceUsageResponseSchema.safeParse({
      usage: {
        workspaceId: "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
        plan: "free",
        storageBytesUsed: 2_000_000_000,
        storageBytesLimit: 5_000_000_000,
        objectCount: 3,
        personalDevicesUsed: 1,
        personalDevicesLimit: 2,
        temporaryAgentVmDevicesUsed: 1,
        temporaryAgentVmDevicesLimit: 1,
        path: "/Users/example/secret-project",
      },
    });

    expect(parsed.success).toBe(false);
  });
});

describe("recovery status", () => {
  test("recovery status exposes only non-secret envelope metadata", () => {
    const parsed = recoveryStatusResponseSchema.parse({
      recoveryStatus: {
        workspaceId: "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
        configured: true,
        envelopeVersion: "recovery_envelope_v1",
        kdf: "argon2id_v1",
      },
    });

    expect(parsed.recoveryStatus.configured).toBe(true);
    expect(JSON.stringify(parsed)).not.toMatch(
      /ciphertext|salt|nonce|recovery phrase|cordal1|DATABASE_URL|path|filename/i,
    );
  });

  test("recovery status rejects accidental envelope material", () => {
    const parsed = recoveryStatusResponseSchema.safeParse({
      recoveryStatus: {
        workspaceId: "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
        configured: true,
        envelopeVersion: "recovery_envelope_v1",
        kdf: "argon2id_v1",
        ciphertext: [1, 2, 3],
      },
    });

    expect(parsed.success).toBe(false);
  });
});

describe("dashboard security events", () => {
  const securityEvent = {
    sequence: 3,
    workspaceId: "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
    sourceEventType: "device_revoked",
    severity: "warning",
    title: "Device revoked",
    detail:
      "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P blocked from future grants; rotate to generation 5",
    occurredAt: "2026-06-19T20:00:00.000Z",
  };

  test("security event feed exposes only redacted dashboard metadata", () => {
    const parsed = securityEventsResponseSchema.parse({
      securityEvents: [securityEvent],
    });

    expect(parsed.securityEvents.at(0)?.sourceEventType).toBe("device_revoked");
    expect(JSON.stringify(parsed)).not.toMatch(
      /publicSigningKey|publicWrappingKey|tokenHash|inviteToken|envelopeCiphertext|path|filename|DATABASE_URL/i,
    );
  });

  test("security event feed rejects accidental secret-bearing fields", () => {
    const parsed = securityEventsResponseSchema.safeParse({
      securityEvents: [
        {
          ...securityEvent,
          publicSigningKey: "s".repeat(64),
          path: "/Users/example/secret-project",
        },
      ],
    });

    expect(parsed.success).toBe(false);
  });
});

describe("api errors", () => {
  test("stable error codes are machine-readable", () => {
    const codes: ApiErrorCode[] = [
      "unauthorized",
      "forbidden_device",
      "expired_device",
      "quota_exceeded",
      "invalid_generation",
      "conflict",
      "invalid_invite",
      "rate_limited",
      "server_error",
    ];

    for (const code of codes) {
      expect(apiErrorSchema.parse({ code, message: "nope" }).code).toBe(code);
    }
  });
});

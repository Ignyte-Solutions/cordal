# Key Management And Device Join

Cordal uses per-device trust and envelope encryption. Devices do not share one global private key.

## Key Types

### Workspace Root Key

Random symmetric key created locally when the workspace is created.

Responsibilities:

- derives default project key
- authorizes key generation transitions
- supports scoped project/folder keys
- anchors recovery phrase wrapping

### Project/Scope Keys

Symmetric keys used to encrypt manifests and packfiles. By default, a workspace has one default project key. Users can later create scoped keys for specific projects/folders.

### Device Identity Key

Long-lived per-device signing key. Used to identify and authenticate device actions such as commits, rotation proposals, and join approvals.

### Device Wrapping Key

Per-device key agreement/wrapping key material. Used to unwrap workspace/project keys intended for that device.

### Recovery Key

Derived locally from mandatory recovery phrase material. Used to recover access when all existing trusted devices are unavailable.

## Why Per-Device Keys

Per-device keys allow:

- revoking one device
- auditing which device committed changes
- expiring temporary agent/VM devices
- isolating compromise
- joining new devices without re-encrypting all data

The data is not encrypted once per device. Data is encrypted once with project keys. Project keys are wrapped separately for each authorized device.

## Device Join Types

During setup, Cordal asks what kind of device is joining:

```text
1. Personal device
   Stays trusted until revoked.

2. Temporary agent/VM
   Expires automatically.

3. Server/remote dev box
   Trusted until revoked, with periodic review reminders.
```

Headless joins default to temporary agent/VM.

## Existing-Device Approval

Happy path:

```text
1. New device runs cordal join.
2. New device generates device keys locally.
3. New device submits public keys and join request.
4. Existing trusted device shows pending request.
5. User verifies short code/fingerprint.
6. Existing trusted device unwraps workspace/project key locally.
7. Existing trusted device wraps keys to new device public key.
8. Server stores wrapped key envelopes.
9. New device unwraps locally and starts sync.
```

The server coordinates the request but never sees plaintext keys.

The production API surface for this step stores only opaque wrapped key envelopes:

```text
GET  /v1/workspaces/<workspace-id>/pending-joins?scopeId=<scope-id>
POST /v1/workspaces/<workspace-id>/key-envelopes
GET  /v1/workspaces/<workspace-id>/devices/<device-id>/key-envelopes?scopeId=<scope-id>
```

Pending joins are derived from single-use invites that have been consumed by a joined active device but do not yet have a key envelope for the selected scope and current key generation. The pending-join response includes only invite ID, workspace ID, joined device ID/type, creator device ID, scope ID, key generation, join/expiry timestamps, and a four-character verification code. It must not include invite tokens, token hashes, public keys, envelope ciphertext, auth tokens, paths, filenames, env names, plaintext hashes, or raw key material.

The short verification code is deterministic from:

```text
SHA-256("cordal pending join v1\0" + device_id + "\0" + public_signing_key + "\0" + public_wrapping_key)
```

The first 20 digest bits are encoded as four Crockford-base32 characters. Both `cordal join` and the API use the same calculation so the user can compare the code printed by the joining device against the dashboard before approving.

The author device and recipient device must both be active. Revoked recipients cannot receive new envelopes. The stored envelope record contains the opaque workspace ID, recipient device ID, scope ID, key generation, and wrapped ciphertext only; it must never contain paths, filenames, env names, dependency names, plaintext hashes, or raw content keys.

Current CLI flow:

```text
cordal join \
  --invite-token <invite-token> \
  --device-id <new-device-id> \
  --device-type temporary-agent-vm \
  --folder <workspace-folder> \
  --scope-id <scope-id>
```

When public keys are not supplied, `join` generates the device identity key and device wrapping key locally, submits only public keys to the API, stores the private device keypair in local secure storage, writes `.cordal.toml`, and then attempts to adopt an available key envelope.

If no trusted device has published an envelope yet, the joined device remains pending:

```text
verification code: <short-code>
content key pending: waiting for trusted device envelope
run: cordal security adopt-key-envelopes
```

`join` also writes an opaque `key-adoption-pending.json` marker under local state. Foreground `cordal watch` checks that marker at startup, fetches any recipient-scoped envelope, unwraps locally, stores the adopted content key, updates local key generation, and removes the marker. Devices without that marker do not perform this adoption fetch during normal watch startup.

An existing trusted device publishes an envelope for the joined device:

```text
cordal security publish-key-envelope <workspace-folder> \
  --recipient-device-id <new-device-id> \
  --key-generation <current-generation>
```

The trusted device loads the local content key from secure storage, fetches the recipient's active public device keys, wraps the content key locally, and posts only opaque `envelopeCiphertext` to the API.

The dashboard can bridge this to the local trusted device with a custom URL after the user verifies the short code:

```text
cordal://approve-join?workspace=<workspace-folder>&recipient_device_id=<new-device-id>&key_generation=<current-generation>&api_base_url=<api-origin>&workspace_id=<workspace-id>&scope_id=<scope-id>&verification_code=<short-code>
```

The registered local handler runs:

```text
cordal security approve-join-link <approval-url>
```

`approve-join-link` rejects URLs containing auth tokens, raw key material, or envelope ciphertext, checks any workspace/scope IDs in the URL against local `.cordal.toml`, and then uses the same `publish-key-envelope` path. The dashboard never receives the local content key.

The joined device can then adopt:

```text
cordal security adopt-key-envelopes <workspace-folder>
```

Manual adoption remains available when the user wants an immediate retry outside the watch loop. Adoption fetches recipient-scoped envelopes, validates workspace/device/scope/generation metadata, unwraps locally with the joined device keypair, stores the latest content key at:

```text
content-key:<workspace_id>:<scope_id>:generation:<n>
```

and records the current local key generation. The API and dashboard still cannot decrypt the content key.

## Recovery Phrase Join

Recovery phrase is mandatory at workspace creation.

During `cordal init`, the local daemon generates the phrase, seals the workspace root key into an encrypted recovery envelope, writes only encrypted bootstrap metadata plus redacted local status, and prints the phrase once. If setup passes explicit API/auth flags, the CLI publishes only the opaque encrypted recovery envelope to the Worker during init. If setup is offline, the phrase is still created locally, but account recovery for a fresh device is not available until an encrypted recovery envelope is published.

Offline setup can publish the staged init envelope later:

```text
cordal security recovery-publish <workspace-folder> --confirm
```

This command reads only the encrypted local bootstrap envelope, uploads that opaque envelope to the Worker, and does not reprint or store the recovery phrase.

Recovery path:

```text
1. User installs Cordal on a new device.
2. User authenticates with Clerk.
3. User enters recovery phrase locally.
4. Daemon derives recovery unlock material.
5. Daemon unwraps workspace root key.
6. New device generates device keys.
7. New device wraps workspace/project keys to itself.
8. Server records the new trusted device.
```

The server never receives the recovery phrase.

Fresh recovered devices use:

```text
cordal security recovery-restore <workspace-folder> \
  --phrase <recovery-phrase> \
  --register-device \
  --device-type personal \
  --confirm
```

With `--register-device`, the CLI generates device identity/wrapping keys locally, sends only public keys to the Worker, and stores the private device keypair in local secure storage. Without `--register-device`, recovery restore only restores the local workspace/content keys for an already-known device.

## Temporary Agent/VM Invites

Temporary invite flow:

```text
cordal devices invite --workspace <workspace> --ttl 4h
```

Properties:

- high entropy
- single use
- short lived
- scoped to selected workspace/project scopes
- defaults to temporary device type
- expiration enforced by server grants and client status

Temporary devices can be extended or promoted only by an existing trusted device.

## Revocation

Revocation has three layers.

### Immediate Service Revocation

The server stops issuing API/R2 grants to the revoked device.

### Future Key Rotation

A trusted remaining device generates a new workspace/project key generation and wraps it only to remaining trusted devices.

```text
Before:
  MacBook has key generation 1
  Desktop has key generation 1
  Agent VM has key generation 1

After revoking Agent VM:
  MacBook generates key generation 2
  MacBook wraps generation 2 for MacBook and Desktop
  Agent VM never receives generation 2
```

All future manifests/packs use the new generation.

The trusted local CLI path combines immediate service revocation with future-key publication when the operator confirms the write:

```text
cordal devices revoke <workspace-id> <device-id> \
  --rotate-local <workspace-folder> \
  --confirm-rotation
```

The command must run from a remaining trusted device for the same workspace. It refuses to rotate from the device being revoked, reads only the opaque local config/state needed to identify the current generation, writes the next generation content key to local secure storage, and publishes wrapped envelopes only for active non-revoked devices. The Worker receives only opaque wrapped key-envelope ciphertext and device/workspace/scope/generation IDs; it does not receive plaintext paths, filenames, env contents, raw content keys, or private device keys.

Without `--rotate-local`, revoke still blocks future service grants immediately and prints that future key rotation is required.

### Historical Re-Encryption

Previously downloaded plaintext cannot be erased from a revoked device. Old ciphertext encrypted under old keys may remain decryptable by a device that already had those keys.

Cordal should provide:

```text
cordal security reencrypt-history
```

The CLI command first scans encrypted object headers, counts objects from older key generations, and writes an explicit local plan only after confirmation:

```text
cordal security reencrypt-history --latest-generation <n> --confirm
```

The scan uses opaque workspace/scope/generation metadata only. It does not inspect plaintext paths, filenames, environment names, or file contents. The actual rewrite is intentionally explicit because it can be expensive.

The rewrite executor runs only on a trusted local device. It resolves keys by opaque workspace ID, scope ID, and key generation, decrypts retained encrypted objects as raw bytes, reseals them under the latest generation, and fails closed if any required old generation key is unavailable.

Local content keys are addressed in secure storage by opaque metadata only:

```text
content-key:<workspace_id>:<scope_id>:generation:<n>
```

The key ID must never include paths, filenames, environment names, project names, or plaintext hashes.

Trusted devices can create the next local content-key generation explicitly:

```text
cordal security rotate-content-key --next-generation <n> --confirm
```

The command writes only opaque generation state locally and stores the new key in secure storage. Previous generations remain available locally so explicit historical re-encryption can decrypt old retained objects before resealing them.

## Device Key Rotation

Device identity keys should not rotate on every workspace key rotation. They are long-lived identities used for audit continuity.

Device key rotation should be available for:

- local compromise suspicion
- OS keychain migration
- periodic security maintenance
- explicit user request

Workspace/project content keys rotate on revoke/security events.

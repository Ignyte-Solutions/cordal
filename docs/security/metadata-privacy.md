# Metadata Privacy

Cordal's zero-knowledge model protects workspace content, but some metadata remains visible to operate the service. This document defines what may be visible and what must stay encrypted.

## Must Stay Encrypted

- file contents
- paths
- filenames
- directory names
- env file names beyond generic sync behavior
- env variable names and values
- plaintext file hashes
- dependency manifest contents
- project names inside encrypted workspace manifests
- conflict file original names
- symlink targets

## May Be Server-Visible

- account ID
- billing customer ID
- workspace ID
- device ID
- device type
- device expiration
- quota usage
- object size
- object count
- operation timing
- IP/network metadata
- encrypted manifest generation number
- security event type

## Optional Server-Visible Labels

For dashboard usability, users may choose server-visible labels:

- workspace display name
- device display name

The UI must not imply these labels are encrypted workspace content. If a user wants maximum metadata privacy, labels can be generic.

## Object Keys

R2 object keys must be random opaque IDs.

Forbidden:

```text
workspaces/my-app/src/index.ts
hashes/<plaintext-file-hash>
projects/customer-name/.env
```

Allowed:

```text
workspaces/wrk_8f.../objects/obj_4c0f3b...
workspaces/wrk_8f.../manifests/mft_91ae...
```

## Logs

Logs must not contain:

- request authorization headers
- Clerk JWTs
- temporary R2 credentials
- recovery material
- plaintext paths
- plaintext filenames
- local shell commands with secrets
- decrypted manifests

Logs may contain:

- request IDs
- account/workspace/device IDs
- route name
- status code
- latency
- coarse object size bucket
- error class

## Analytics

Analytics must be product/operational, not content-derived:

- number of workspaces
- number of devices
- sync success/failure counts
- quota usage
- conflict counts
- dependency repair success/failure counts

No content inspection is allowed.

## Support Tooling

Support tools must only expose server-visible metadata. If a support workflow needs more detail, the user should run a local diagnostic command that redacts sensitive information before sharing.

Example:

```text
cordal doctor --redacted
```

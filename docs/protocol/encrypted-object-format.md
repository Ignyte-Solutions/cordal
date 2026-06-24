# Encrypted Object Format

This document defines the first production object-format direction. Exact byte-level encoding should be locked during implementation, but the privacy and integrity constraints here are mandatory.

## Object Classes

Cordal stores these encrypted object classes:

- packfile
- manifest
- tombstone record
- version-history manifest
- key-rotation record

All object IDs are random opaque IDs.

## Unencrypted Envelope Header

Each R2 object may include a small unencrypted envelope header needed for routing and decryption attempts.

Allowed fields:

```text
magic
format_version
crypto_suite_id
object_class
workspace_id
scope_id
key_generation
nonce
ciphertext_length
manifest_generation when relevant
```

Forbidden fields:

```text
path
filename
directory name
env name
plaintext hash
dependency name
project name
```

## AEAD Associated Data

The header fields are included in AEAD associated data. Tampering with routing/context metadata must cause decryption failure.

Associated data includes:

```text
magic
format_version
crypto_suite_id
object_class
workspace_id
scope_id
key_generation
object_id
manifest_generation when relevant
```

## Packfile Plaintext Structure

Before encryption, a packfile contains compressed records:

```text
pack_version
records[]
```

Each record may represent:

- file chunk
- small complete file
- symlink metadata
- mode metadata
- tombstone payload

Plaintext record metadata is inside the encrypted packfile, not the object key.

## Manifest Plaintext Structure

Before encryption, a manifest contains:

```text
manifest_version
workspace_id
scope_id
generation
parent_generation
entries[]
conflicts[]
dependency_state[]
key_generation
author_device_id
signature
```

Each entry contains encrypted-only details:

- path components
- file ID
- content references
- mode
- size
- modified metadata needed for sync
- parent version
- last writer device ID

Plaintext path data never leaves the encrypted manifest.

## Path Encryption

Path components should be encrypted or deterministically keyed in a way that allows client-side lookup without server-side path visibility.

Server-side path lookup is not required for the first production release. Clients download encrypted manifests and perform path resolution locally.

## Integrity

Integrity layers:

- AEAD authentication tag per encrypted object
- signed manifest head update from device identity key
- Durable Object compare-and-swap for generation ordering
- client verification of parent generation and author device authorization

The server can reject unauthorized opaque commits without reading plaintext.

## Packing Strategy

The daemon should pack multiple changes into larger encrypted objects to control R2 operation cost.

Rules:

- avoid one R2 object per tiny save
- flush quickly enough for "every save syncs" to feel live
- bound pack size for retry/resume
- support resumable multipart upload for large packs
- garbage-collect unreferenced packs after safety windows

## Version History

Paid version history stores encrypted manifest generations and referenced packfiles for the retention window. Free accounts expose current state only and may retain a short internal safety window for operational recovery.

# Cryptography Design

Cordal encrypts all workspace content on user devices before upload. The server stores ciphertext and opaque metadata only.

This design uses standard primitives through audited libraries. Cordal must not implement custom cryptographic primitives.

## Content Encryption

Default first production content suite:

```text
XChaCha20-Poly1305
256-bit keys
random 192-bit nonce per encrypted object/record
associated data bound to object context
```

Reasoning:

- modern AEAD
- strong software performance
- large nonce space reduces operational nonce-reuse risk
- good fit for a Rust daemon

FIPS/enterprise-compatible suite later:

```text
AES-256-GCM
96-bit nonce with strict nonce allocation discipline
```

AES-256-GCM and ChaCha20-Poly1305 are both strong when used correctly. XChaCha20-Poly1305 is preferred for the default daemon content suite because random nonces are safer operationally.

`aes256gcm_v1` is a reserved suite ID in the first release. Default builds parse the ID so unsupported inputs fail closed, but they do not advertise it until AES-256-GCM encryption/decryption, nonce allocation, and review evidence are implemented.

References:

- https://csrc.nist.gov/pubs/sp/800/38/d/final
- https://datatracker.ietf.org/doc/html/rfc8439
- https://libsodium.gitbook.io/doc/secret-key_cryptography/aead/chacha20-poly1305

## Key Hierarchy

```text
workspace_root_key
  derives default_project_key
  derives scoped_project_keys
  derives manifest keys
  derives pack keys
```

The workspace root key controls device membership and rotation authority. Most users use the default project key for the whole initialized workspace. Advanced users can create scoped project/folder keys for narrower blast radius.

## Key Derivation

Use HKDF or the selected crypto library's reviewed KDF with domain-separated labels.

Example labels:

```text
cordal/v1/default-project-key
cordal/v1/scoped-project-key/<scope-id>
cordal/v1/manifest-key/<generation>
cordal/v1/pack-key/<pack-id>
cordal/v1/path-key/<scope-id>
```

Derived keys must be bound to workspace ID, key generation, scope ID, and object type through KDF context or AEAD associated data.

## Device Key Sharing

Each device has its own key material. Workspace/project keys are wrapped per authorized device.

```text
encrypted_data = encrypt(data, project_key)
wrapped_project_key_for_device_A = wrap(project_key, device_A_public_key)
wrapped_project_key_for_device_B = wrap(project_key, device_B_public_key)
```

Data is encrypted once. Device access is controlled by wrapping the relevant key to each authorized device.

## Post-Quantum Direction

Harvest-now-crack-later risk is most relevant to public-key key exchange/wrapping. Stored content encrypted with 256-bit symmetric AEAD is not the weak point.

Target device wrapping direction:

```text
hybrid classical + post-quantum wrapping
X25519 + ML-KEM -> HKDF -> wrapping key
```

ML-KEM is standardized by NIST in FIPS 203.

Reference:

- https://csrc.nist.gov/pubs/fips/203/final

Release rule: if audited, production-suitable hybrid wrapping libraries are not ready, the release must not silently downgrade the documented security posture. The product must either block the feature, document the exact suite, or ship a clearly labeled classical-only first suite with a migration plan.

## Associated Data

AEAD associated data should include:

- product/version marker
- crypto suite ID
- workspace ID
- project/scope ID
- key generation
- object type
- object ID
- manifest generation where relevant

Associated data prevents ciphertext from being moved between contexts without detection.

## Nonce Policy

For XChaCha20-Poly1305:

- generate random 192-bit nonces with OS CSPRNG
- never reuse a nonce with the same key
- store nonce alongside ciphertext

For AES-256-GCM:

- use a deterministic nonce allocation scheme or reviewed random-nonce policy with collision bounds
- require additional review before enabling production AES-GCM writes

## Compression

Compress before encryption where useful. Never compress attacker-controlled plaintext together with secrets in a context where an attacker can observe ciphertext-size differences interactively.

For local workspace sync, file contents are already user-owned. Size leakage exists through object sizes regardless. Compression should be configurable if users prefer less size-side-channel leakage.

## No Cross-User Dedupe

Cross-user deduplication is forbidden. It leaks information about file presence. Client-side reuse within the same workspace/key scope is acceptable if metadata remains encrypted and object IDs are random.

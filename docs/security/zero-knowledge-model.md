# Zero-Knowledge Model

Cordal is zero-knowledge for workspace content. The hosted service stores and coordinates encrypted data but cannot decrypt it.

## What The Server Must Not Know

The hosted service must not know:

- plaintext file contents
- plaintext paths
- plaintext filenames
- env variable names or values
- dependency file contents
- plaintext file hashes
- workspace root keys
- project keys
- device private keys
- recovery phrase

## What The Server Inevitably Knows

The hosted service can know:

- account ID
- billing plan
- workspace ID
- device ID
- device type
- device last-seen time
- object sizes
- object counts
- timing of uploads/downloads
- quota usage
- IP/network metadata
- opaque manifest generation numbers
- high-level security events

This metadata is sensitive and must be minimized, but it is not eliminated by content encryption.

## Clerk Boundary

Clerk authenticates users and sessions. Clerk does not provide decryption capability.

Valid Clerk session:

```text
may call Cordal API if account/device policy allows
```

Valid decryption capability:

```text
requires local device key or recovery phrase-derived unlock material
```

Account recovery through Clerk cannot recover encrypted workspace data.

## Dashboard Labels

Plaintext dashboard labels are a product choice. If the dashboard stores workspace/device display names server-side, those labels are not zero-knowledge content.

First production release may store user-provided device names and workspace display names as account metadata, but docs and UI must make this explicit. If users require encrypted labels, that becomes a client-unlock/dashboard feature.

## Support Boundary

Support cannot decrypt user data. Support can help with:

- account billing
- device records
- quota state
- sync health metadata
- logs that exclude secrets and plaintext paths

Support cannot recover:

- forgotten recovery phrase
- lost workspace keys
- plaintext file contents
- deleted local files outside paid retention/safety windows

## Recovery Boundary

Recovery phrase is mandatory at workspace creation. It is generated and handled locally. The server never receives it in plaintext.

Losing all trusted devices and the recovery phrase means permanent data loss. This is an unavoidable consequence of real zero-knowledge design.

# Threat Model

This threat model covers the Cordal repository and product architecture for the first production release.

## Assets

High-value assets:

- plaintext file contents
- plaintext paths and filenames
- `.env` contents and names
- workspace/project root keys
- device private keys
- recovery phrase material
- signed rotation manifests
- local sync journal
- local SQLite state
- device authorization state
- R2 temporary credentials
- billing/account ownership state

Sensitive metadata:

- account IDs
- workspace IDs
- device IDs
- object sizes
- object counts
- timing of sync operations
- IP/network metadata
- plan/quota state
- device last-seen events

## Trust Boundaries

Trusted with plaintext:

- user-approved local devices
- OS secure credential stores
- Rust daemon process on trusted device

Not trusted with plaintext:

- Cordal cloud services
- Cloudflare Workers, D1, R2, Durable Objects, Queues
- Clerk
- Stripe
- dashboard server runtime
- logs and telemetry
- network observers
- future support tooling

Conditionally trusted:

- self-managed agent/VM devices that the user chooses to approve
- cloud providers running user-managed VMs

The product does not host coding agents in the first production release.

## Attacker Types

- passive network observer
- malicious or compromised cloud storage operator
- Cordal server compromise
- malicious support/operator insider
- attacker with stolen Clerk session
- attacker with stolen R2 temporary credentials
- compromised trusted device
- previously trusted but revoked device
- malicious local process on a trusted device
- accidental user misconfiguration
- dependency supply-chain attacker
- ransomware or destructive local process

## Security Invariants

The system must preserve these invariants:

- server-side components cannot decrypt workspace content
- server-side components cannot see plaintext paths, filenames, env names, or plaintext file hashes
- R2 object keys do not encode paths, names, hashes, or project names
- device authorization and data decryption are separate from Clerk account login
- revocation immediately blocks future service-mediated sync for a device
- key rotation prevents revoked devices from decrypting future data
- revocation docs honestly explain that already downloaded plaintext cannot be erased
- recovery phrase is mandatory at workspace creation
- dependency repair commands require setup approval
- sync conflicts never silently overwrite data
- logs do not contain secrets, plaintext paths, file names, or raw tokens
- temporary R2 credentials are scoped and short-lived
- all crypto uses audited libraries, never custom primitives

## Primary Failure Modes

Catastrophic:

- raw workspace key uploaded to server
- plaintext manifest stored in R2/D1/logs
- nonce reuse causing AEAD compromise
- unauthenticated key rotation accepted by clients
- revoked device receives new workspace/project key generation
- device join approved without user verification
- recovery phrase handled by server in plaintext

Severe:

- plaintext path or filename leaks in logs
- R2 object keys reveal project structure
- temporary R2 credentials grant broad account access
- server accepts manifest head update from unauthorized device
- conflict resolver overwrites user work
- automatic dependency repair runs unapproved arbitrary commands
- dashboard shows sensitive encrypted-workspace labels as plaintext without user consent

Moderate:

- excessive operation churn creates cost spikes
- Windows/macOS case conflicts create confusing duplicates
- symlink following leaks files outside initialized scope
- version history retention grows unexpectedly

## Security Posture

Cordal should be designed as if encrypted blobs will leak. The security goal is that leaked R2 objects remain useless without user-held keys.

The zero-knowledge promise does not protect users from a compromised trusted device. The product must make device trust, temporary device expiration, revocation, and re-encryption understandable.

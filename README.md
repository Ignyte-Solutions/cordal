# Cordal

The open **protocol, daemon, and CLI** for zero-knowledge workspace sync - building blocks
you can use in your own projects.

**Cordal** is the hosted cloud service built on this protocol: it coordinates encrypted
sync across a developer's devices but **cannot decrypt their content**. This repository is
the open side of that system - the wire protocol, the sync daemon, the CLI, and the
cross-platform installers - released under the [Mozilla Public License 2.0](LICENSE) so you
can build on the Cordal protocol independently of the hosted service.

## How it works

Initialize a project folder once, then any trusted device - a macOS, Windows, or Linux
machine - joins and receives the same working tree, env files, and local configuration,
without syncing dependency folders or build artifacts. Devices hold the keys and perform all
encryption, decryption, and conflict resolution locally; the coordinating cloud only stores
and routes ciphertext.

## Layout

### Rust crates (`crates/`)

| Crate | Role |
| --- | --- |
| `cordal-cli` | Command-line interface (the `cordal` binary) |
| `cordal-daemon` | Background sync daemon |
| `cordal-core` | Shared types and the workspace model |
| `cordal-crypto` | Encryption, key wrapping, recovery envelopes |
| `cordal-sync` | Sync engine and conflict resolution |
| `cordal-fs` | Filesystem watching and materialization |
| `cordal-cloud` | Client for the hosted coordination API (ciphertext only) |
| `cordal-db` | Local state store |
| `cordal-config` | Configuration |
| `cordal-os` | OS integration: services and `cordal://` URL handlers |
| `cordal-deps` | Dependency readiness |

### Protocol (`packages/protocol`)

`@cordal/protocol` - the TypeScript wire-protocol schemas. Speak the Cordal protocol from
your own projects, independently of the hosted service.

### Installers (`install/`)

Service definitions and `cordal://` URL-handler registrations for macOS, Linux, and Windows.

## Build

```bash
# Rust client
cargo build --workspace
cargo test --workspace

# Protocol package
pnpm install
pnpm --filter @cordal/protocol build
pnpm --filter @cordal/protocol test
```

## Design docs

- Protocol: [sync protocol](docs/protocol/sync-protocol.md),
  [encrypted object format](docs/protocol/encrypted-object-format.md),
  [conflict resolution](docs/protocol/conflict-resolution.md)
- Security: [threat model](docs/security/threat-model.md),
  [zero-knowledge model](docs/security/zero-knowledge-model.md),
  [cryptography design](docs/security/cryptography-design.md),
  [key management and device join](docs/security/key-management-and-device-join.md),
  [metadata privacy](docs/security/metadata-privacy.md)

## License

[MPL-2.0](LICENSE). You can use Cordal in your own projects, including commercial ones. If
you modify Cordal's own source files and distribute them, those modifications stay open
under the same license. Code that merely talks to Cordal over its protocol is unaffected.

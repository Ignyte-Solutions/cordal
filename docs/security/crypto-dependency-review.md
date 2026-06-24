# Crypto Dependency Review

Cordal's cryptography must be boring, reviewed, and explicit. Production builds must fail closed when a crypto suite is unknown or not compiled in.

## Selected Crates

- `chacha20poly1305` version `0.10.1`: RustCrypto AEAD crate used for XChaCha20-Poly1305 content encryption.
- `aes-gcm` version `0.10.3`: RustCrypto AEAD crate reserved for AES-256-GCM enterprise/FIPS-oriented builds.
- `hkdf` version `0.12.4`: RustCrypto HKDF implementation used for domain-separated key derivation.
- `sha2` version `0.10.9`: RustCrypto SHA-2 implementation used with HKDF and checksums.
- `argon2` version `0.5.3`: RustCrypto password hashing crate used for recovery phrase key derivation.
- `ed25519-dalek` version `2.2.0`: Ed25519 signatures for device identity and signed key-rotation manifests.
- `x25519-dalek` version `2.0.1`: X25519 classical device wrapping.
- `ml-kem` version `0.3.2`: RustCrypto ML-KEM implementation described against FIPS 203. It is optional and only enabled by the `hybrid-pq` feature.

## Suite IDs

- `xchacha20poly1305_v1`: default content encryption.
- `aes256gcm_v1`: reserved for reviewed AES-256-GCM deployments. This suite ID exists so manifests can fail closed on unsupported values, but it must not be advertised until AES-256-GCM writes, reads, nonce allocation, and tests are implemented and reviewed.
- `hybrid_x25519_mlkem_v1`: X25519 plus ML-KEM wrapping. This suite ID exists so manifests can fail closed on unsupported values, but it must not be advertised unless the optional ML-KEM dependency is compiled and tested.

## Release Gate

Before a production build advertises hybrid post-quantum wrapping:

1. Build with `--features hybrid-pq`.
2. Run `cargo test -p cordal-crypto --features hybrid-pq`.
3. Confirm the hybrid wrapping tests cover successful wrapping, wrong-recipient failure, tampering failure, and downgrade refusal.
4. Document the exact crate version in this file.

Default builds intentionally do not advertise `aes256gcm_v1`.

Default builds intentionally do not advertise `hybrid_x25519_mlkem_v1`.

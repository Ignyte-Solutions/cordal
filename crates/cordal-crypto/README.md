# cordal-crypto

This crate owns Cordal cryptographic primitives and release gates. The hosted service must never receive plaintext workspace content, raw workspace/project keys, raw recovery material, plaintext paths, filenames, or env names.

Default content encryption is `xchacha20poly1305_v1`. `aes256gcm_v1` is reserved for FIPS-oriented enterprise builds after platform review and is not advertised by default. `hybrid_x25519_mlkem_v1` is present as a stable suite identifier, but default builds do not advertise it unless the optional `hybrid-pq` feature is compiled and the hybrid wrapping tests pass.

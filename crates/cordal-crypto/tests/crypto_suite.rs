use cordal_crypto::suite::{CryptoSuite, CryptoSuiteError};
use std::str::FromStr;

#[test]
fn suite_ids_are_stable_and_parse_exactly() {
    assert_eq!(
        CryptoSuite::from_str("xchacha20poly1305_v1").expect("suite parses"),
        CryptoSuite::XChaCha20Poly1305V1
    );
    assert_eq!(
        CryptoSuite::from_str("aes256gcm_v1").expect("suite parses"),
        CryptoSuite::Aes256GcmV1
    );
    assert_eq!(
        CryptoSuite::XChaCha20Poly1305V1.as_str(),
        "xchacha20poly1305_v1"
    );
}

#[test]
fn unsupported_suite_ids_fail_closed() {
    assert_eq!(
        CryptoSuite::from_str("xchacha20poly1305_v2").expect_err("unknown suite must fail"),
        CryptoSuiteError::UnsupportedSuite("xchacha20poly1305_v2".to_owned())
    );
}

#[test]
fn hybrid_post_quantum_suite_is_not_advertised_without_feature_gate() {
    #[cfg(not(feature = "hybrid-pq"))]
    {
        assert!(!CryptoSuite::HybridX25519MlKemV1.can_advertise());
        assert!(!CryptoSuite::advertised_suites().contains(&CryptoSuite::HybridX25519MlKemV1));
    }
}

#[test]
fn reserved_aes_gcm_suite_is_not_advertised_without_review_gate() {
    assert!(!CryptoSuite::Aes256GcmV1.can_advertise());
    assert!(!CryptoSuite::advertised_suites().contains(&CryptoSuite::Aes256GcmV1));
}

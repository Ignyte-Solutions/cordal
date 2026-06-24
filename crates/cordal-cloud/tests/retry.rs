use cordal_cloud::retry::RetryPolicy;

#[test]
fn retry_policy_uses_exponential_backoff_with_bounded_jitter() {
    let policy = RetryPolicy::new(500, 8_000, 250);

    let first = policy.delay_for_attempt("upload:wsp_opaque:obj_1", 1);
    let second = policy.delay_for_attempt("upload:wsp_opaque:obj_1", 2);
    let capped = policy.delay_for_attempt("upload:wsp_opaque:obj_1", 9);
    let repeat = policy.delay_for_attempt("upload:wsp_opaque:obj_1", 2);

    assert_eq!(first.base_ms, 500);
    assert_eq!(second.base_ms, 1_000);
    assert_eq!(capped.base_ms, 8_000);
    assert!(first.jitter_ms <= 250);
    assert!(second.jitter_ms <= 250);
    assert!(capped.jitter_ms <= 250);
    assert_eq!(second, repeat);
    assert_eq!(second.total_ms, second.base_ms + second.jitter_ms);
    assert!(capped.total_ms <= 8_250);
}

#[test]
fn retry_policy_treats_zero_attempt_as_first_retry() {
    let policy = RetryPolicy::new(1_000, 60_000, 500);

    assert_eq!(
        policy.delay_for_attempt("download:wsp_opaque:obj_1", 0),
        policy.delay_for_attempt("download:wsp_opaque:obj_1", 1)
    );
}

use cordal_core::{
    ids::DeviceId,
    key_generation::{DeviceGrantStatus, KeyGenerationState},
};

#[test]
fn revocation_advances_generation_and_excludes_future_grants() {
    let trusted = DeviceId::parse("dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
    let revoked = DeviceId::parse("dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P").unwrap();
    let mut state = KeyGenerationState::new(1, vec![trusted.clone(), revoked.clone()]);

    state.revoke_device(&revoked);

    assert_eq!(state.current_generation(), 2);
    assert_eq!(state.device_status(&trusted), DeviceGrantStatus::Active);
    assert_eq!(state.device_status(&revoked), DeviceGrantStatus::Revoked);
    assert_eq!(state.future_recipient_devices(), vec![trusted]);
}

#[test]
fn revocation_is_idempotent() {
    let device = DeviceId::parse("dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
    let mut state = KeyGenerationState::new(9, vec![device.clone()]);

    state.revoke_device(&device);
    state.revoke_device(&device);

    assert_eq!(state.current_generation(), 10);
    assert!(state.future_recipient_devices().is_empty());
}

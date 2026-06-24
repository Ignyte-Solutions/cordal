use cordal_core::ids::{DeviceId, WorkspaceId};
use cordal_crypto::{
    device_keys::{
        DeviceKeypair, KeyRotationManifest, device_envelopes_for_rotation, wrap_key_for_device,
    },
    keyring::WorkspaceKeys,
};

#[test]
fn device_can_only_unwrap_its_own_key_envelope() {
    let workspace_id = WorkspaceId::parse("wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
    let device_a_id = DeviceId::parse("dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
    let device_b_id = DeviceId::parse("dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P").unwrap();
    let device_a = DeviceKeypair::generate(device_a_id.clone());
    let device_b = DeviceKeypair::generate(device_b_id);
    let keys = WorkspaceKeys::generate();

    let envelope =
        wrap_key_for_device(&workspace_id, 1, &device_a.public_device(), keys.root_key())
            .expect("wrap succeeds");
    let unwrapped = device_a
        .unwrap_workspace_key(&workspace_id, &envelope)
        .expect("recipient unwraps");

    assert_eq!(
        unwrapped.expose_for_test(),
        keys.root_key().expose_for_test()
    );
    assert!(
        device_b
            .unwrap_workspace_key(&workspace_id, &envelope)
            .is_err()
    );
}

#[test]
fn key_rotation_excludes_revoked_devices() {
    let workspace_id = WorkspaceId::parse("wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
    let trusted =
        DeviceKeypair::generate(DeviceId::parse("dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap());
    let revoked =
        DeviceKeypair::generate(DeviceId::parse("dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P").unwrap());
    let next_keys = WorkspaceKeys::generate();

    let envelopes = device_envelopes_for_rotation(
        &workspace_id,
        2,
        &[trusted.public_device(), revoked.public_device()],
        &[revoked.device_id().clone()],
        next_keys.root_key(),
    )
    .expect("rotation envelopes");

    assert_eq!(envelopes.len(), 1);
    assert_eq!(envelopes[0].recipient_device_id, *trusted.device_id());
}

#[test]
fn key_rotation_manifest_is_signed_by_device_identity() {
    let workspace_id = WorkspaceId::parse("wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
    let signer =
        DeviceKeypair::generate(DeviceId::parse("dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap());
    let manifest = KeyRotationManifest::new(&workspace_id, 4, signer.device_id().clone());
    let signature = signer.sign_rotation_manifest(&manifest).expect("signs");

    assert!(
        signer
            .public_device()
            .verify_rotation_manifest(&manifest, &signature)
            .is_ok()
    );

    let tampered = KeyRotationManifest::new(&workspace_id, 5, signer.device_id().clone());
    assert!(
        signer
            .public_device()
            .verify_rotation_manifest(&tampered, &signature)
            .is_err()
    );
}

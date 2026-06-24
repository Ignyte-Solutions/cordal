use cordal_core::ids::WorkspaceId;
use cordal_crypto::{
    keyring::WorkspaceKeys,
    recovery::{RecoveryEnvelope, RecoveryPhrase},
};

#[test]
fn recovery_phrase_restores_workspace_root_key_on_fresh_state() {
    let workspace_id = WorkspaceId::parse("wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
    let keys = WorkspaceKeys::generate();
    let phrase = RecoveryPhrase::generate();

    assert!(phrase.as_str().starts_with("cordal1 "));

    let envelope = RecoveryEnvelope::seal(&phrase, &workspace_id, keys.root_key())
        .expect("recovery envelope seals");
    let restored = envelope
        .open(&phrase, &workspace_id)
        .expect("recovery envelope opens");

    assert_eq!(
        restored.expose_for_test(),
        keys.root_key().expose_for_test()
    );
    assert!(
        !serde_json::to_string(&envelope)
            .expect("serializes")
            .contains(&hex::encode(keys.root_key().expose_for_test()))
    );
}

#[test]
fn wrong_recovery_phrase_cannot_decrypt() {
    let workspace_id = WorkspaceId::parse("wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
    let keys = WorkspaceKeys::generate();
    let phrase = RecoveryPhrase::generate();
    let wrong_phrase = RecoveryPhrase::generate();
    let envelope = RecoveryEnvelope::seal(&phrase, &workspace_id, keys.root_key())
        .expect("recovery envelope seals");

    assert!(envelope.open(&wrong_phrase, &workspace_id).is_err());
}

#[test]
fn recovery_phrase_parse_accepts_generated_phrase_and_rejects_tampering() {
    let phrase = RecoveryPhrase::generate();
    let parsed = RecoveryPhrase::parse(phrase.as_str()).expect("generated phrase parses");
    assert_eq!(parsed.as_str(), phrase.as_str());

    let tampered = format!("{} atlas", phrase.as_str());
    assert!(RecoveryPhrase::parse(tampered).is_err());
}

#[test]
fn default_project_key_is_derived_from_workspace_root_key() {
    let keys = WorkspaceKeys::generate();
    let project_a = keys
        .derive_default_project_key()
        .expect("project key derives");
    let project_b = keys
        .derive_default_project_key()
        .expect("project key derives again");

    assert_eq!(project_a.expose_for_test(), project_b.expose_for_test());
    assert_ne!(
        project_a.expose_for_test(),
        keys.root_key().expose_for_test()
    );
}

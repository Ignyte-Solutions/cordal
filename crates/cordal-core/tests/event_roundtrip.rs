use cordal_core::events::WorkspaceEvent;

#[test]
fn manifest_available_round_trips_shared_json_vector() {
    let body = include_str!("../../../packages/protocol/test/vectors/manifest_available.json");
    let event: WorkspaceEvent = serde_json::from_str(body).expect("shared event vector parses");
    let encoded = serde_json::to_string(&event).expect("shared event vector serializes");
    let reparsed: WorkspaceEvent = serde_json::from_str(&encoded).expect("encoded event parses");

    assert_eq!(event, reparsed);
    assert!(!encoded.contains("path"));
    assert!(!encoded.contains("filename"));
    assert!(!encoded.contains("envName"));
    assert!(!encoded.contains("plaintextHash"));
}

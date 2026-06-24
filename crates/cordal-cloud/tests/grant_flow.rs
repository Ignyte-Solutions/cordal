use cordal_cloud::api_client::{
    ApiClient, ApiClientError, ApiErrorCode, ApiErrorResponse, CreateDeviceRequest,
    CreateInviteRequest, CreateWorkspaceRequest, DownloadGrantRequest, JoinWorkspaceRequest,
    ManifestCommitRequest, RecoveryEnvelopePayload, StoreKeyEnvelopeRequest,
    StoreRecoveryEnvelopeRequest, UploadGrantObject, UploadGrantRequest, WorkspaceEventsMode,
    WorkspaceEventsPlan,
};
use cordal_cloud::retry::RetryPolicy;
use std::{
    io::{Read, Write},
    net::TcpListener,
    thread,
};

#[test]
fn workspace_create_posts_authenticated_opaque_metadata_only() {
    let server = TestServer::responding_with(
        201,
        r#"{"workspace":{"workspaceId":"wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N","ownerUserId":"mock_user_device_token","currentGeneration":0}}"#,
    );
    let client = ApiClient::new(server.url(), "device-session-token").expect("client");

    let workspace = client
        .create_workspace(&CreateWorkspaceRequest {
            workspace_id: "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned(),
            current_generation: 0,
        })
        .expect("workspace response");

    assert_eq!(
        workspace.workspace.workspace_id,
        "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
    );
    let request = server.request();
    assert!(request.contains("POST /v1/workspaces HTTP/1.1"));
    assert!(request.contains("authorization: Bearer device-session-token"));
    assert!(request.contains("\"workspaceId\":\"wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N\""));
    assert!(!request.contains("workspacePath"));
    assert!(!request.contains(".env"));
}

#[test]
fn workspace_delete_sends_authenticated_opaque_workspace_id_only() {
    let server = TestServer::responding_with(
        200,
        r#"{"deleted":true,"workspaceId":"wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N","encryptedObjectsDeleted":2}"#,
    );
    let client = ApiClient::new(server.url(), "device-session-token").expect("client");

    let deleted = client
        .delete_workspace("wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N")
        .expect("delete workspace response");

    assert!(deleted.deleted);
    assert_eq!(deleted.workspace_id, "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N");
    assert_eq!(deleted.encrypted_objects_deleted, 2);
    let request = server.request();
    assert!(request.contains("DELETE /v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N HTTP/1.1"));
    assert!(request.contains("authorization: Bearer device-session-token"));
    assert!(!request.contains("workspacePath"));
    assert!(!request.contains(".env"));
    assert!(!request.contains("DATABASE_URL"));
}

#[test]
fn device_create_posts_authenticated_device_material() {
    let server = TestServer::responding_with(
        201,
        r#"{"device":{"deviceId":"dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P","deviceType":"temporary_agent_vm","publicSigningKey":"test-signing-key-material-000000000000","publicWrappingKey":"test-wrapping-key-material-000000000000","status":"active","expiresAt":"2026-06-19T23:59:59Z"}}"#,
    );
    let client = ApiClient::new(server.url(), "device-session-token").expect("client");

    let device = client
        .create_device(
            "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
            &CreateDeviceRequest {
                device_id: "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P".to_owned(),
                device_type: "temporary_agent_vm".to_owned(),
                public_signing_key: "test-signing-key-material-000000000000".to_owned(),
                public_wrapping_key: "test-wrapping-key-material-000000000000".to_owned(),
                expires_at: Some("2026-06-19T23:59:59Z".to_owned()),
            },
        )
        .expect("device response");

    assert_eq!(device.device.device_type, "temporary_agent_vm");
    let request = server.request();
    assert!(
        request.contains("POST /v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/devices HTTP/1.1")
    );
    assert!(request.contains("authorization: Bearer device-session-token"));
    assert!(request.contains("\"deviceType\":\"temporary_agent_vm\""));
}

#[test]
fn configured_client_retries_transient_device_create_without_plaintext_leaks() {
    let server = TestServer::responding_with_sequence(vec![
        (
            500,
            r#"{"error":{"code":"server_error","message":"temporary Worker failure"}}"#,
        ),
        (
            201,
            r#"{"device":{"deviceId":"dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P","deviceType":"temporary_agent_vm","publicSigningKey":"test-signing-key-material-000000000000","publicWrappingKey":"test-wrapping-key-material-000000000000","status":"active","expiresAt":"2026-06-19T23:59:59Z"}}"#,
        ),
    ]);
    let client = ApiClient::new(server.url(), "device-session-token")
        .expect("client")
        .with_transient_retries(RetryPolicy::new(0, 0, 0), 2);

    let device = client
        .create_device(
            "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
            &CreateDeviceRequest {
                device_id: "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P".to_owned(),
                device_type: "temporary_agent_vm".to_owned(),
                public_signing_key: "test-signing-key-material-000000000000".to_owned(),
                public_wrapping_key: "test-wrapping-key-material-000000000000".to_owned(),
                expires_at: Some("2026-06-19T23:59:59Z".to_owned()),
            },
        )
        .expect("retried device response");

    assert_eq!(device.device.device_id, "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P");
    let requests = server.requests();
    assert_eq!(requests.len(), 2);
    assert!(requests.iter().all(|request| {
        request.contains("POST /v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/devices HTTP/1.1")
    }));
    assert!(
        requests
            .iter()
            .all(|request| request.contains("authorization: Bearer device-session-token"))
    );
    assert!(!requests.join("\n").contains(".env"));
    assert!(!requests.join("\n").contains("DATABASE_URL"));
}

#[test]
fn device_list_gets_authenticated_workspace_devices() {
    let server = TestServer::responding_with(
        200,
        r#"{"devices":[{"deviceId":"dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N","deviceType":"personal","publicSigningKey":"test-signing-key-material-000000000000","publicWrappingKey":"test-wrapping-key-material-000000000000","status":"active","expiresAt":null},{"deviceId":"dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P","deviceType":"temporary_agent_vm","publicSigningKey":"join-signing-key-material-000000000000","publicWrappingKey":"join-wrapping-key-material-000000000000","status":"revoked","expiresAt":"2026-06-20T20:00:00.000Z"}]}"#,
    );
    let client = ApiClient::new(server.url(), "device-session-token").expect("client");

    let devices = client
        .list_devices("wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N")
        .expect("device list");

    assert_eq!(devices.devices.len(), 2);
    assert_eq!(devices.devices[1].status, "revoked");
    let request = server.request();
    assert!(request.contains("GET /v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/devices HTTP/1.1"));
    assert!(request.contains("authorization: Bearer device-session-token"));
}

#[test]
fn device_revoke_posts_authenticated_revoke_request() {
    let server = TestServer::responding_with(
        200,
        r#"{"device":{"deviceId":"dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P","deviceType":"temporary_agent_vm","publicSigningKey":"join-signing-key-material-000000000000","publicWrappingKey":"join-wrapping-key-material-000000000000","status":"revoked","expiresAt":"2026-06-20T20:00:00.000Z"}}"#,
    );
    let client = ApiClient::new(server.url(), "device-session-token").expect("client");

    let revoked = client
        .revoke_device(
            "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
            "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P",
        )
        .expect("revoke response");

    assert_eq!(revoked.device.status, "revoked");
    let request = server.request();
    assert!(
        request.contains(
            "POST /v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/devices/dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P/revoke HTTP/1.1"
        )
    );
    assert!(request.contains("authorization: Bearer device-session-token"));
}

#[test]
fn invite_create_posts_authenticated_request_and_returns_token_once() {
    let server = TestServer::responding_with(
        201,
        r#"{"invite":{"inviteId":"inv_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N","workspaceId":"wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N","createdByDeviceId":"dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N","deviceType":"temporary_agent_vm","expiresAt":"2026-06-19T20:10:00.000Z","usedAt":null,"token":"ddj_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ"}}"#,
    );
    let client = ApiClient::new(server.url(), "device-session-token").expect("client");

    let invite = client
        .create_invite(
            "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
            &CreateInviteRequest {
                invite_id: "inv_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned(),
                created_by_device_id: Some("dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned()),
                device_type: None,
                ttl_seconds: 600,
            },
        )
        .expect("invite response");

    assert_eq!(invite.invite.device_type, "temporary_agent_vm");
    assert!(invite.invite.token.expect("join token").starts_with("ddj_"));
    let request = server.request();
    assert!(
        request.contains("POST /v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/invites HTTP/1.1")
    );
    assert!(request.contains("authorization: Bearer device-session-token"));
    assert!(request.contains("\"ttlSeconds\":600"));
    assert!(!request.contains("tokenHash"));
    assert!(!request.contains("workspacePath"));
}

#[test]
fn join_workspace_posts_invite_token_without_existing_bearer_auth() {
    let server = TestServer::responding_with(
        201,
        r#"{"workspaceId":"wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N","device":{"deviceId":"dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P","deviceType":"temporary_agent_vm","publicSigningKey":"join-signing-key-material-000000000000","publicWrappingKey":"join-wrapping-key-material-000000000000","status":"active","expiresAt":"2026-06-20T20:00:00.000Z"}}"#,
    );
    let client = ApiClient::new(server.url(), "device-session-token").expect("client");

    let joined = client
        .join_workspace(&JoinWorkspaceRequest {
            invite_token: "ddj_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ".to_owned(),
            device_id: "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P".to_owned(),
            device_type: None,
            public_signing_key: "join-signing-key-material-000000000000".to_owned(),
            public_wrapping_key: "join-wrapping-key-material-000000000000".to_owned(),
        })
        .expect("join response");

    assert_eq!(joined.workspace_id, "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N");
    assert_eq!(joined.device.device_type, "temporary_agent_vm");
    let request = server.request();
    assert!(request.contains("POST /v1/join HTTP/1.1"));
    assert!(!request.contains("authorization: Bearer"));
    assert!(request.contains("\"inviteToken\":\"ddj_"));
    assert!(!request.contains(".env"));
}

#[test]
fn key_envelope_store_posts_opaque_wrapped_material_only() {
    let server = TestServer::responding_with(
        201,
        r#"{"keyEnvelope":{"workspaceId":"wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N","recipientDeviceId":"dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P","scopeId":"scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N","keyGeneration":2,"envelopeCiphertext":"AAECAwQFBgcICQoLDA0ODw"}}"#,
    );
    let client = ApiClient::new(server.url(), "device-session-token").expect("client");

    let stored = client
        .store_key_envelope(
            "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
            &StoreKeyEnvelopeRequest {
                author_device_id: "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned(),
                recipient_device_id: "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P".to_owned(),
                scope_id: "scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned(),
                key_generation: 2,
                envelope_ciphertext: "AAECAwQFBgcICQoLDA0ODw".to_owned(),
            },
        )
        .expect("store key envelope response");

    assert_eq!(stored.key_envelope.key_generation, 2);
    assert_eq!(
        stored.key_envelope.envelope_ciphertext,
        "AAECAwQFBgcICQoLDA0ODw"
    );
    let request = server.request();
    assert!(
        request
            .contains("POST /v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/key-envelopes HTTP/1.1")
    );
    assert!(request.contains("authorization: Bearer device-session-token"));
    assert!(request.contains("\"scopeId\":\"scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N\""));
    assert!(request.contains("\"envelopeCiphertext\":\"AAECAwQFBgcICQoLDA0ODw\""));
    assert!(!request.contains(".env"));
    assert!(!request.contains("workspacePath"));
    assert!(!request.contains("raw key"));
}

#[test]
fn recovery_envelope_store_and_fetch_use_authenticated_opaque_payloads() {
    let payload = RecoveryEnvelopePayload {
        version: "recovery_envelope_v1".to_owned(),
        kdf: "argon2id_v1".to_owned(),
        salt: b"01234567890123456789012345678901".to_vec(),
        nonce: b"012345678901234567890123".to_vec(),
        ciphertext: b"encrypted-root-key-only".to_vec(),
    };
    let response_body = r#"{"recoveryEnvelope":{"workspaceId":"wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N","recoveryEnvelope":{"version":"recovery_envelope_v1","kdf":"argon2id_v1","salt":[48,49,50,51,52,53,54,55,56,57,48,49,50,51,52,53,54,55,56,57,48,49,50,51,52,53,54,55,56,57,48,49],"nonce":[48,49,50,51,52,53,54,55,56,57,48,49,50,51,52,53,54,55,56,57,48,49,50,51],"ciphertext":[101,110,99,114,121,112,116,101,100,45,114,111,111,116,45,107,101,121,45,111,110,108,121]}}}"#;
    let server =
        TestServer::responding_with_sequence(vec![(200, response_body), (200, response_body)]);
    let client = ApiClient::new(server.url(), "device-session-token").expect("client");

    let stored = client
        .store_recovery_envelope(
            "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
            &StoreRecoveryEnvelopeRequest {
                recovery_envelope: payload.clone(),
            },
        )
        .expect("store recovery response");
    let fetched = client
        .get_recovery_envelope("wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N")
        .expect("fetch recovery response");

    assert_eq!(stored.recovery_envelope.recovery_envelope, payload);
    assert_eq!(fetched.recovery_envelope.recovery_envelope, payload);
    let requests = server.requests();
    assert_eq!(requests.len(), 2);
    assert!(
        requests[0].contains(
            "PUT /v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/recovery-envelope HTTP/1.1"
        )
    );
    assert!(
        requests[1].contains(
            "GET /v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/recovery-envelope HTTP/1.1"
        )
    );
    assert!(
        requests
            .iter()
            .all(|request| request.contains("authorization: Bearer device-session-token"))
    );
    assert!(!requests.join("\n").contains("cordal1"));
    assert!(!requests.join("\n").contains("recovery phrase"));
    assert!(!requests.join("\n").contains(".env"));
    assert!(!requests.join("\n").contains("DATABASE_URL"));
    assert!(!requests.join("\n").contains("workspacePath"));
}

#[test]
fn key_envelope_list_fetches_recipient_scope_envelopes() {
    let server = TestServer::responding_with(
        200,
        r#"{"keyEnvelopes":[{"workspaceId":"wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N","recipientDeviceId":"dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P","scopeId":"scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N","keyGeneration":2,"envelopeCiphertext":"AAECAwQFBgcICQoLDA0ODw"}]}"#,
    );
    let client = ApiClient::new(server.url(), "device-session-token").expect("client");

    let listed = client
        .list_key_envelopes(
            "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
            "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P",
            "scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
        )
        .expect("list key envelopes response");

    assert_eq!(listed.key_envelopes.len(), 1);
    assert_eq!(
        listed.key_envelopes[0].recipient_device_id,
        "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P"
    );
    assert_eq!(listed.key_envelopes[0].key_generation, 2);
    let request = server.request();
    assert!(
        request.contains(
            "GET /v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/devices/dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P/key-envelopes?scopeId=scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N HTTP/1.1"
        )
    );
    assert!(request.contains("authorization: Bearer device-session-token"));
    assert!(!request.contains(".env"));
    assert!(!request.contains("workspacePath"));
}

#[test]
fn manifest_commit_posts_generation_compare_and_swap() {
    let server = TestServer::responding_with(200, r#"{"ok":true,"generation":1}"#);
    let client = ApiClient::new(server.url(), "device-session-token").expect("client");

    let commit = client
        .commit_manifest(
            "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
            &ManifestCommitRequest {
                manifest_id: "man_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned(),
                parent_generation: 0,
                next_generation: 1,
                author_device_id: "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned(),
                referenced_object_ids: vec!["obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned()],
            },
        )
        .expect("manifest commit");

    assert_eq!(commit.generation, 1);
    let request = server.request();
    assert!(
        request.contains(
            "POST /v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/manifests/commit HTTP/1.1"
        )
    );
    assert!(request.contains("\"parentGeneration\":0"));
    assert!(request.contains("\"nextGeneration\":1"));
    assert!(request.contains("\"referencedObjectIds\":[\"obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N\"]"));
}

#[test]
fn manifest_lookup_gets_opaque_object_references_without_plaintext() {
    let server = TestServer::responding_with(
        200,
        r#"{"manifestId":"man_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N","generation":1,"referencedObjectIds":["obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P"]}"#,
    );
    let client = ApiClient::new(server.url(), "device-session-token").expect("client");

    let manifest = client
        .get_manifest(
            "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
            "man_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
        )
        .expect("manifest lookup");

    assert_eq!(manifest.manifest_id, "man_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N");
    assert_eq!(manifest.generation, 1);
    assert_eq!(
        manifest.referenced_object_ids,
        vec!["obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P".to_owned()]
    );
    let request = server.request();
    assert!(
        request.contains(
            "GET /v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/manifests/man_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N HTTP/1.1"
        )
    );
    assert!(request.contains("authorization: Bearer device-session-token"));
    assert!(!request.contains("src/remote.ts"));
    assert!(!request.contains("DATABASE_URL"));
    assert!(!request.contains("plaintextHash"));
}

#[test]
fn poll_events_gets_authenticated_opaque_manifest_events() {
    let server = TestServer::responding_with(
        200,
        r#"{"cursor":"cur_00000000000000000000000001","events":[{"type":"manifest_available","workspaceId":"wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N","manifestId":"man_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N","generation":1,"authorDeviceId":"dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"}]}"#,
    );
    let client = ApiClient::new(server.url(), "device-session-token").expect("client");

    let response = client
        .poll_events(
            "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
            "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
            Some("cur_00000000000000000000000000"),
        )
        .expect("poll response");

    assert_eq!(response.cursor, "cur_00000000000000000000000001");
    assert_eq!(response.events.len(), 1);
    assert_eq!(response.events[0]["type"], "manifest_available");
    assert_eq!(response.events[0]["generation"], 1);
    let request = server.request();
    assert!(
        request.contains(
            "GET /v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/events?deviceId=dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N&cursor=cur_00000000000000000000000000 HTTP/1.1"
        )
    );
    assert!(request.contains("authorization: Bearer device-session-token"));
    assert!(!request.contains("workspacePath"));
    assert!(!request.contains(".env"));
}

#[test]
fn live_events_url_uses_websocket_scheme_and_authenticated_device_query() {
    let client = ApiClient::new(
        "https://cordal-api-staging.example.test",
        "device-session-token",
    )
    .expect("client");

    let url = client
        .live_events_url(
            "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
            "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
        )
        .expect("live events url");

    assert_eq!(
        url.as_str(),
        "wss://cordal-api-staging.example.test/v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/events/live?deviceId=dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
    );
    assert!(!url.as_str().contains(".env"));
    assert!(!url.as_str().contains("workspacePath"));
}

#[test]
fn live_events_url_downgrades_local_http_to_ws_for_test_harnesses() {
    let client = ApiClient::new("http://127.0.0.1:8787", "device-session-token").expect("client");

    let url = client
        .live_events_url(
            "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
            "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
        )
        .expect("live events url");

    assert_eq!(
        url.as_str(),
        "ws://127.0.0.1:8787/v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/events/live?deviceId=dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
    );
}

#[test]
fn workspace_events_plan_prefers_live_websocket_and_falls_back_to_polling() {
    let client = ApiClient::new(
        "https://cordal-api-staging.example.test",
        "device-session-token",
    )
    .expect("client");

    let live = client
        .workspace_events_plan(
            "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
            "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
            Some("cur_00000000000000000000000000"),
            WorkspaceEventsMode::PreferLive,
        )
        .expect("live plan");
    let polling = client
        .workspace_events_plan(
            "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
            "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
            Some("cur_00000000000000000000000000"),
            WorkspaceEventsMode::PollingOnly,
        )
        .expect("polling plan");

    assert_eq!(
        live,
        WorkspaceEventsPlan::LiveWebSocket {
            url: "wss://cordal-api-staging.example.test/v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/events/live?deviceId=dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned()
        }
    );
    assert_eq!(
        polling,
        WorkspaceEventsPlan::Polling {
            url: "https://cordal-api-staging.example.test/v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/events?deviceId=dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N&cursor=cur_00000000000000000000000000".to_owned()
        }
    );
}

#[test]
fn upload_grant_posts_authenticated_request_and_parses_response() {
    let server = TestServer::responding_with(
        200,
        r#"{"uploadBatchId":"upl_0123456789abcdef","expiresAt":"2026-06-19T21:00:00Z","objects":[{"objectId":"obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N","putUrl":"https://r2.cordal.test/r2/cordal-staging-objects/obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N","requiredHeaders":{"content-type":"application/octet-stream"}}]}"#,
    );
    let client = ApiClient::new(server.url(), "device-session-token").expect("client");

    let grant = client
        .request_upload_grant(&UploadGrantRequest {
            workspace_id: "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned(),
            device_id: "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned(),
            objects: vec![UploadGrantObject {
                object_id: "obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned(),
                object_type: "pack".to_owned(),
                encrypted_bytes: 512,
                ciphertext_sha256: "a".repeat(64),
                encrypted_object_sha256: "1".repeat(64),
            }],
        })
        .expect("grant response");

    assert_eq!(grant.upload_batch_id, "upl_0123456789abcdef");
    assert_eq!(grant.objects[0].object_id, "obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N");
    let request = server.request();
    assert!(request.contains("POST /v1/grants/upload HTTP/1.1"));
    assert!(request.contains("authorization: Bearer device-session-token"));
    assert!(request.contains("\"encryptedBytes\":512"));
    assert!(request.contains("\"encryptedObjectSha256\":\""));
    assert!(!request.contains(".env"));
}

#[test]
fn quota_error_is_decoded_as_stable_protocol_error() {
    let server = TestServer::responding_with(
        402,
        r#"{"error":{"code":"quota_exceeded","message":"Storage quota exceeded"}}"#,
    );
    let client = ApiClient::new(server.url(), "device-session-token").expect("client");

    let error = client
        .request_upload_grant(&UploadGrantRequest {
            workspace_id: "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned(),
            device_id: "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned(),
            objects: vec![UploadGrantObject {
                object_id: "obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned(),
                object_type: "pack".to_owned(),
                encrypted_bytes: 5_000_000_001,
                ciphertext_sha256: "b".repeat(64),
                encrypted_object_sha256: "2".repeat(64),
            }],
        })
        .expect_err("quota failure");

    assert_eq!(
        error,
        ApiClientError::Api(ApiErrorResponse {
            code: ApiErrorCode::QuotaExceeded,
            message: "Storage quota exceeded".to_owned(),
        })
    );
}

#[test]
fn download_grant_posts_authenticated_request_and_parses_response() {
    let server = TestServer::responding_with(
        200,
        r#"{"downloadBatchId":"dwl_0123456789abcdef","expiresAt":"2026-06-19T21:10:00Z","objects":[{"objectId":"obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N","getUrl":"https://r2.cordal.test/r2/cordal-staging-objects/obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"}]}"#,
    );
    let client = ApiClient::new(server.url(), "device-session-token").expect("client");

    let grant = client
        .request_download_grant(&DownloadGrantRequest {
            workspace_id: "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned(),
            device_id: "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned(),
            object_ids: vec!["obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned()],
        })
        .expect("grant response");

    assert_eq!(grant.download_batch_id, "dwl_0123456789abcdef");
    assert_eq!(grant.objects[0].object_id, "obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N");
    let request = server.request();
    assert!(request.contains("POST /v1/grants/download HTTP/1.1"));
    assert!(request.contains("authorization: Bearer device-session-token"));
    assert!(request.contains("\"objectIds\":[\"obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N\"]"));
    assert!(!request.contains(".env"));
}

struct TestServer {
    url: String,
    join: thread::JoinHandle<Vec<String>>,
}

impl TestServer {
    fn responding_with(status: u16, body: &'static str) -> Self {
        Self::responding_with_sequence(vec![(status, body)])
    }

    fn responding_with_sequence(responses: Vec<(u16, &'static str)>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test server");
        let url = format!("http://{}", listener.local_addr().expect("local addr"));
        let join = thread::spawn(move || {
            let mut requests = Vec::new();
            for (status, body) in responses {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut request = Vec::new();
                let mut buffer = [0_u8; 1024];
                loop {
                    let read = stream.read(&mut buffer).expect("read");
                    if read == 0 {
                        break;
                    }
                    request.extend_from_slice(&buffer[..read]);
                    if request.windows(4).any(|window| window == b"\r\n\r\n") {
                        let headers = String::from_utf8_lossy(&request);
                        let content_length = headers
                            .lines()
                            .find_map(|line| line.strip_prefix("content-length: "))
                            .and_then(|value| value.parse::<usize>().ok())
                            .unwrap_or(0);
                        let header_end = request
                            .windows(4)
                            .position(|window| window == b"\r\n\r\n")
                            .expect("header end")
                            + 4;
                        while request.len() < header_end + content_length {
                            let read = stream.read(&mut buffer).expect("read body");
                            if read == 0 {
                                break;
                            }
                            request.extend_from_slice(&buffer[..read]);
                        }
                        break;
                    }
                }
                let reason = if status == 200 { "OK" } else { "Error" };
                let response = format!(
                    "HTTP/1.1 {status} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream
                    .write_all(response.as_bytes())
                    .expect("write response");
                requests.push(String::from_utf8_lossy(&request).to_string());
            }
            requests
        });
        Self { url, join }
    }

    fn url(&self) -> &str {
        &self.url
    }

    fn request(self) -> String {
        self.requests()
            .into_iter()
            .next()
            .expect("server captured request")
    }

    fn requests(self) -> Vec<String> {
        self.join.join().expect("server joined")
    }
}

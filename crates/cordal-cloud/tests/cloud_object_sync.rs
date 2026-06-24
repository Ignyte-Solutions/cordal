use camino::Utf8PathBuf;
use cordal_cloud::{
    api_client::{ApiClient, DownloadGrantRequest, UploadGrantObject, UploadGrantRequest},
    cloud_object_sync::{CloudObjectSync, CloudSyncError, RetryStateStore},
    r2_store::R2ObjectStore,
    retry::RetryPolicy,
};
use cordal_db::journal::JournalDb;
use std::{
    collections::{BTreeMap, VecDeque},
    io::{Read, Write},
    net::TcpListener,
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};
use tempfile::tempdir;

#[test]
fn syncs_encrypted_object_through_local_api_and_r2_compatible_harness() {
    let server = HarnessServer::start(4);
    let sync = CloudObjectSync::new(
        ApiClient::new(server.url(), "mock_user_device_token").expect("client"),
        R2ObjectStore::new(),
    );
    let object_id = "obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned();
    let encrypted_bytes = b"encrypted object bytes, not plaintext path metadata".to_vec();
    let mut payloads = BTreeMap::new();
    payloads.insert(object_id.clone(), encrypted_bytes.clone());

    sync.upload_batch(
        &UploadGrantRequest {
            workspace_id: "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned(),
            device_id: "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned(),
            objects: vec![UploadGrantObject {
                object_id: object_id.clone(),
                object_type: "pack".to_owned(),
                encrypted_bytes: encrypted_bytes.len() as u64,
                ciphertext_sha256: "c".repeat(64),
                encrypted_object_sha256: "1".repeat(64),
            }],
        },
        &payloads,
    )
    .expect("upload batch");

    let downloaded = sync
        .download_batch(&DownloadGrantRequest {
            workspace_id: "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned(),
            device_id: "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned(),
            object_ids: vec![object_id.clone()],
        })
        .expect("download batch");

    assert_eq!(downloaded.get(&object_id), Some(&encrypted_bytes));
    let requests = server.join();
    assert!(
        requests
            .iter()
            .any(|request| request.starts_with("POST /v1/grants/upload"))
    );
    assert!(
        requests
            .iter()
            .any(|request| request.starts_with("PUT /r2/obj_"))
    );
    assert!(
        requests
            .iter()
            .any(|request| request.starts_with("POST /v1/grants/download"))
    );
    assert!(
        requests
            .iter()
            .any(|request| request.starts_with("GET /r2/obj_"))
    );
    assert!(!requests.join("\n").contains(".env"));
    assert!(!requests.join("\n").contains("DATABASE_URL"));
}

#[test]
fn syncs_large_encrypted_object_through_multipart_direct_r2_instructions() {
    let server = MultipartHarnessServer::start();
    let sync = CloudObjectSync::new(
        ApiClient::new(server.url(), "mock_user_device_token").expect("client"),
        R2ObjectStore::new(),
    );
    let object_id = "obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned();
    let encrypted_bytes = b"abcdefghijk".to_vec();
    let mut payloads = BTreeMap::new();
    payloads.insert(object_id.clone(), encrypted_bytes.clone());

    sync.upload_batch(
        &UploadGrantRequest {
            workspace_id: "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned(),
            device_id: "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned(),
            objects: vec![UploadGrantObject {
                object_id,
                object_type: "pack".to_owned(),
                encrypted_bytes: encrypted_bytes.len() as u64,
                ciphertext_sha256: "c".repeat(64),
                encrypted_object_sha256: "1".repeat(64),
            }],
        },
        &payloads,
    )
    .expect("multipart upload batch");

    let requests = server.join();
    assert!(requests[0].starts_with("POST /v1/grants/upload"));
    assert!(requests[1].starts_with("PUT /multipart/part/1"));
    assert!(requests[1].ends_with("abcde"));
    assert!(requests[2].starts_with("PUT /multipart/part/2"));
    assert!(requests[2].ends_with("fghij"));
    assert!(requests[3].starts_with("PUT /multipart/part/3"));
    assert!(requests[3].ends_with("k"));
    assert!(requests[4].starts_with("POST /multipart/complete"));
    assert!(requests[4].contains("<PartNumber>1</PartNumber>"));
    assert!(requests[4].contains("<ETag>etag-1</ETag>"));
    assert!(requests[4].contains("<PartNumber>3</PartNumber>"));
    assert!(requests[4].contains("<ETag>etag-3</ETag>"));
    assert!(!requests.join("\n").contains(".env"));
    assert!(!requests.join("\n").contains("DATABASE_URL"));
}

#[test]
fn multipart_upload_aborts_when_a_part_upload_fails() {
    let server = FailingMultipartHarnessServer::start();
    let sync = CloudObjectSync::new(
        ApiClient::new(server.url(), "mock_user_device_token").expect("client"),
        R2ObjectStore::new(),
    );
    let object_id = "obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned();
    let encrypted_bytes = b"abcdefghijk".to_vec();
    let mut payloads = BTreeMap::new();
    payloads.insert(object_id.clone(), encrypted_bytes.clone());

    let error = sync
        .upload_batch(
            &UploadGrantRequest {
                workspace_id: "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned(),
                device_id: "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned(),
                objects: vec![UploadGrantObject {
                    object_id,
                    object_type: "pack".to_owned(),
                    encrypted_bytes: encrypted_bytes.len() as u64,
                    ciphertext_sha256: "c".repeat(64),
                    encrypted_object_sha256: "1".repeat(64),
                }],
            },
            &payloads,
        )
        .expect_err("part upload failure should fail the batch");

    assert!(matches!(
        error,
        CloudSyncError::ObjectStore(cordal_cloud::r2_store::R2StoreError::Http {
            status: 500,
            ..
        })
    ));
    let requests = server.join();
    assert!(requests[0].starts_with("POST /v1/grants/upload"));
    assert!(requests[1].starts_with("PUT /multipart-fail/part/1"));
    assert!(requests[2].starts_with("PUT /multipart-fail/part/2"));
    assert!(requests[3].starts_with("DELETE /multipart-fail/abort"));
    assert!(!requests.join("\n").contains("/multipart-fail/complete"));
    assert!(!requests.join("\n").contains(".env"));
    assert!(!requests.join("\n").contains("DATABASE_URL"));
}

#[test]
fn upload_batch_fails_if_grant_response_has_no_matching_payload() {
    let server = HarnessServer::start(1);
    let sync = CloudObjectSync::new(
        ApiClient::new(server.url(), "mock_user_device_token").expect("client"),
        R2ObjectStore::new(),
    );

    let error = sync
        .upload_batch(
            &UploadGrantRequest {
                workspace_id: "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned(),
                device_id: "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned(),
                objects: vec![UploadGrantObject {
                    object_id: "obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned(),
                    object_type: "pack".to_owned(),
                    encrypted_bytes: 24,
                    ciphertext_sha256: "d".repeat(64),
                    encrypted_object_sha256: "2".repeat(64),
                }],
            },
            &BTreeMap::new(),
        )
        .expect_err("missing payload");

    assert_eq!(
        error,
        CloudSyncError::MissingPayload {
            object_id: "obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned(),
        }
    );
    let _ = server.join();
}

#[test]
fn upload_batch_retries_transient_failures_and_clears_persisted_retry_state() {
    let server = FlakyUploadGrantServer::start();
    let sync = CloudObjectSync::new(
        ApiClient::new(server.url(), "mock_user_device_token").expect("client"),
        R2ObjectStore::new(),
    );
    let retry_state = RecordingRetryState::default();
    let object_id = "obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned();
    let encrypted_bytes = b"encrypted object bytes only".to_vec();
    let mut payloads = BTreeMap::new();
    payloads.insert(object_id.clone(), encrypted_bytes.clone());

    let grant = sync
        .upload_batch_with_retry_state(
            &UploadGrantRequest {
                workspace_id: "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned(),
                device_id: "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned(),
                objects: vec![UploadGrantObject {
                    object_id,
                    object_type: "pack".to_owned(),
                    encrypted_bytes: encrypted_bytes.len() as u64,
                    ciphertext_sha256: "e".repeat(64),
                    encrypted_object_sha256: "3".repeat(64),
                }],
            },
            &payloads,
            &retry_state,
            &RetryPolicy::new(1, 8_000, 0),
            2,
        )
        .expect("retry succeeds");

    assert_eq!(grant.upload_batch_id, "upl_retry_success");
    assert_eq!(
        retry_state.recorded(),
        vec![RecordedRetry {
            operation_key:
                "upload:wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N:dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N:obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
                    .to_owned(),
            attempts: 1,
            next_attempt_after_ms: 1,
            last_error: "server_error".to_owned(),
        }]
    );
    assert_eq!(
        retry_state.cleared(),
        vec![
            "upload:wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N:dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N:obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
                .to_owned()
        ]
    );
    let requests = server.join();
    assert_eq!(
        requests
            .iter()
            .filter(|request| request.starts_with("POST /v1/grants/upload"))
            .count(),
        2
    );
    assert!(
        requests
            .iter()
            .any(|request| request.starts_with("PUT /r2/obj_"))
    );
    assert!(!requests.join("\n").contains(".env"));
    assert!(!requests.join("\n").contains("DATABASE_URL"));
}

#[test]
fn upload_batch_waits_for_policy_delay_before_retrying_transient_failures() {
    let server = FlakyUploadGrantServer::start();
    let sync = CloudObjectSync::new(
        ApiClient::new(server.url(), "mock_user_device_token").expect("client"),
        R2ObjectStore::new(),
    );
    let retry_state = RecordingRetryState::default();
    let object_id = "obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned();
    let mut payloads = BTreeMap::new();
    payloads.insert(object_id.clone(), b"encrypted object bytes only".to_vec());

    let started = Instant::now();
    sync.upload_batch_with_retry_state(
        &UploadGrantRequest {
            workspace_id: "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned(),
            device_id: "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned(),
            objects: vec![UploadGrantObject {
                object_id,
                object_type: "pack".to_owned(),
                encrypted_bytes: 27,
                ciphertext_sha256: "f".repeat(64),
                encrypted_object_sha256: "4".repeat(64),
            }],
        },
        &payloads,
        &retry_state,
        &RetryPolicy::new(25, 25, 0),
        2,
    )
    .expect("retry succeeds after delay");

    assert!(
        started.elapsed() >= Duration::from_millis(20),
        "retry loop ignored configured backoff delay"
    );
    let _ = server.join();
}

#[test]
fn upload_batch_persists_latest_sqlite_retry_state_when_retries_are_exhausted() {
    let server = FailingUploadGrantServer::start(2);
    let sync = CloudObjectSync::new(
        ApiClient::new(server.url(), "mock_user_device_token").expect("client"),
        R2ObjectStore::new(),
    );
    let temp = tempdir().expect("temp dir");
    let db_path = Utf8PathBuf::from_path_buf(temp.path().join("cordal.sqlite3")).expect("utf8 db");
    let retry_db = JournalDb::open(&db_path).expect("retry db opens");
    let object_id = "obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned();
    let mut payloads = BTreeMap::new();
    payloads.insert(object_id.clone(), b"encrypted object bytes only".to_vec());

    let error = sync
        .upload_batch_with_retry_state(
            &UploadGrantRequest {
                workspace_id: "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned(),
                device_id: "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned(),
                objects: vec![UploadGrantObject {
                    object_id,
                    object_type: "pack".to_owned(),
                    encrypted_bytes: 27,
                    ciphertext_sha256: "f".repeat(64),
                    encrypted_object_sha256: "4".repeat(64),
                }],
            },
            &payloads,
            &retry_db,
            &RetryPolicy::new(1, 8_000, 0),
            2,
        )
        .expect_err("retries exhausted");
    assert!(matches!(error, CloudSyncError::Api(_)));

    let operation_key = "upload:wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N:dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N:obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N";
    let retry = retry_db
        .retry_state(operation_key)
        .expect("retry state query")
        .expect("retry state persisted");
    assert_eq!(retry.attempts, 2);
    assert_eq!(retry.next_attempt_after_ms, 2);
    assert_eq!(retry.last_error, "server_error");

    let requests = server.join();
    assert_eq!(
        requests
            .iter()
            .filter(|request| request.starts_with("POST /v1/grants/upload"))
            .count(),
        2
    );
    assert!(!requests.join("\n").contains(".env"));
    assert!(!requests.join("\n").contains("DATABASE_URL"));
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct RecordedRetry {
    operation_key: String,
    attempts: u32,
    next_attempt_after_ms: u64,
    last_error: String,
}

#[derive(Default)]
struct RecordingRetryState {
    recorded: Mutex<Vec<RecordedRetry>>,
    cleared: Mutex<Vec<String>>,
}

impl RecordingRetryState {
    fn recorded(&self) -> Vec<RecordedRetry> {
        self.recorded.lock().expect("recorded").clone()
    }

    fn cleared(&self) -> Vec<String> {
        self.cleared.lock().expect("cleared").clone()
    }
}

impl RetryStateStore for RecordingRetryState {
    type Error = std::convert::Infallible;

    fn record_retry_failure(
        &self,
        operation_key: &str,
        attempts: u32,
        next_attempt_after_ms: u64,
        last_error: &str,
    ) -> Result<(), Self::Error> {
        self.recorded.lock().expect("recorded").push(RecordedRetry {
            operation_key: operation_key.to_owned(),
            attempts,
            next_attempt_after_ms,
            last_error: last_error.to_owned(),
        });
        Ok(())
    }

    fn clear_retry_state(&self, operation_key: &str) -> Result<(), Self::Error> {
        self.cleared
            .lock()
            .expect("cleared")
            .push(operation_key.to_owned());
        Ok(())
    }
}

struct FlakyUploadGrantServer {
    url: String,
    join: thread::JoinHandle<Vec<String>>,
}

impl FlakyUploadGrantServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind flaky harness server");
        let url = format!("http://{}", listener.local_addr().expect("local addr"));
        let base_url = url.clone();
        let join = thread::spawn(move || {
            let mut requests = Vec::new();
            for index in 0..3 {
                let (mut stream, _) = listener.accept().expect("accept");
                let request = read_request(&mut stream);
                let (method, path) = request_line(&request);
                requests.push(request);
                match (index, method.as_str(), path.as_str()) {
                    (0, "POST", "/v1/grants/upload") => {
                        write_response(
                            &mut stream,
                            500,
                            "application/json",
                            br#"{"error":{"code":"server_error","message":"try again"}}"#,
                        );
                    }
                    (1, "POST", "/v1/grants/upload") => {
                        write_json(
                            &mut stream,
                            &format!(
                                r#"{{"uploadBatchId":"upl_retry_success","expiresAt":"2026-06-19T21:00:00Z","objects":[{{"objectId":"obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N","putUrl":"{base_url}/r2/obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N","requiredHeaders":{{"content-type":"application/octet-stream"}}}}]}}"#
                            ),
                        );
                    }
                    (2, "PUT", path) if path.starts_with("/r2/") => write_empty(&mut stream, 200),
                    _ => write_empty(&mut stream, 404),
                }
            }
            requests
        });

        Self { url, join }
    }

    fn url(&self) -> &str {
        &self.url
    }

    fn join(self) -> Vec<String> {
        self.join.join().expect("flaky harness joined")
    }
}

struct FailingUploadGrantServer {
    url: String,
    join: thread::JoinHandle<Vec<String>>,
}

impl FailingUploadGrantServer {
    fn start(expected_requests: usize) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind failing harness server");
        let url = format!("http://{}", listener.local_addr().expect("local addr"));
        let join = thread::spawn(move || {
            let mut requests = Vec::new();
            for _ in 0..expected_requests {
                let (mut stream, _) = listener.accept().expect("accept");
                let request = read_request(&mut stream);
                requests.push(request);
                write_response(
                    &mut stream,
                    500,
                    "application/json",
                    br#"{"error":{"code":"server_error","message":"try again"}}"#,
                );
            }
            requests
        });

        Self { url, join }
    }

    fn url(&self) -> &str {
        &self.url
    }

    fn join(self) -> Vec<String> {
        self.join.join().expect("failing harness joined")
    }
}

struct HarnessServer {
    url: String,
    join: thread::JoinHandle<Vec<String>>,
}

struct MultipartHarnessServer {
    url: String,
    join: thread::JoinHandle<Vec<String>>,
}

struct FailingMultipartHarnessServer {
    url: String,
    join: thread::JoinHandle<Vec<String>>,
}

impl FailingMultipartHarnessServer {
    fn start() -> Self {
        let listener =
            TcpListener::bind("127.0.0.1:0").expect("bind failing multipart harness server");
        let url = format!("http://{}", listener.local_addr().expect("local addr"));
        let base_url = url.clone();
        let join = thread::spawn(move || {
            let mut requests = Vec::new();
            for _ in 0..4 {
                let (mut stream, _) = listener.accept().expect("accept");
                let request = read_request(&mut stream);
                let (method, path) = request_line(&request);
                requests.push(request);
                match (method.as_str(), path.as_str()) {
                    ("POST", "/v1/grants/upload") => {
                        write_json(
                            &mut stream,
                            &format!(
                                r#"{{"uploadBatchId":"upl_multipart_fail_harness","expiresAt":"2026-06-19T21:00:00Z","objects":[{{"objectId":"obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N","uploadMode":"multipart","multipart":{{"uploadId":"r2_multipart_fail_harness","partSizeBytes":5,"parts":[{{"partNumber":1,"putUrl":"{base_url}/multipart-fail/part/1","requiredHeaders":{{"content-type":"application/octet-stream"}}}},{{"partNumber":2,"putUrl":"{base_url}/multipart-fail/part/2","requiredHeaders":{{"content-type":"application/octet-stream"}}}},{{"partNumber":3,"putUrl":"{base_url}/multipart-fail/part/3","requiredHeaders":{{"content-type":"application/octet-stream"}}}}],"completeUrl":"{base_url}/multipart-fail/complete","abortUrl":"{base_url}/multipart-fail/abort"}}}}]}}"#
                            ),
                        );
                    }
                    ("PUT", "/multipart-fail/part/1") => {
                        write_bytes_with_headers(&mut stream, 200, b"", &[("etag", "etag-1")])
                    }
                    ("PUT", "/multipart-fail/part/2") => {
                        write_response(&mut stream, 500, "text/plain", b"part upload failed");
                    }
                    ("DELETE", "/multipart-fail/abort") => write_empty(&mut stream, 200),
                    _ => write_empty(&mut stream, 404),
                }
            }
            requests
        });

        Self { url, join }
    }

    fn url(&self) -> &str {
        &self.url
    }

    fn join(self) -> Vec<String> {
        self.join.join().expect("failing multipart harness joined")
    }
}

impl MultipartHarnessServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind multipart harness server");
        let url = format!("http://{}", listener.local_addr().expect("local addr"));
        let base_url = url.clone();
        let join = thread::spawn(move || {
            let mut requests = Vec::new();
            for _ in 0..5 {
                let (mut stream, _) = listener.accept().expect("accept");
                let request = read_request(&mut stream);
                let (method, path) = request_line(&request);
                requests.push(request);
                match (method.as_str(), path.as_str()) {
                    ("POST", "/v1/grants/upload") => {
                        write_json(
                            &mut stream,
                            &format!(
                                r#"{{"uploadBatchId":"upl_multipart_harness","expiresAt":"2026-06-19T21:00:00Z","objects":[{{"objectId":"obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N","uploadMode":"multipart","multipart":{{"uploadId":"r2_multipart_harness","partSizeBytes":5,"parts":[{{"partNumber":1,"putUrl":"{base_url}/multipart/part/1","requiredHeaders":{{"content-type":"application/octet-stream"}}}},{{"partNumber":2,"putUrl":"{base_url}/multipart/part/2","requiredHeaders":{{"content-type":"application/octet-stream"}}}},{{"partNumber":3,"putUrl":"{base_url}/multipart/part/3","requiredHeaders":{{"content-type":"application/octet-stream"}}}}],"completeUrl":"{base_url}/multipart/complete","abortUrl":"{base_url}/multipart/abort"}}}}]}}"#
                            ),
                        );
                    }
                    ("PUT", "/multipart/part/1") => {
                        write_bytes_with_headers(&mut stream, 200, b"", &[("etag", "etag-1")])
                    }
                    ("PUT", "/multipart/part/2") => {
                        write_bytes_with_headers(&mut stream, 200, b"", &[("etag", "etag-2")])
                    }
                    ("PUT", "/multipart/part/3") => {
                        write_bytes_with_headers(&mut stream, 200, b"", &[("etag", "etag-3")])
                    }
                    ("POST", "/multipart/complete") => write_empty(&mut stream, 200),
                    ("DELETE", "/multipart/abort") => write_empty(&mut stream, 200),
                    _ => write_empty(&mut stream, 404),
                }
            }
            requests
        });

        Self { url, join }
    }

    fn url(&self) -> &str {
        &self.url
    }

    fn join(self) -> Vec<String> {
        self.join.join().expect("multipart harness joined")
    }
}

impl HarnessServer {
    fn start(expected_requests: usize) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind harness server");
        let url = format!("http://{}", listener.local_addr().expect("local addr"));
        let base_url = url.clone();
        let objects = Arc::new(Mutex::new(BTreeMap::<String, Vec<u8>>::new()));
        let requests = Arc::new(Mutex::new(VecDeque::new()));
        let join = {
            let objects = Arc::clone(&objects);
            let requests = Arc::clone(&requests);
            thread::spawn(move || {
                for _ in 0..expected_requests {
                    let (mut stream, _) = listener.accept().expect("accept");
                    let request = read_request(&mut stream);
                    let (method, path) = request_line(&request);
                    requests
                        .lock()
                        .expect("requests")
                        .push_back(request.clone());

                    match (method.as_str(), path.as_str()) {
                        ("POST", "/v1/grants/upload") => {
                            write_json(
                                &mut stream,
                                &format!(
                                    r#"{{"uploadBatchId":"upl_local_harness","expiresAt":"2026-06-19T21:00:00Z","objects":[{{"objectId":"obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N","putUrl":"{base_url}/r2/obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N","requiredHeaders":{{"content-type":"application/octet-stream"}}}}]}}"#
                                ),
                            );
                        }
                        ("POST", "/v1/grants/download") => {
                            write_json(
                                &mut stream,
                                &format!(
                                    r#"{{"downloadBatchId":"dwl_local_harness","expiresAt":"2026-06-19T21:10:00Z","objects":[{{"objectId":"obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N","getUrl":"{base_url}/r2/obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"}}]}}"#
                                ),
                            );
                        }
                        ("PUT", path) if path.starts_with("/r2/") => {
                            let object_id = path.trim_start_matches("/r2/").to_owned();
                            let body = request_body(&request);
                            objects.lock().expect("objects").insert(object_id, body);
                            write_empty(&mut stream, 200);
                        }
                        ("GET", path) if path.starts_with("/r2/") => {
                            let object_id = path.trim_start_matches("/r2/");
                            let body = objects
                                .lock()
                                .expect("objects")
                                .get(object_id)
                                .cloned()
                                .unwrap_or_default();
                            write_bytes(&mut stream, 200, &body);
                        }
                        _ => write_empty(&mut stream, 404),
                    }
                }

                requests.lock().expect("requests").drain(..).collect()
            })
        };

        Self { url, join }
    }

    fn url(&self) -> &str {
        &self.url
    }

    fn join(self) -> Vec<String> {
        self.join.join().expect("harness joined")
    }
}

fn read_request(stream: &mut impl Read) -> String {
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
    String::from_utf8_lossy(&request).to_string()
}

fn request_line(request: &str) -> (String, String) {
    let mut parts = request
        .lines()
        .next()
        .unwrap_or_default()
        .split_whitespace();
    (
        parts.next().unwrap_or_default().to_owned(),
        parts.next().unwrap_or_default().to_owned(),
    )
}

fn request_body(request: &str) -> Vec<u8> {
    request
        .split_once("\r\n\r\n")
        .map(|(_, body)| body.as_bytes().to_vec())
        .unwrap_or_default()
}

fn write_json(stream: &mut impl Write, body: &str) {
    write_response(stream, 200, "application/json", body.as_bytes());
}

fn write_empty(stream: &mut impl Write, status: u16) {
    write_response(stream, status, "text/plain", b"");
}

fn write_bytes(stream: &mut impl Write, status: u16, body: &[u8]) {
    write_response(stream, status, "application/octet-stream", body);
}

fn write_bytes_with_headers(
    stream: &mut impl Write,
    status: u16,
    body: &[u8],
    headers: &[(&str, &str)],
) {
    let reason = if status == 200 { "OK" } else { "Error" };
    let mut header = format!(
        "HTTP/1.1 {status} {reason}\r\ncontent-type: application/octet-stream\r\ncontent-length: {}\r\nconnection: close\r\n",
        body.len()
    );
    for (name, value) in headers {
        header.push_str(name);
        header.push_str(": ");
        header.push_str(value);
        header.push_str("\r\n");
    }
    header.push_str("\r\n");
    stream.write_all(header.as_bytes()).expect("write header");
    stream.write_all(body).expect("write body");
}

fn write_response(stream: &mut impl Write, status: u16, content_type: &str, body: &[u8]) {
    let reason = if status == 200 { "OK" } else { "Error" };
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes()).expect("write header");
    stream.write_all(body).expect("write body");
}

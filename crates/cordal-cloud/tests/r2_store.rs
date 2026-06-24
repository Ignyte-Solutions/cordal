use cordal_cloud::{
    api_client::{DownloadGrantObjectResponse, UploadGrantObjectResponse, UploadMode},
    r2_store::{R2ObjectStore, R2StoreError},
};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::TcpListener,
    thread,
};

#[test]
fn put_uploads_encrypted_bytes_to_granted_url_with_required_headers() {
    let server = TestServer::responding_with(200, "");
    let store = R2ObjectStore::new();
    let mut required_headers = BTreeMap::new();
    required_headers.insert(
        "content-type".to_owned(),
        "application/octet-stream".to_owned(),
    );
    required_headers.insert(
        "x-cordal-upload-batch".to_owned(),
        "upl_test_batch".to_owned(),
    );
    required_headers.insert("if-none-match".to_owned(), "*".to_owned());

    store
        .put_object(
            &UploadGrantObjectResponse {
                object_id: "obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned(),
                upload_mode: UploadMode::Single,
                put_url: Some(server.url()),
                required_headers,
                multipart: None,
            },
            b"encrypted-pack-bytes",
        )
        .expect("put object");

    let request = server.request();
    assert!(request.contains("PUT /object HTTP/1.1"));
    assert!(request.contains("content-type: application/octet-stream"));
    assert!(request.contains("if-none-match: *"));
    assert!(request.contains("x-cordal-upload-batch: upl_test_batch"));
    assert!(request.ends_with("encrypted-pack-bytes"));
    assert!(!request.contains(".env"));
}

#[test]
fn get_downloads_encrypted_bytes_from_granted_url() {
    let server = TestServer::responding_with(200, "encrypted-manifest-bytes");
    let store = R2ObjectStore::new();

    let bytes = store
        .get_object(&DownloadGrantObjectResponse {
            object_id: "obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned(),
            get_url: server.url(),
        })
        .expect("get object");

    assert_eq!(bytes, b"encrypted-manifest-bytes");
    let request = server.request();
    assert!(request.contains("GET /object HTTP/1.1"));
    assert!(!request.contains(".env"));
}

#[test]
fn non_success_status_fails_closed() {
    let server = TestServer::responding_with(403, "denied");
    let store = R2ObjectStore::new();

    let error = store
        .get_object(&DownloadGrantObjectResponse {
            object_id: "obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned(),
            get_url: server.url(),
        })
        .expect_err("forbidden response");

    assert_eq!(
        error,
        R2StoreError::Http {
            status: 403,
            body: "denied".to_owned(),
        }
    );
}

struct TestServer {
    url: String,
    join: thread::JoinHandle<String>,
}

impl TestServer {
    fn responding_with(status: u16, body: &'static str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test server");
        let url = format!(
            "http://{}/object",
            listener.local_addr().expect("local addr")
        );
        let join = thread::spawn(move || {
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
                "HTTP/1.1 {status} {reason}\r\ncontent-type: application/octet-stream\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            stream
                .write_all(response.as_bytes())
                .expect("write response");
            String::from_utf8_lossy(&request).to_string()
        });
        Self { url, join }
    }

    fn url(&self) -> String {
        self.url.clone()
    }

    fn request(self) -> String {
        self.join.join().expect("server joined")
    }
}

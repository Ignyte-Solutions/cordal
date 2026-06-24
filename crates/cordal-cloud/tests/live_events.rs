#![allow(clippy::result_large_err)]

use cordal_cloud::api_client::{ApiClient, WorkspaceEventReceiveSource, WorkspaceEventsMode};
use std::{
    io::{Read, Write},
    net::TcpListener,
    sync::{Arc, Mutex},
    thread,
};
use tungstenite::{
    Message, accept_hdr,
    handshake::server::{Request, Response},
};

#[test]
fn live_event_stream_receives_opaque_manifest_event_over_websocket() {
    let server = LiveEventServer::start(
        r#"{"type":"manifest_available","workspaceId":"wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N","manifestId":"man_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N","generation":1,"authorDeviceId":"dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"}"#,
    );
    let client = ApiClient::new(server.url(), "device-session-token").expect("client");

    let mut stream = client
        .connect_live_events(
            "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
            "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
        )
        .expect("live websocket connects");
    let event = stream.next_event().expect("next live event");

    assert_eq!(event["type"], "manifest_available");
    assert_eq!(event["generation"], 1);
    let request = server.join();
    assert!(
        request.contains(
            "GET /v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/events/live?deviceId=dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N HTTP/1.1"
        ),
        "{request}",
    );
    assert!(request.contains("authorization: Bearer device-session-token"));
    assert!(!request.contains(".env"));
    assert!(!request.contains("DATABASE_URL"));
    assert!(!request.contains("workspacePath"));
}

#[test]
fn workspace_event_receive_falls_back_to_polling_when_websocket_fails() {
    let server = LiveThenPollingServer::start();
    let client = ApiClient::new(server.url(), "device-session-token").expect("client");

    let received = client
        .receive_next_workspace_event(
            "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
            "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
            Some("cur_00000000000000000000000000"),
            WorkspaceEventsMode::PreferLive,
        )
        .expect("event received through fallback");

    assert_eq!(
        received.source,
        WorkspaceEventReceiveSource::PollingFallback
    );
    assert_eq!(
        received.cursor.as_deref(),
        Some("cur_00000000000000000000000001")
    );
    assert_eq!(received.event.expect("event")["type"], "manifest_available");
    let requests = server.join();
    assert!(
        requests[0].contains(
            "GET /v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/events/live?deviceId=dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N HTTP/1.1"
        ),
        "{}",
        requests[0],
    );
    assert!(
        requests[1].contains(
            "GET /v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/events?deviceId=dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N&cursor=cur_00000000000000000000000000 HTTP/1.1"
        ),
        "{}",
        requests[1],
    );
    assert!(
        requests
            .join("\n")
            .contains("authorization: Bearer device-session-token")
    );
    assert!(!requests.join("\n").contains(".env"));
    assert!(!requests.join("\n").contains("DATABASE_URL"));
}

struct LiveEventServer {
    url: String,
    request: Arc<Mutex<String>>,
    join: thread::JoinHandle<()>,
}

struct LiveThenPollingServer {
    url: String,
    join: thread::JoinHandle<Vec<String>>,
}

impl LiveThenPollingServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind fallback server");
        let url = format!("http://{}", listener.local_addr().expect("local addr"));
        let join = thread::spawn(move || {
            let mut requests = Vec::new();
            for index in 0..2 {
                let (mut stream, _) = listener.accept().expect("accept request");
                let request = read_request(&mut stream);
                requests.push(request.clone());
                if index == 0 {
                    write_response(&mut stream, 503, "websocket unavailable");
                } else {
                    write_response(
                        &mut stream,
                        200,
                        r#"{"cursor":"cur_00000000000000000000000001","events":[{"type":"manifest_available","workspaceId":"wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N","manifestId":"man_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N","generation":1,"authorDeviceId":"dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"}]}"#,
                    );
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
        self.join.join().expect("fallback server joined")
    }
}

fn read_request(stream: &mut impl Read) -> String {
    let mut request = Vec::new();
    let mut buffer = [0_u8; 1024];
    loop {
        let read = stream.read(&mut buffer).expect("read request");
        if read == 0 {
            break;
        }
        request.extend_from_slice(&buffer[..read]);
        if request.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
    }
    String::from_utf8_lossy(&request).to_string()
}

fn write_response(stream: &mut impl Write, status: u16, body: &str) {
    let reason = if status == 200 { "OK" } else { "Unavailable" };
    write!(
        stream,
        "HTTP/1.1 {status} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    )
    .expect("write response");
}

impl LiveEventServer {
    fn start(event_json: &'static str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind live event server");
        let url = format!("http://{}", listener.local_addr().expect("local addr"));
        let request = Arc::new(Mutex::new(String::new()));
        let request_for_thread = Arc::clone(&request);
        let join = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept websocket client");
            let callback = |request: &Request, response: Response| {
                let mut raw = format!(
                    "GET {} HTTP/1.1\r\n",
                    request
                        .uri()
                        .path_and_query()
                        .map(|path| path.as_str())
                        .unwrap_or("/")
                );
                for (name, value) in request.headers() {
                    raw.push_str(name.as_str());
                    raw.push_str(": ");
                    raw.push_str(value.to_str().unwrap_or("<non-utf8>"));
                    raw.push_str("\r\n");
                }
                *request_for_thread.lock().expect("request lock") = raw;
                Ok(response)
            };
            let mut websocket = accept_hdr(stream, callback).expect("websocket handshake");
            websocket
                .send(Message::Text(event_json.into()))
                .expect("send live event");
            let _ = websocket.close(None);
        });

        Self { url, request, join }
    }

    fn url(&self) -> &str {
        &self.url
    }

    fn join(self) -> String {
        self.join.join().expect("server joined");
        self.request.lock().expect("request lock").clone()
    }
}

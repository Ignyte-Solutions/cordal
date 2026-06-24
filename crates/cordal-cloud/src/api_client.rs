use std::{collections::BTreeMap, net::TcpStream, time::Duration};

use crate::retry::RetryPolicy;
use reqwest::{StatusCode, Url, blocking::Client};
use serde::{Deserialize, Serialize};
use tungstenite::{
    Message, WebSocket, client::IntoClientRequest, connect, http::HeaderValue,
    stream::MaybeTlsStream,
};

#[derive(Debug, Clone)]
pub struct ApiClient {
    base_url: Url,
    bearer_token: String,
    http: Client,
    retry_config: Option<TransientRetryConfig>,
}

#[derive(Debug, Clone, Copy)]
struct TransientRetryConfig {
    policy: RetryPolicy,
    max_attempts: u32,
}

impl ApiClient {
    pub fn new(
        base_url: impl AsRef<str>,
        bearer_token: impl Into<String>,
    ) -> Result<Self, ApiClientError> {
        let mut normalized = base_url.as_ref().trim().to_owned();
        while normalized.ends_with('/') {
            normalized.pop();
        }

        Ok(Self {
            base_url: Url::parse(&normalized).map_err(|source| ApiClientError::InvalidBaseUrl {
                error: source.to_string(),
            })?,
            bearer_token: bearer_token.into(),
            http: Client::new(),
            retry_config: None,
        })
    }

    pub fn with_transient_retries(mut self, retry_policy: RetryPolicy, max_attempts: u32) -> Self {
        self.retry_config = Some(TransientRetryConfig {
            policy: retry_policy,
            max_attempts: max_attempts.max(1),
        });
        self
    }

    pub fn request_upload_grant(
        &self,
        request: &UploadGrantRequest,
    ) -> Result<UploadGrantResponse, ApiClientError> {
        self.post_json("/v1/grants/upload", request)
    }

    pub fn request_download_grant(
        &self,
        request: &DownloadGrantRequest,
    ) -> Result<DownloadGrantResponse, ApiClientError> {
        self.post_json("/v1/grants/download", request)
    }

    pub fn create_workspace(
        &self,
        request: &CreateWorkspaceRequest,
    ) -> Result<CreateWorkspaceResponse, ApiClientError> {
        self.post_json("/v1/workspaces", request)
    }

    pub fn delete_workspace(
        &self,
        workspace_id: &str,
    ) -> Result<DeleteWorkspaceResponse, ApiClientError> {
        self.delete_json(&format!("/v1/workspaces/{workspace_id}"))
    }

    pub fn create_device(
        &self,
        workspace_id: &str,
        request: &CreateDeviceRequest,
    ) -> Result<CreateDeviceResponse, ApiClientError> {
        self.post_json(&format!("/v1/workspaces/{workspace_id}/devices"), request)
    }

    pub fn list_devices(&self, workspace_id: &str) -> Result<ListDevicesResponse, ApiClientError> {
        self.get_json(&format!("/v1/workspaces/{workspace_id}/devices"))
    }

    pub fn revoke_device(
        &self,
        workspace_id: &str,
        device_id: &str,
    ) -> Result<CreateDeviceResponse, ApiClientError> {
        self.post_json(
            &format!("/v1/workspaces/{workspace_id}/devices/{device_id}/revoke"),
            &serde_json::json!({}),
        )
    }

    pub fn create_invite(
        &self,
        workspace_id: &str,
        request: &CreateInviteRequest,
    ) -> Result<CreateInviteResponse, ApiClientError> {
        self.post_json(&format!("/v1/workspaces/{workspace_id}/invites"), request)
    }

    pub fn join_workspace(
        &self,
        request: &JoinWorkspaceRequest,
    ) -> Result<JoinWorkspaceResponse, ApiClientError> {
        self.post_public_json("/v1/join", request)
    }

    pub fn store_key_envelope(
        &self,
        workspace_id: &str,
        request: &StoreKeyEnvelopeRequest,
    ) -> Result<StoreKeyEnvelopeResponse, ApiClientError> {
        self.post_json(
            &format!("/v1/workspaces/{workspace_id}/key-envelopes"),
            request,
        )
    }

    pub fn store_recovery_envelope(
        &self,
        workspace_id: &str,
        request: &StoreRecoveryEnvelopeRequest,
    ) -> Result<RecoveryEnvelopeResponse, ApiClientError> {
        self.put_json(
            &format!("/v1/workspaces/{workspace_id}/recovery-envelope"),
            request,
        )
    }

    pub fn get_recovery_envelope(
        &self,
        workspace_id: &str,
    ) -> Result<RecoveryEnvelopeResponse, ApiClientError> {
        self.get_json(&format!("/v1/workspaces/{workspace_id}/recovery-envelope"))
    }

    pub fn list_key_envelopes(
        &self,
        workspace_id: &str,
        device_id: &str,
        scope_id: &str,
    ) -> Result<ListKeyEnvelopesResponse, ApiClientError> {
        let mut url = self.endpoint(&format!(
            "/v1/workspaces/{workspace_id}/devices/{device_id}/key-envelopes"
        ))?;
        url.query_pairs_mut().append_pair("scopeId", scope_id);
        self.get_url_json(url)
    }

    pub fn commit_manifest(
        &self,
        workspace_id: &str,
        request: &ManifestCommitRequest,
    ) -> Result<ManifestCommitResponse, ApiClientError> {
        self.post_json(
            &format!("/v1/workspaces/{workspace_id}/manifests/commit"),
            request,
        )
    }

    pub fn get_manifest(
        &self,
        workspace_id: &str,
        manifest_id: &str,
    ) -> Result<ManifestLookupResponse, ApiClientError> {
        self.get_json(&format!(
            "/v1/workspaces/{workspace_id}/manifests/{manifest_id}"
        ))
    }

    pub fn poll_events(
        &self,
        workspace_id: &str,
        device_id: &str,
        cursor: Option<&str>,
    ) -> Result<PollEventsResponse, ApiClientError> {
        let url = self.poll_events_url(workspace_id, device_id, cursor)?;
        self.get_url_json(url)
    }

    pub fn poll_events_url(
        &self,
        workspace_id: &str,
        device_id: &str,
        cursor: Option<&str>,
    ) -> Result<Url, ApiClientError> {
        let mut url = self.endpoint(&format!("/v1/workspaces/{workspace_id}/events"))?;
        url.query_pairs_mut().append_pair("deviceId", device_id);
        if let Some(cursor) = cursor {
            url.query_pairs_mut().append_pair("cursor", cursor);
        }
        Ok(url)
    }

    pub fn live_events_url(
        &self,
        workspace_id: &str,
        device_id: &str,
    ) -> Result<Url, ApiClientError> {
        let mut url = self.endpoint(&format!("/v1/workspaces/{workspace_id}/events/live"))?;
        let live_scheme = match url.scheme() {
            "http" => "ws",
            "https" => "wss",
            scheme => {
                return Err(ApiClientError::InvalidEndpoint {
                    error: format!("unsupported live events scheme: {scheme}"),
                });
            }
        };
        url.set_scheme(live_scheme)
            .map_err(|_| ApiClientError::InvalidEndpoint {
                error: format!("failed to set live events scheme: {live_scheme}"),
            })?;
        url.query_pairs_mut().append_pair("deviceId", device_id);
        Ok(url)
    }

    pub fn workspace_events_plan(
        &self,
        workspace_id: &str,
        device_id: &str,
        cursor: Option<&str>,
        mode: WorkspaceEventsMode,
    ) -> Result<WorkspaceEventsPlan, ApiClientError> {
        match mode {
            WorkspaceEventsMode::PreferLive => Ok(WorkspaceEventsPlan::LiveWebSocket {
                url: self.live_events_url(workspace_id, device_id)?.to_string(),
            }),
            WorkspaceEventsMode::PollingOnly => Ok(WorkspaceEventsPlan::Polling {
                url: self
                    .poll_events_url(workspace_id, device_id, cursor)?
                    .to_string(),
            }),
        }
    }

    pub fn connect_live_events(
        &self,
        workspace_id: &str,
        device_id: &str,
    ) -> Result<LiveEventStream, ApiClientError> {
        let url = self.live_events_url(workspace_id, device_id)?;
        let mut request =
            url.as_str()
                .into_client_request()
                .map_err(|source| ApiClientError::WebSocket {
                    error: source.to_string(),
                })?;
        let authorization = HeaderValue::from_str(&format!("Bearer {}", self.bearer_token))
            .map_err(|source| ApiClientError::WebSocket {
                error: source.to_string(),
            })?;
        request.headers_mut().insert("authorization", authorization);

        let (socket, _) = connect(request).map_err(|source| ApiClientError::WebSocket {
            error: source.to_string(),
        })?;
        Ok(LiveEventStream { socket })
    }

    pub fn receive_next_workspace_event(
        &self,
        workspace_id: &str,
        device_id: &str,
        cursor: Option<&str>,
        mode: WorkspaceEventsMode,
    ) -> Result<WorkspaceEventReceive, ApiClientError> {
        match mode {
            WorkspaceEventsMode::PreferLive => match self
                .connect_live_events(workspace_id, device_id)
                .and_then(|mut stream| stream.next_event())
            {
                Ok(event) => Ok(WorkspaceEventReceive {
                    source: WorkspaceEventReceiveSource::LiveWebSocket,
                    cursor: None,
                    event: Some(event),
                }),
                Err(_) => self.receive_polling_event(
                    workspace_id,
                    device_id,
                    cursor,
                    WorkspaceEventReceiveSource::PollingFallback,
                ),
            },
            WorkspaceEventsMode::PollingOnly => self.receive_polling_event(
                workspace_id,
                device_id,
                cursor,
                WorkspaceEventReceiveSource::PollingOnly,
            ),
        }
    }

    fn receive_polling_event(
        &self,
        workspace_id: &str,
        device_id: &str,
        cursor: Option<&str>,
        source: WorkspaceEventReceiveSource,
    ) -> Result<WorkspaceEventReceive, ApiClientError> {
        let response = self.poll_events(workspace_id, device_id, cursor)?;
        Ok(WorkspaceEventReceive {
            source,
            cursor: Some(response.cursor),
            event: response.events.into_iter().next(),
        })
    }

    fn post_json<TRequest: Serialize, TResponse: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
        request: &TRequest,
    ) -> Result<TResponse, ApiClientError> {
        self.run_with_transient_retries(&format!("POST {path}"), || {
            let url = self.endpoint(path)?;
            let response = self
                .http
                .post(url)
                .bearer_auth(&self.bearer_token)
                .json(request)
                .send()
                .map_err(|source| ApiClientError::Transport {
                    error: source.to_string(),
                })?;

            parse_response(response)
        })
    }

    fn put_json<TRequest: Serialize, TResponse: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
        request: &TRequest,
    ) -> Result<TResponse, ApiClientError> {
        self.run_with_transient_retries(&format!("PUT {path}"), || {
            let url = self.endpoint(path)?;
            let response = self
                .http
                .put(url)
                .bearer_auth(&self.bearer_token)
                .json(request)
                .send()
                .map_err(|source| ApiClientError::Transport {
                    error: source.to_string(),
                })?;

            parse_response(response)
        })
    }

    fn get_json<TResponse: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
    ) -> Result<TResponse, ApiClientError> {
        self.run_with_transient_retries(&format!("GET {path}"), || {
            let url = self.endpoint(path)?;
            let response = self
                .http
                .get(url)
                .bearer_auth(&self.bearer_token)
                .send()
                .map_err(|source| ApiClientError::Transport {
                    error: source.to_string(),
                })?;

            parse_response(response)
        })
    }

    fn get_url_json<TResponse: for<'de> Deserialize<'de>>(
        &self,
        url: Url,
    ) -> Result<TResponse, ApiClientError> {
        let operation_key = format!("GET {}", url.path());
        self.run_with_transient_retries(&operation_key, || {
            let response = self
                .http
                .get(url.clone())
                .bearer_auth(&self.bearer_token)
                .send()
                .map_err(|source| ApiClientError::Transport {
                    error: source.to_string(),
                })?;

            parse_response(response)
        })
    }

    fn delete_json<TResponse: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
    ) -> Result<TResponse, ApiClientError> {
        self.run_with_transient_retries(&format!("DELETE {path}"), || {
            let url = self.endpoint(path)?;
            let response = self
                .http
                .delete(url)
                .bearer_auth(&self.bearer_token)
                .send()
                .map_err(|source| ApiClientError::Transport {
                    error: source.to_string(),
                })?;

            parse_response(response)
        })
    }

    fn post_public_json<TRequest: Serialize, TResponse: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
        request: &TRequest,
    ) -> Result<TResponse, ApiClientError> {
        self.run_with_transient_retries(&format!("POST {path}"), || {
            let url = self.endpoint(path)?;
            let response = self.http.post(url).json(request).send().map_err(|source| {
                ApiClientError::Transport {
                    error: source.to_string(),
                }
            })?;

            parse_response(response)
        })
    }

    fn endpoint(&self, path: &str) -> Result<Url, ApiClientError> {
        self.base_url
            .join(path.trim_start_matches('/'))
            .map_err(|source| ApiClientError::InvalidEndpoint {
                error: source.to_string(),
            })
    }

    fn run_with_transient_retries<T, F>(
        &self,
        operation_key: &str,
        mut operation: F,
    ) -> Result<T, ApiClientError>
    where
        F: FnMut() -> Result<T, ApiClientError>,
    {
        let Some(config) = self.retry_config else {
            return operation();
        };

        for attempt in 1..=config.max_attempts {
            match operation() {
                Ok(value) => return Ok(value),
                Err(error) if error.is_retryable() => {
                    if attempt == config.max_attempts {
                        return Err(error);
                    }
                    let delay = config.policy.delay_for_attempt(operation_key, attempt);
                    if delay.total_ms > 0 {
                        std::thread::sleep(Duration::from_millis(delay.total_ms));
                    }
                }
                Err(error) => return Err(error),
            }
        }

        unreachable!("retry loop always returns from success or final error")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkspaceEventsMode {
    PreferLive,
    PollingOnly,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkspaceEventsPlan {
    LiveWebSocket { url: String },
    Polling { url: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkspaceEventReceiveSource {
    LiveWebSocket,
    PollingFallback,
    PollingOnly,
}

#[derive(Debug, Clone, PartialEq)]
pub struct WorkspaceEventReceive {
    pub source: WorkspaceEventReceiveSource,
    pub cursor: Option<String>,
    pub event: Option<serde_json::Value>,
}

pub struct LiveEventStream {
    socket: WebSocket<MaybeTlsStream<TcpStream>>,
}

impl LiveEventStream {
    pub fn next_event(&mut self) -> Result<serde_json::Value, ApiClientError> {
        loop {
            match self
                .socket
                .read()
                .map_err(|source| ApiClientError::WebSocket {
                    error: source.to_string(),
                })? {
                Message::Text(text) => {
                    return serde_json::from_str(text.as_str()).map_err(|source| {
                        ApiClientError::Decode {
                            error: source.to_string(),
                        }
                    });
                }
                Message::Binary(bytes) => {
                    return serde_json::from_slice(bytes.as_ref()).map_err(|source| {
                        ApiClientError::Decode {
                            error: source.to_string(),
                        }
                    });
                }
                Message::Ping(bytes) => {
                    self.socket.send(Message::Pong(bytes)).map_err(|source| {
                        ApiClientError::WebSocket {
                            error: source.to_string(),
                        }
                    })?;
                }
                Message::Pong(_) | Message::Frame(_) => {}
                Message::Close(_) => {
                    return Err(ApiClientError::WebSocket {
                        error: "live event stream closed before an event was received".to_owned(),
                    });
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateWorkspaceRequest {
    pub workspace_id: String,
    pub current_generation: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct CreateWorkspaceResponse {
    pub workspace: WorkspaceResponse,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeleteWorkspaceResponse {
    pub deleted: bool,
    pub workspace_id: String,
    pub encrypted_objects_deleted: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceResponse {
    pub workspace_id: String,
    pub owner_user_id: String,
    pub current_generation: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateDeviceRequest {
    pub device_id: String,
    pub device_type: String,
    pub public_signing_key: String,
    pub public_wrapping_key: String,
    pub expires_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct CreateDeviceResponse {
    pub device: DeviceResponse,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ListDevicesResponse {
    pub devices: Vec<DeviceResponse>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateInviteRequest {
    pub invite_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_by_device_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_type: Option<String>,
    pub ttl_seconds: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct CreateInviteResponse {
    pub invite: InviteResponse,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InviteResponse {
    pub invite_id: String,
    pub workspace_id: String,
    pub created_by_device_id: Option<String>,
    pub device_type: String,
    pub expires_at: String,
    pub used_at: Option<String>,
    pub token: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct JoinWorkspaceRequest {
    pub invite_token: String,
    pub device_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_type: Option<String>,
    pub public_signing_key: String,
    pub public_wrapping_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JoinWorkspaceResponse {
    pub workspace_id: String,
    pub device: DeviceResponse,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StoreKeyEnvelopeRequest {
    pub author_device_id: String,
    pub recipient_device_id: String,
    pub scope_id: String,
    pub key_generation: u64,
    pub envelope_ciphertext: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoreKeyEnvelopeResponse {
    pub key_envelope: KeyEnvelopeResponse,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListKeyEnvelopesResponse {
    pub key_envelopes: Vec<KeyEnvelopeResponse>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyEnvelopeResponse {
    pub workspace_id: String,
    pub recipient_device_id: String,
    pub scope_id: String,
    pub key_generation: u64,
    pub envelope_ciphertext: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryEnvelopePayload {
    pub version: String,
    pub kdf: String,
    pub salt: Vec<u8>,
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StoreRecoveryEnvelopeRequest {
    pub recovery_envelope: RecoveryEnvelopePayload,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryEnvelopeResponse {
    pub recovery_envelope: RecoveryEnvelopeRecord,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryEnvelopeRecord {
    pub workspace_id: String,
    pub recovery_envelope: RecoveryEnvelopePayload,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceResponse {
    pub device_id: String,
    pub device_type: String,
    pub public_signing_key: String,
    pub public_wrapping_key: String,
    pub status: String,
    pub expires_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ManifestCommitRequest {
    pub manifest_id: String,
    pub parent_generation: u64,
    pub next_generation: u64,
    pub author_device_id: String,
    pub referenced_object_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManifestCommitResponse {
    pub ok: bool,
    pub generation: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManifestLookupResponse {
    pub manifest_id: String,
    pub generation: u64,
    pub referenced_object_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PollEventsResponse {
    pub cursor: String,
    pub events: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UploadGrantRequest {
    pub workspace_id: String,
    pub device_id: String,
    pub objects: Vec<UploadGrantObject>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UploadGrantObject {
    pub object_id: String,
    pub object_type: String,
    pub encrypted_bytes: u64,
    pub ciphertext_sha256: String,
    pub encrypted_object_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UploadGrantResponse {
    pub upload_batch_id: String,
    pub expires_at: String,
    pub objects: Vec<UploadGrantObjectResponse>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UploadGrantObjectResponse {
    pub object_id: String,
    #[serde(default)]
    pub upload_mode: UploadMode,
    #[serde(default)]
    pub put_url: Option<String>,
    #[serde(default)]
    pub required_headers: BTreeMap<String, String>,
    #[serde(default)]
    pub multipart: Option<MultipartUploadGrantResponse>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UploadMode {
    #[default]
    Single,
    Multipart,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MultipartUploadGrantResponse {
    pub upload_id: String,
    pub part_size_bytes: u64,
    pub parts: Vec<MultipartUploadPartGrantResponse>,
    pub complete_url: String,
    pub abort_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MultipartUploadPartGrantResponse {
    pub part_number: u64,
    pub put_url: String,
    #[serde(default)]
    pub required_headers: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DownloadGrantRequest {
    pub workspace_id: String,
    pub device_id: String,
    pub object_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DownloadGrantResponse {
    pub download_batch_id: String,
    pub expires_at: String,
    pub objects: Vec<DownloadGrantObjectResponse>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DownloadGrantObjectResponse {
    pub object_id: String,
    pub get_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ApiErrorEnvelope {
    pub error: ApiErrorResponse,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ApiErrorResponse {
    pub code: ApiErrorCode,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApiErrorCode {
    Unauthorized,
    ForbiddenDevice,
    ExpiredDevice,
    QuotaExceeded,
    InvalidGeneration,
    Conflict,
    InvalidInvite,
    RateLimited,
    ServerError,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ApiClientError {
    #[error("invalid API base URL: {error}")]
    InvalidBaseUrl { error: String },
    #[error("invalid API endpoint: {error}")]
    InvalidEndpoint { error: String },
    #[error("transport error: {error}")]
    Transport { error: String },
    #[error("websocket error: {error}")]
    WebSocket { error: String },
    #[error("failed to decode API response: {error}")]
    Decode { error: String },
    #[error("API request failed: {0:?}")]
    Api(ApiErrorResponse),
    #[error("API request failed with status {status}: {body}")]
    Http { status: u16, body: String },
}

impl ApiClientError {
    fn is_retryable(&self) -> bool {
        match self {
            ApiClientError::Transport { .. } => true,
            ApiClientError::Api(error) => {
                matches!(
                    error.code,
                    ApiErrorCode::RateLimited | ApiErrorCode::ServerError
                )
            }
            ApiClientError::Http { status, .. } => *status == 429 || *status >= 500,
            ApiClientError::InvalidBaseUrl { .. }
            | ApiClientError::InvalidEndpoint { .. }
            | ApiClientError::WebSocket { .. }
            | ApiClientError::Decode { .. } => false,
        }
    }
}

fn parse_response<T: for<'de> Deserialize<'de>>(
    response: reqwest::blocking::Response,
) -> Result<T, ApiClientError> {
    let status = response.status();
    let body = response
        .text()
        .map_err(|source| ApiClientError::Transport {
            error: source.to_string(),
        })?;

    if status.is_success() {
        return serde_json::from_str(&body).map_err(|source| ApiClientError::Decode {
            error: source.to_string(),
        });
    }

    match serde_json::from_str::<ApiErrorEnvelope>(&body) {
        Ok(envelope) => Err(ApiClientError::Api(envelope.error)),
        Err(_) => Err(ApiClientError::Http {
            status: status_code(status),
            body,
        }),
    }
}

fn status_code(status: StatusCode) -> u16 {
    status.as_u16()
}

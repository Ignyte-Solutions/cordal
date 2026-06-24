use std::fmt::Display;
use std::{collections::BTreeMap, time::Duration};

use crate::{
    api_client::{
        ApiClient, ApiClientError, ApiErrorCode, DownloadGrantRequest, UploadGrantRequest,
        UploadGrantResponse,
    },
    r2_store::{R2ObjectStore, R2StoreError},
    retry::RetryPolicy,
};

#[derive(Debug, Clone)]
pub struct CloudObjectSync {
    api: ApiClient,
    objects: R2ObjectStore,
}

impl CloudObjectSync {
    pub fn new(api: ApiClient, objects: R2ObjectStore) -> Self {
        Self { api, objects }
    }

    pub fn upload_batch(
        &self,
        request: &UploadGrantRequest,
        payloads_by_object_id: &BTreeMap<String, Vec<u8>>,
    ) -> Result<UploadGrantResponse, CloudSyncError> {
        self.upload_batch_once(request, payloads_by_object_id)
    }

    pub fn upload_batch_with_retry_state<S: RetryStateStore>(
        &self,
        request: &UploadGrantRequest,
        payloads_by_object_id: &BTreeMap<String, Vec<u8>>,
        retry_state: &S,
        retry_policy: &RetryPolicy,
        max_attempts: u32,
    ) -> Result<UploadGrantResponse, CloudSyncError>
    where
        S::Error: Display,
    {
        let operation_key = upload_operation_key(request);
        run_with_retry_state(
            &operation_key,
            retry_state,
            retry_policy,
            max_attempts,
            || self.upload_batch_once(request, payloads_by_object_id),
        )
    }

    fn upload_batch_once(
        &self,
        request: &UploadGrantRequest,
        payloads_by_object_id: &BTreeMap<String, Vec<u8>>,
    ) -> Result<UploadGrantResponse, CloudSyncError> {
        let grant = self.api.request_upload_grant(request)?;
        for object in &grant.objects {
            let payload = payloads_by_object_id
                .get(&object.object_id)
                .ok_or_else(|| CloudSyncError::MissingPayload {
                    object_id: object.object_id.clone(),
                })?;
            self.objects.put_object(object, payload)?;
        }

        Ok(grant)
    }

    pub fn download_batch(
        &self,
        request: &DownloadGrantRequest,
    ) -> Result<BTreeMap<String, Vec<u8>>, CloudSyncError> {
        self.download_batch_once(request)
    }

    pub fn download_batch_with_retry_state<S: RetryStateStore>(
        &self,
        request: &DownloadGrantRequest,
        retry_state: &S,
        retry_policy: &RetryPolicy,
        max_attempts: u32,
    ) -> Result<BTreeMap<String, Vec<u8>>, CloudSyncError>
    where
        S::Error: Display,
    {
        let operation_key = download_operation_key(request);
        run_with_retry_state(
            &operation_key,
            retry_state,
            retry_policy,
            max_attempts,
            || self.download_batch_once(request),
        )
    }

    fn download_batch_once(
        &self,
        request: &DownloadGrantRequest,
    ) -> Result<BTreeMap<String, Vec<u8>>, CloudSyncError> {
        let grant = self.api.request_download_grant(request)?;
        let mut payloads = BTreeMap::new();
        for object in &grant.objects {
            payloads.insert(object.object_id.clone(), self.objects.get_object(object)?);
        }
        Ok(payloads)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CloudSyncError {
    #[error("API error: {0}")]
    Api(#[from] ApiClientError),
    #[error("object store error: {0}")]
    ObjectStore(#[from] R2StoreError),
    #[error("missing encrypted payload for object {object_id}")]
    MissingPayload { object_id: String },
    #[error("retry state error: {error}")]
    RetryState { error: String },
}

pub trait RetryStateStore {
    type Error;

    fn record_retry_failure(
        &self,
        operation_key: &str,
        attempts: u32,
        next_attempt_after_ms: u64,
        last_error: &str,
    ) -> Result<(), Self::Error>;

    fn clear_retry_state(&self, operation_key: &str) -> Result<(), Self::Error>;
}

impl RetryStateStore for cordal_db::journal::JournalDb {
    type Error = cordal_db::journal::JournalError;

    fn record_retry_failure(
        &self,
        operation_key: &str,
        attempts: u32,
        next_attempt_after_ms: u64,
        last_error: &str,
    ) -> Result<(), Self::Error> {
        cordal_db::journal::JournalDb::record_retry_failure(
            self,
            operation_key,
            attempts,
            next_attempt_after_ms,
            last_error,
        )
    }

    fn clear_retry_state(&self, operation_key: &str) -> Result<(), Self::Error> {
        cordal_db::journal::JournalDb::clear_retry_state(self, operation_key)
    }
}

fn run_with_retry_state<T, S, F>(
    operation_key: &str,
    retry_state: &S,
    retry_policy: &RetryPolicy,
    max_attempts: u32,
    mut operation: F,
) -> Result<T, CloudSyncError>
where
    S: RetryStateStore,
    S::Error: Display,
    F: FnMut() -> Result<T, CloudSyncError>,
{
    let max_attempts = max_attempts.max(1);

    for attempt in 1..=max_attempts {
        match operation() {
            Ok(value) => {
                retry_state
                    .clear_retry_state(operation_key)
                    .map_err(|error| CloudSyncError::RetryState {
                        error: error.to_string(),
                    })?;
                return Ok(value);
            }
            Err(error) if error.is_retryable() => {
                let delay = retry_policy.delay_for_attempt(operation_key, attempt);
                retry_state
                    .record_retry_failure(
                        operation_key,
                        attempt,
                        delay.total_ms,
                        error.stable_code(),
                    )
                    .map_err(|error| CloudSyncError::RetryState {
                        error: error.to_string(),
                    })?;
                if attempt == max_attempts {
                    return Err(error);
                }
                if delay.total_ms > 0 {
                    std::thread::sleep(Duration::from_millis(delay.total_ms));
                }
            }
            Err(error) => return Err(error),
        }
    }

    unreachable!("retry loop always returns from success or final error")
}

fn upload_operation_key(request: &UploadGrantRequest) -> String {
    let mut object_ids = request
        .objects
        .iter()
        .map(|object| object.object_id.as_str())
        .collect::<Vec<_>>();
    object_ids.sort_unstable();
    format!(
        "upload:{}:{}:{}",
        request.workspace_id,
        request.device_id,
        object_ids.join(",")
    )
}

fn download_operation_key(request: &DownloadGrantRequest) -> String {
    let mut object_ids = request
        .object_ids
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>();
    object_ids.sort_unstable();
    format!(
        "download:{}:{}:{}",
        request.workspace_id,
        request.device_id,
        object_ids.join(",")
    )
}

impl CloudSyncError {
    fn is_retryable(&self) -> bool {
        match self {
            CloudSyncError::Api(ApiClientError::Transport { .. }) => true,
            CloudSyncError::Api(ApiClientError::Api(error)) => {
                matches!(
                    error.code,
                    ApiErrorCode::RateLimited | ApiErrorCode::ServerError
                )
            }
            CloudSyncError::Api(ApiClientError::Http { status, .. }) => {
                *status == 429 || *status >= 500
            }
            CloudSyncError::ObjectStore(R2StoreError::Transport { .. }) => true,
            CloudSyncError::ObjectStore(R2StoreError::Http { status, .. }) => {
                *status == 429 || *status >= 500
            }
            CloudSyncError::Api(
                ApiClientError::InvalidBaseUrl { .. }
                | ApiClientError::InvalidEndpoint { .. }
                | ApiClientError::WebSocket { .. }
                | ApiClientError::Decode { .. },
            )
            | CloudSyncError::ObjectStore(
                R2StoreError::InvalidUrl { .. }
                | R2StoreError::InvalidGrant { .. }
                | R2StoreError::InvalidHeader { .. },
            )
            | CloudSyncError::MissingPayload { .. }
            | CloudSyncError::RetryState { .. } => false,
        }
    }

    fn stable_code(&self) -> &'static str {
        match self {
            CloudSyncError::Api(ApiClientError::Transport { .. }) => "transport",
            CloudSyncError::Api(ApiClientError::Api(error)) => api_error_code_label(&error.code),
            CloudSyncError::Api(ApiClientError::Http { .. }) => "http_error",
            CloudSyncError::Api(ApiClientError::InvalidBaseUrl { .. }) => "invalid_base_url",
            CloudSyncError::Api(ApiClientError::InvalidEndpoint { .. }) => "invalid_endpoint",
            CloudSyncError::Api(ApiClientError::WebSocket { .. }) => "websocket",
            CloudSyncError::Api(ApiClientError::Decode { .. }) => "decode",
            CloudSyncError::ObjectStore(R2StoreError::Transport { .. }) => "object_store_transport",
            CloudSyncError::ObjectStore(R2StoreError::Http { .. }) => "object_store_http_error",
            CloudSyncError::ObjectStore(R2StoreError::InvalidUrl { .. }) => {
                "object_store_invalid_url"
            }
            CloudSyncError::ObjectStore(R2StoreError::InvalidGrant { .. }) => {
                "object_store_invalid_grant"
            }
            CloudSyncError::ObjectStore(R2StoreError::InvalidHeader { .. }) => {
                "object_store_invalid_header"
            }
            CloudSyncError::MissingPayload { .. } => "missing_payload",
            CloudSyncError::RetryState { .. } => "retry_state",
        }
    }
}

fn api_error_code_label(code: &ApiErrorCode) -> &'static str {
    match code {
        ApiErrorCode::Unauthorized => "unauthorized",
        ApiErrorCode::ForbiddenDevice => "forbidden_device",
        ApiErrorCode::ExpiredDevice => "expired_device",
        ApiErrorCode::QuotaExceeded => "quota_exceeded",
        ApiErrorCode::InvalidGeneration => "invalid_generation",
        ApiErrorCode::Conflict => "conflict",
        ApiErrorCode::InvalidInvite => "invalid_invite",
        ApiErrorCode::RateLimited => "rate_limited",
        ApiErrorCode::ServerError => "server_error",
    }
}

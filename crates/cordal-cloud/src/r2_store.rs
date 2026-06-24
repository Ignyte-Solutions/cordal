use reqwest::{
    StatusCode, Url,
    blocking::Client,
    header::{CONTENT_TYPE, ETAG, HeaderMap, HeaderName, HeaderValue},
};

use crate::api_client::{
    DownloadGrantObjectResponse, MultipartUploadGrantResponse, MultipartUploadPartGrantResponse,
    UploadGrantObjectResponse, UploadMode,
};

#[derive(Debug, Clone)]
pub struct R2ObjectStore {
    http: Client,
}

impl R2ObjectStore {
    pub fn new() -> Self {
        Self {
            http: Client::new(),
        }
    }

    pub fn put_object(
        &self,
        grant: &UploadGrantObjectResponse,
        bytes: &[u8],
    ) -> Result<(), R2StoreError> {
        if let Some(multipart) = &grant.multipart {
            return self.put_multipart_object(multipart, bytes);
        }

        if grant.upload_mode == UploadMode::Multipart {
            return Err(R2StoreError::InvalidGrant {
                error: "multipart upload grant is missing multipart instructions".to_owned(),
            });
        }

        let put_url = grant
            .put_url
            .as_deref()
            .ok_or_else(|| R2StoreError::InvalidGrant {
                error: "single upload grant is missing putUrl".to_owned(),
            })?;
        let response = self
            .http
            .put(parse_url(put_url)?)
            .headers(required_headers(&grant.required_headers)?)
            .body(bytes.to_vec())
            .send()
            .map_err(|source| R2StoreError::Transport {
                error: source.to_string(),
            })?;

        handle_empty_response(response)
    }

    fn put_multipart_object(
        &self,
        grant: &MultipartUploadGrantResponse,
        bytes: &[u8],
    ) -> Result<(), R2StoreError> {
        let upload = self.prepare_multipart_upload(grant, bytes)?;
        let uploaded_parts = match self.upload_multipart_parts(&upload, bytes) {
            Ok(parts) => parts,
            Err(error) => {
                self.abort_multipart_best_effort(grant);
                return Err(error);
            }
        };

        if let Err(error) = self.complete_multipart_upload(grant, &uploaded_parts) {
            self.abort_multipart_best_effort(grant);
            return Err(error);
        }

        Ok(())
    }

    fn prepare_multipart_upload<'a>(
        &self,
        grant: &'a MultipartUploadGrantResponse,
        bytes: &[u8],
    ) -> Result<PreparedMultipartUpload<'a>, R2StoreError> {
        if grant.part_size_bytes == 0 {
            return Err(R2StoreError::InvalidGrant {
                error: "multipart upload grant has zero partSizeBytes".to_owned(),
            });
        }
        if bytes.is_empty() {
            return Err(R2StoreError::InvalidGrant {
                error: "multipart upload requires a non-empty encrypted object".to_owned(),
            });
        }

        let part_size =
            usize::try_from(grant.part_size_bytes).map_err(|_| R2StoreError::InvalidGrant {
                error: "multipart upload partSizeBytes does not fit this platform".to_owned(),
            })?;
        let expected_parts = bytes.len().div_ceil(part_size);
        if grant.parts.len() != expected_parts {
            return Err(R2StoreError::InvalidGrant {
                error: format!(
                    "multipart upload grant provided {} parts for {expected_parts} chunks",
                    grant.parts.len()
                ),
            });
        }

        for (index, part) in grant.parts.iter().enumerate() {
            let expected_part_number =
                u64::try_from(index + 1).map_err(|_| R2StoreError::InvalidGrant {
                    error: "multipart upload has too many parts".to_owned(),
                })?;
            if part.part_number != expected_part_number {
                return Err(R2StoreError::InvalidGrant {
                    error: format!(
                        "multipart upload part {} should be numbered {expected_part_number}",
                        part.part_number
                    ),
                });
            }
        }

        Ok(PreparedMultipartUpload {
            part_size,
            parts: &grant.parts,
        })
    }

    fn upload_multipart_parts(
        &self,
        upload: &PreparedMultipartUpload<'_>,
        bytes: &[u8],
    ) -> Result<Vec<CompletedMultipartPart>, R2StoreError> {
        let mut completed = Vec::with_capacity(upload.parts.len());
        for (part, chunk) in upload.parts.iter().zip(bytes.chunks(upload.part_size)) {
            completed.push(self.upload_multipart_part(part, chunk)?);
        }
        Ok(completed)
    }

    fn upload_multipart_part(
        &self,
        part: &MultipartUploadPartGrantResponse,
        chunk: &[u8],
    ) -> Result<CompletedMultipartPart, R2StoreError> {
        let response = self
            .http
            .put(parse_url(&part.put_url)?)
            .headers(required_headers(&part.required_headers)?)
            .body(chunk.to_vec())
            .send()
            .map_err(|source| R2StoreError::Transport {
                error: source.to_string(),
            })?;

        let status = response.status();
        if !status.is_success() {
            return Err(http_error(status, response));
        }

        let etag = response
            .headers()
            .get(ETAG)
            .ok_or_else(|| R2StoreError::InvalidGrant {
                error: format!(
                    "multipart upload part {} response did not include ETag",
                    part.part_number
                ),
            })?
            .to_str()
            .map_err(|source| R2StoreError::InvalidHeader {
                error: source.to_string(),
            })?
            .to_owned();

        Ok(CompletedMultipartPart {
            part_number: part.part_number,
            etag,
        })
    }

    fn complete_multipart_upload(
        &self,
        grant: &MultipartUploadGrantResponse,
        parts: &[CompletedMultipartPart],
    ) -> Result<(), R2StoreError> {
        let response = self
            .http
            .post(parse_url(&grant.complete_url)?)
            .header(CONTENT_TYPE, "application/xml")
            .body(complete_multipart_xml(parts))
            .send()
            .map_err(|source| R2StoreError::Transport {
                error: source.to_string(),
            })?;

        handle_empty_response(response)
    }

    fn abort_multipart_best_effort(&self, grant: &MultipartUploadGrantResponse) {
        let Ok(url) = parse_url(&grant.abort_url) else {
            return;
        };
        let _ = self.http.delete(url).send();
    }

    pub fn get_object(&self, grant: &DownloadGrantObjectResponse) -> Result<Vec<u8>, R2StoreError> {
        let response = self
            .http
            .get(parse_url(&grant.get_url)?)
            .send()
            .map_err(|source| R2StoreError::Transport {
                error: source.to_string(),
            })?;

        handle_bytes_response(response)
    }
}

impl Default for R2ObjectStore {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum R2StoreError {
    #[error("invalid grant URL: {error}")]
    InvalidUrl { error: String },
    #[error("invalid grant: {error}")]
    InvalidGrant { error: String },
    #[error("invalid grant header: {error}")]
    InvalidHeader { error: String },
    #[error("transport error: {error}")]
    Transport { error: String },
    #[error("R2 request failed with status {status}: {body}")]
    Http { status: u16, body: String },
}

fn parse_url(value: &str) -> Result<Url, R2StoreError> {
    Url::parse(value).map_err(|source| R2StoreError::InvalidUrl {
        error: source.to_string(),
    })
}

fn required_headers(
    headers: &std::collections::BTreeMap<String, String>,
) -> Result<HeaderMap, R2StoreError> {
    let mut map = HeaderMap::new();
    for (name, value) in headers {
        let name = HeaderName::from_bytes(name.as_bytes()).map_err(|source| {
            R2StoreError::InvalidHeader {
                error: source.to_string(),
            }
        })?;
        let value = HeaderValue::from_str(value).map_err(|source| R2StoreError::InvalidHeader {
            error: source.to_string(),
        })?;
        map.insert(name, value);
    }
    Ok(map)
}

fn handle_empty_response(response: reqwest::blocking::Response) -> Result<(), R2StoreError> {
    let status = response.status();
    if status.is_success() {
        return Ok(());
    }

    Err(http_error(status, response))
}

fn handle_bytes_response(response: reqwest::blocking::Response) -> Result<Vec<u8>, R2StoreError> {
    let status = response.status();
    if status.is_success() {
        return response
            .bytes()
            .map(|bytes| bytes.to_vec())
            .map_err(|source| R2StoreError::Transport {
                error: source.to_string(),
            });
    }

    Err(http_error(status, response))
}

fn http_error(status: StatusCode, response: reqwest::blocking::Response) -> R2StoreError {
    let body = response.text().unwrap_or_else(|source| source.to_string());
    R2StoreError::Http {
        status: status.as_u16(),
        body,
    }
}

struct PreparedMultipartUpload<'a> {
    part_size: usize,
    parts: &'a [MultipartUploadPartGrantResponse],
}

struct CompletedMultipartPart {
    part_number: u64,
    etag: String,
}

fn complete_multipart_xml(parts: &[CompletedMultipartPart]) -> String {
    let mut xml = String::from("<CompleteMultipartUpload>");
    for part in parts {
        xml.push_str("<Part><PartNumber>");
        xml.push_str(&part.part_number.to_string());
        xml.push_str("</PartNumber><ETag>");
        xml.push_str(&xml_escape(&part.etag));
        xml.push_str("</ETag></Part>");
    }
    xml.push_str("</CompleteMultipartUpload>");
    xml
}

fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

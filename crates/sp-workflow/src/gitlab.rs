// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! One-way GitLab REST v4 client & idempotent issue-link orchestrator (`O92-1`).
//!
//! Speaks HTTPS only over `EgressDialer` (SSRF IP-pinning, redirects strictly refused,
//! `PRIVATE-TOKEN` never leaked in errors). Creates at most one GitLab issue per Soundpost
//! incident or error issue using a deterministic Soundpost marker.

use bytes::Bytes;
use http::Method;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::notify::{EgressDialer, EgressHttpError};
use crate::{WorkflowError, WorkflowResult};

/// Closed error returned by a GitLab API call. `unknown = true` indicates the request may have
/// reached GitLab and had an effect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitLabError {
    pub code: &'static str,
    pub unknown: bool,
}

impl GitLabError {
    pub const fn refused(code: &'static str) -> Self {
        Self {
            code,
            unknown: false,
        }
    }

    pub const fn unknown(code: &'static str) -> Self {
        Self {
            code,
            unknown: true,
        }
    }
}

/// Identity of a linked GitLab issue (the ONLY data read back from GitLab).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitLabIssueRef {
    pub project_path: String,
    pub iid: u64,
    pub web_url: String,
}

/// GitLab token metadata returned by `GET /api/v4/personal_access_tokens/self`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitLabTokenInfo {
    pub active: bool,
    pub scopes: Vec<String>,
    pub expires_at: Option<String>,
}

/// Deterministic idempotency marker embedded in the created GitLab issue description so
/// retries after an unknown transport failure find and adopt the existing issue instead of
/// creating a duplicate.
pub fn issue_marker(org_id: &str, entity_kind: &str, entity_id: &str) -> String {
    format!("soundpost-link:{org_id}:{entity_kind}:{entity_id}")
}

/// Percent-encodes a GitLab project path (`group/subgroup/repo` -> `group%2Fsubgroup%2Frepo`).
pub fn encode_project_path(project_path: &str) -> WorkflowResult<String> {
    if project_path.is_empty()
        || project_path.len() > 256
        || project_path.starts_with('/')
        || project_path.ends_with('/')
        || project_path.contains("..")
    {
        return Err(WorkflowError::Invalid("gitlab_project_path_invalid"));
    }
    let mut out = String::with_capacity(project_path.len() * 2);
    for b in project_path.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.') {
            out.push(b as char);
        } else {
            out.push('%');
            let hi = b >> 4;
            let lo = b & 0x0f;
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            out.push(HEX[hi as usize] as char);
            out.push(HEX[lo as usize] as char);
        }
    }
    Ok(out)
}

/// One-way GitLab REST v4 client over `EgressDialer`.
pub struct GitLabClient {
    base_url: String,
    token: Zeroizing<String>,
    dialer: EgressDialer,
}

#[derive(Deserialize)]
struct ApiIssueResp {
    iid: u64,
    web_url: String,
    #[serde(default)]
    description: Option<String>,
}

fn percent_encode_query(value: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(value.len() * 2);
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

impl GitLabClient {
    pub fn new(base_url: &str, token: &str, dialer: EgressDialer) -> WorkflowResult<Self> {
        let base = base_url.trim_end_matches('/');
        let validated = dialer.validate_url(base)?;
        if validated.scheme != "https" {
            return Err(WorkflowError::Invalid("gitlab_base_must_be_https"));
        }
        if token.len() < 8 || token.len() > 512 || token.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
            return Err(WorkflowError::Invalid("gitlab_token_invalid"));
        }
        Ok(Self {
            base_url: base.to_owned(),
            token: Zeroizing::new(token.to_owned()),
            dialer,
        })
    }

    /// Creates a GitLab issue one-way (`POST /api/v4/projects/:path/issues`), embedding the
    /// deterministic marker in the description.
    pub async fn create_issue(
        &self,
        project_path: &str,
        title: &str,
        description: &str,
        marker: &str,
    ) -> Result<GitLabIssueRef, GitLabError> {
        let encoded_path = encode_project_path(project_path)
            .map_err(|_| GitLabError::refused("gitlab_invalid"))?;
        let full_desc = if description.contains(marker) {
            description.to_owned()
        } else {
            format!("{description}\n\n<!-- {marker} -->")
        };
        let payload = serde_json::to_vec(&serde_json::json!({
            "title": title,
            "description": full_desc,
        }))
        .map_err(|_| GitLabError::refused("gitlab_invalid"))?;

        let url = format!("{}/api/v4/projects/{encoded_path}/issues", self.base_url);
        let headers = [
            ("content-type", "application/json".to_owned()),
            ("private-token", self.token.as_str().to_owned()),
        ];
        let (status, _, body) = self
            .dialer
            .send_https(Method::POST, &url, &headers, Bytes::from(payload))
            .await
            .map_err(map_egress_err)?;

        let code = status.as_u16();
        if code == 201 || code == 200 {
            let parsed: ApiIssueResp = serde_json::from_slice(&body)
                .map_err(|_| GitLabError::unknown("gitlab_bad_response"))?;
            if parsed.iid == 0 || parsed.web_url.is_empty() {
                return Err(GitLabError::unknown("gitlab_bad_response"));
            }
            Ok(GitLabIssueRef {
                project_path: project_path.to_owned(),
                iid: parsed.iid,
                web_url: parsed.web_url,
            })
        } else {
            Err(classify_gitlab_status(code))
        }
    }

    /// Looks up an existing GitLab issue by its deterministic marker (`GET .../issues?search=...`)
    /// to support idempotent adoption after an unknown transport failure (`O92-1`).
    pub async fn find_issue_by_marker(
        &self,
        project_path: &str,
        marker: &str,
    ) -> Result<Option<GitLabIssueRef>, GitLabError> {
        let encoded_path = encode_project_path(project_path)
            .map_err(|_| GitLabError::refused("gitlab_invalid"))?;
        if marker.is_empty() || marker.len() > 256 || marker.bytes().any(|b| b <= 0x20 || b >= 0x7f)
        {
            return Err(GitLabError::refused("gitlab_invalid"));
        }
        let encoded_marker = percent_encode_query(marker);
        let url = format!(
            "{}/api/v4/projects/{encoded_path}/issues?search={encoded_marker}&in=description&per_page=10",
            self.base_url
        );
        let headers = [("private-token", self.token.as_str().to_owned())];
        let (status, _, body) = self
            .dialer
            .send_https(Method::GET, &url, &headers, Bytes::new())
            .await
            .map_err(map_egress_err)?;

        let code = status.as_u16();
        if code == 200 {
            let list: Vec<ApiIssueResp> = serde_json::from_slice(&body)
                .map_err(|_| GitLabError::unknown("gitlab_bad_response"))?;
            Ok(list
                .into_iter()
                .find(|i| {
                    i.iid > 0
                        && !i.web_url.is_empty()
                        && i.description
                            .as_deref()
                            .is_none_or(|desc| desc.contains(marker))
                })
                .map(|i| GitLabIssueRef {
                    project_path: project_path.to_owned(),
                    iid: i.iid,
                    web_url: i.web_url,
                }))
        } else {
            Err(classify_gitlab_status(code))
        }
    }

    /// Idempotent one-way creation: returns an existing issue if the marker is already present,
    /// otherwise creates exactly one GitLab issue (`O92-1`).
    pub async fn ensure_issue(
        &self,
        org_id: &str,
        entity_kind: &str,
        entity_id: &str,
        project_path: &str,
        title: &str,
        description: &str,
    ) -> Result<GitLabIssueRef, GitLabError> {
        let marker = issue_marker(org_id, entity_kind, entity_id);
        if let Some(existing) = self.find_issue_by_marker(project_path, &marker).await? {
            return Ok(existing);
        }
        self.create_issue(project_path, title, description, &marker)
            .await
    }
}

fn map_egress_err(e: EgressHttpError) -> GitLabError {
    match e {
        EgressHttpError::Blocked => GitLabError::refused("gitlab_egress_blocked"),
        EgressHttpError::BeforeWrite("tls_failed") => GitLabError::refused("gitlab_tls_failed"),
        EgressHttpError::BeforeWrite(_) => GitLabError::refused("gitlab_unreachable"),
        EgressHttpError::AfterWriteUnknown(_) => GitLabError::unknown("gitlab_transport_error"),
    }
}

fn classify_gitlab_status(code: u16) -> GitLabError {
    match code {
        300..=399 => GitLabError::refused("gitlab_redirect_refused"),
        401 => GitLabError::refused("gitlab_unauthorized"),
        403 => GitLabError::refused("gitlab_forbidden"),
        404 => GitLabError::refused("gitlab_not_found"),
        422 => GitLabError::refused("gitlab_unprocessable"),
        429 => GitLabError::refused("gitlab_rate_limited"),
        400..=499 => GitLabError::refused("gitlab_invalid"),
        _ => GitLabError::unknown("gitlab_server_error"),
    }
}

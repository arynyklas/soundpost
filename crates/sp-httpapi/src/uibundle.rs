// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Embedded UI shell and `--web-dir` static bundle server (`O33-1`, `D2-2`).
//!
//! Serves:
//! - `/` (`index.html`)
//! - `/THIRD-PARTY-NOTICES.txt`
//! - `/assets/*` (immutable cache for content-hashed Vite `.js`/`.css` assets; strict hash-only
//!   sandboxed CSP for `/assets/replay-frame.html`)
//! - All 22 known console section routes:
//!   - 8 entity-capable sections (`incidents`, `issues`, `releases`, `traces`, `replays`,
//!     `profiles`, `jobs`, `services`) optionally followed by `/<32hex>` or `/<32hex>:<32hex>`
//!   - 14 section-only routes (`home`, `rules`, `routing`, `logs`, `metrics`, `dashboards`,
//!     `onboarding`, `settings`, `gitlab`, `events`, `cutover`, `account`, `queue`, `explore`)
//! - Every other unknown path returns HTTP `404` with zero telemetry data.

use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use axum::response::{IntoResponse, Response};
use http::{HeaderMap, HeaderValue, StatusCode, header};
use sp_model::sha256;

/// Strict Content-Security-Policy for the console HTML shell and static UI assets.
pub const UI_SHELL_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; font-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; frame-src 'self'";

/// Static path to the third-party license notices file.
pub const NOTICES_PATH: &str = "/THIRD-PARTY-NOTICES.txt";

/// Static path to the sandboxed replay viewer document.
pub const REPLAY_FRAME_PATH: &str = "/assets/replay-frame.html";

/// Minimal built-in HTML shell fallback used when `--web-dir` is not supplied (contains zero
/// telemetry data and zero inline scripts).
pub const BUILTIN_INDEX_HTML: &str = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Soundpost</title></head><body><div id=\"root\"></div></body></html>\n";

/// Minimal built-in third-party notices fallback.
pub const BUILTIN_NOTICES_TXT: &str =
    "Soundpost\nCopyright 2026 Aryn Yklas\nSPDX-License-Identifier: Apache-2.0\n";

/// The 8 entity-capable console section prefixes (`O33-1`).
pub const ENTITY_CONSOLE_SECTIONS: [&str; 8] = [
    "incidents",
    "issues",
    "releases",
    "traces",
    "replays",
    "profiles",
    "jobs",
    "services",
];

/// The 14 section-only console prefixes (`O33-1`).
pub const SECTION_ONLY_CONSOLE_ROUTES: [&str; 14] = [
    "home",
    "rules",
    "routing",
    "logs",
    "metrics",
    "dashboards",
    "onboarding",
    "settings",
    "gitlab",
    "events",
    "cutover",
    "account",
    "queue",
    "explore",
];

/// Source for UI shell and static assets: either a `--web-dir` directory on disk or the built-in
/// minimal HTML shell fallback.
#[derive(Clone, Debug)]
pub struct UiBundle {
    root_dir: Option<PathBuf>,
}

impl UiBundle {
    /// Creates a UI bundle serving the built-in minimal HTML shell fallback.
    pub fn builtin() -> Arc<Self> {
        Arc::new(Self { root_dir: None })
    }

    /// Creates a UI bundle serving files from `dir` (`--web-dir`), verifying that `dir` exists
    /// and contains `index.html`.
    pub fn from_dir(dir: impl Into<PathBuf>) -> Result<Arc<Self>, std::io::Error> {
        let path = dir.into();
        let canonical = std::fs::canonicalize(&path)?;
        let index_path = canonical.join("index.html");
        if !index_path.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "web-dir does not contain index.html",
            ));
        }
        Ok(Arc::new(Self {
            root_dir: Some(canonical),
        }))
    }

    /// Reports whether `path` refers to a known UI/shell/notices/assets endpoint.
    pub fn is_known_ui_path(&self, path: &str) -> bool {
        if path == "/" || path == NOTICES_PATH || is_console_path(path) {
            return true;
        }
        if path.starts_with("/assets/") && is_safe_asset_path(path) {
            return self.read_asset(&path[1..]).is_some();
        }
        false
    }

    /// Serves a `GET` request for a UI/shell/asset/notices path, returning `404` for every
    /// unknown path (`O33-1`).
    pub fn serve_get(&self, path: &str) -> Response {
        let mut headers = ui_base_headers();
        if path == "/" || is_console_path(path) {
            return match self.read_index() {
                Some(bytes) => {
                    headers.insert(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("text/html; charset=utf-8"),
                    );
                    (StatusCode::OK, headers, bytes).into_response()
                }
                None => not_found_ui(headers),
            };
        }

        if path == NOTICES_PATH {
            return match self.read_notices() {
                Some(bytes) => {
                    headers.insert(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("text/plain; charset=utf-8"),
                    );
                    (StatusCode::OK, headers, bytes).into_response()
                }
                None => not_found_ui(headers),
            };
        }

        if path.starts_with("/assets/") {
            if !is_safe_asset_path(path) {
                return not_found_ui(headers);
            }
            let rel = &path[1..]; // strip leading '/'
            let Some(bytes) = self.read_asset(rel) else {
                return not_found_ui(headers);
            };
            if path == REPLAY_FRAME_PATH {
                let Ok(doc) = std::str::from_utf8(&bytes) else {
                    return not_found_ui(headers);
                };
                let Some(csp) = replay_frame_csp(doc) else {
                    return not_found_ui(headers);
                };
                if let Ok(csp_val) = HeaderValue::from_str(&csp) {
                    headers.insert(header::CONTENT_SECURITY_POLICY, csp_val);
                }
                headers.insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("text/html; charset=utf-8"),
                );
                headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                return (StatusCode::OK, headers, bytes).into_response();
            }
            if is_hashed_asset(path) {
                headers.insert(
                    header::CACHE_CONTROL,
                    HeaderValue::from_static("public, max-age=31536000, immutable"),
                );
            }
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static(content_type_for_asset(path)),
            );
            return (StatusCode::OK, headers, bytes).into_response();
        }

        not_found_ui(headers)
    }

    fn read_index(&self) -> Option<Vec<u8>> {
        match &self.root_dir {
            Some(dir) => std::fs::read(dir.join("index.html")).ok(),
            None => Some(BUILTIN_INDEX_HTML.as_bytes().to_vec()),
        }
    }

    fn read_notices(&self) -> Option<Vec<u8>> {
        match &self.root_dir {
            Some(dir) => std::fs::read(dir.join("THIRD-PARTY-NOTICES.txt")).ok(),
            None => Some(BUILTIN_NOTICES_TXT.as_bytes().to_vec()),
        }
    }

    fn read_asset(&self, rel: &str) -> Option<Vec<u8>> {
        let dir = self.root_dir.as_ref()?;
        let rel_path = Path::new(rel);
        for comp in rel_path.components() {
            if !matches!(comp, Component::Normal(_)) {
                return None;
            }
        }
        let candidate = dir.join(rel_path);
        let canonical = std::fs::canonicalize(&candidate).ok()?;
        if !canonical.starts_with(dir) || !canonical.is_file() {
            return None;
        }
        std::fs::read(canonical).ok()
    }
}

fn ui_base_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(UI_SHELL_CSP),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers
}

fn not_found_ui(mut headers: HeaderMap) -> Response {
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    (StatusCode::NOT_FOUND, headers, "404 page not found\n").into_response()
}

/// Reports whether `path` matches one of the 22 known console section routes (`O33-1`):
/// - `/<section>` for any of the 22 known sections
/// - `/<entity-section>/<32hex>` or `/<entity-section>/<32hex>:<32hex>` for the 8 entity sections
///
/// Rejects trailing slashes, extra segments, backslashes, uppercase hex, or unknown sections so
/// every unknown path stays `404`.
pub fn is_console_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix('/') else {
        return false;
    };
    if rest.is_empty() || rest.contains('\\') {
        return false;
    }
    match rest.split_once('/') {
        None => {
            ENTITY_CONSOLE_SECTIONS.contains(&rest) || SECTION_ONLY_CONSOLE_ROUTES.contains(&rest)
        }
        Some((section, entity)) => {
            ENTITY_CONSOLE_SECTIONS.contains(&section) && is_console_entity_id(entity)
        }
    }
}

/// Validates `<32hex>` or `<32hex>:<32hex>` (strict lowercase ASCII hex).
pub fn is_console_entity_id(s: &str) -> bool {
    match s.split_once(':') {
        None => is_32_lower_hex(s),
        Some((left, right)) => is_32_lower_hex(left) && is_32_lower_hex(right),
    }
}

fn is_32_lower_hex(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_safe_asset_path(path: &str) -> bool {
    if !path.starts_with("/assets/")
        || path.contains('\\')
        || path.contains("..")
        || path.contains("//")
        || path.ends_with('/')
    {
        return false;
    }
    path.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
}

/// Reports whether an `/assets/...` path is a Vite content-hashed `.js` or `.css` file
/// (`<name>-<HASH>.(js|css)` where `<HASH>` is >= 8 base64url chars containing at least one digit
/// or uppercase ASCII letter, matching `^.+?-([A-Za-z0-9_-]{8,})\.(?:js|css)$`).
pub fn is_hashed_asset(url_path: &str) -> bool {
    let Some(file_name) = url_path.rsplit('/').next() else {
        return false;
    };
    let Some(stem) = file_name
        .strip_suffix(".js")
        .or_else(|| file_name.strip_suffix(".css"))
    else {
        return false;
    };
    for (idx, b) in stem.bytes().enumerate() {
        if b != b'-' || idx == 0 {
            continue;
        }
        let hash = &stem[idx + 1..];
        if hash.len() < 8 {
            continue;
        }
        let valid_chars = hash
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-');
        let has_digit_or_upper = hash
            .bytes()
            .any(|c| c.is_ascii_digit() || c.is_ascii_uppercase());
        if valid_chars && has_digit_or_upper {
            return true;
        }
    }
    false
}

/// Derives the strict hash-only sandboxed CSP for `/assets/replay-frame.html`:
/// requires exactly one `<script>...</script>` (non-empty) and one `<style>...</style>`
/// (checked ASCII case-insensitively so uppercase tag injections are rejected), hashes
/// each with SHA-256 (standard base64), denies all network/media/frame sources, and forces
/// `sandbox allow-scripts` (without `allow-same-origin`).
pub fn replay_frame_csp(doc: &str) -> Option<String> {
    let lower = doc.to_ascii_lowercase();
    if lower.matches("<script").count() != 1
        || lower.matches("</script>").count() != 1
        || lower.matches("<style").count() != 1
        || lower.matches("</style>").count() != 1
    {
        return None;
    }
    let script = extract_tag_inner(doc, "<script>", "</script>")?;
    let style = extract_tag_inner(doc, "<style>", "</style>")?;
    if script.is_empty() {
        return None;
    }
    let script_hash = sha256_csp_hash(script.as_bytes());
    let style_hash = sha256_csp_hash(style.as_bytes());
    Some(format!(
        "default-src 'none'; connect-src 'none'; img-src 'none'; media-src 'none'; frame-src 'none'; script-src '{script_hash}'; style-src '{style_hash}'; form-action 'none'; base-uri 'none'; frame-ancestors 'self'; sandbox allow-scripts"
    ))
}

fn extract_tag_inner<'a>(doc: &'a str, open: &str, close: &str) -> Option<&'a str> {
    let start = doc.find(open)?;
    let rest = &doc[start + open.len()..];
    let end = rest.find(close)?;
    Some(&rest[..end])
}

fn sha256_csp_hash(bytes: &[u8]) -> String {
    let digest = sha256(bytes);
    format!("sha256-{}", base64_std_encode(&digest))
}

const B64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_std_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let (chunks, remainder) = input.as_chunks::<3>();
    for c in chunks {
        let n = ((c[0] as u32) << 16) | ((c[1] as u32) << 8) | (c[2] as u32);
        out.push(B64_STD[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64_STD[((n >> 12) & 0x3f) as usize] as char);
        out.push(B64_STD[((n >> 6) & 0x3f) as usize] as char);
        out.push(B64_STD[(n & 0x3f) as usize] as char);
    }
    match remainder {
        [a] => {
            let n = (*a as u32) << 16;
            out.push(B64_STD[((n >> 18) & 0x3f) as usize] as char);
            out.push(B64_STD[((n >> 12) & 0x3f) as usize] as char);
            out.push('=');
            out.push('=');
        }
        [a, b] => {
            let n = ((*a as u32) << 16) | ((*b as u32) << 8);
            out.push(B64_STD[((n >> 18) & 0x3f) as usize] as char);
            out.push(B64_STD[((n >> 12) & 0x3f) as usize] as char);
            out.push(B64_STD[((n >> 6) & 0x3f) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
}

fn content_type_for_asset(path: &str) -> &'static str {
    if path.ends_with(".js") || path.ends_with(".mjs") {
        "application/javascript; charset=utf-8"
    } else if path.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if path.ends_with(".svg") {
        "image/svg+xml"
    } else if path.ends_with(".png") {
        "image/png"
    } else if path.ends_with(".woff2") {
        "font/woff2"
    } else if path.ends_with(".json") {
        "application/json"
    } else if path.ends_with(".html") {
        "text/html; charset=utf-8"
    } else {
        "application/octet-stream"
    }
}

use crate::model::{ApiRequest, Auth, HttpBody, KeyValue, MultipartValue};
use crate::secrets::ResolvedVariables;
use crate::security::{
    is_sensitive_header_name, is_sensitive_param_name, is_valid_http_method, percent_decode,
    redact_url_secrets,
};
use crate::upload::{approved_root, file_body, valid_part_label};
use reqwest::{
    Client, Method, Url,
    cookie::{CookieStore, Jar},
    header::{
        AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, HOST, HeaderMap, HeaderName, HeaderValue,
        TRANSFER_ENCODING,
    },
    multipart::{Form, Part},
};
use std::{
    borrow::Cow,
    collections::BTreeMap,
    fmt::{self, Write as _},
    io,
    path::Path,
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};

use tokio::io::AsyncWriteExt as _;

const MAX_CAPTURE_BYTES: usize = 2 * 1024 * 1024;
const MAX_TRANSFER_BYTES: usize = 64 * 1024 * 1024;
const MAX_DOWNLOAD_BYTES: usize = 512 * 1024 * 1024;
pub const MAX_TEXT_PREVIEW_BYTES: usize = 48 * 1024;
const MAX_HEX_PREVIEW_BYTES: usize = 256;
use crate::template::MAX_INTERPOLATED_BYTES;
const MAX_REDIRECT_HOPS: usize = 10;

#[derive(Debug)]
pub enum HttpError {
    MissingVariable(String),
    UnresolvedSecret { name: String, reason: String },
    UnclosedVariable,
    InterpolatedTooLarge(usize),
    InvalidUrl(String),
    Method(String),
    HeaderName(String),
    HeaderValue(String),
    EmptyApiKeyParam,
    InvalidChainOrigin,
    ChainDestination,
    Upload(&'static str),
    DownloadFile(io::Error),
    DownloadStatus(u16),
    DownloadLimit,
    DownloadTimeout,
    Protocol(&'static str),
    Transport(reqwest::Error),
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingVariable(name) => write!(f, "Unknown variable: {{{{{name}}}}}"),
            Self::UnresolvedSecret { name, reason } => {
                write!(
                    f,
                    "Secret variable {{{{{name}}}}} could not be resolved: {reason}"
                )
            }
            Self::UnclosedVariable => f.write_str("Unclosed variable expression"),
            Self::InterpolatedTooLarge(max) => {
                write!(f, "Interpolated value exceeds maximum size ({max} bytes)")
            }
            Self::InvalidUrl(msg) => write!(f, "Invalid URL: {msg}"),
            Self::Method(method) => write!(f, "Invalid HTTP method: {method}"),
            Self::HeaderName(name) => write!(f, "Invalid header name: {name}"),
            Self::HeaderValue(name) => write!(f, "Invalid header value for {name}"),
            Self::EmptyApiKeyParam => f.write_str("API key query parameter name is empty"),
            Self::InvalidChainOrigin => f.write_str("invalid chain origin"),
            Self::ChainDestination => {
                f.write_str("request destination is not allowed in this chain session")
            }
            Self::Upload(reason) => write!(f, "Invalid request body: {reason}"),
            Self::DownloadFile(err) => write!(f, "Cannot save download: {err}"),
            Self::DownloadStatus(status) => write!(
                f,
                "Download requires a successful HTTP response (got {status})"
            ),
            Self::DownloadLimit => f.write_str("Download exceeds the 512 MiB decoded body limit"),
            Self::DownloadTimeout => f.write_str("Download timed out"),
            Self::Protocol(reason) => write!(f, "Streaming protocol required: {reason}"),
            Self::Transport(err) => write!(f, "HTTP request failed: {err}"),
        }
    }
}

impl std::error::Error for HttpError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Transport(err) => Some(err),
            _ => None,
        }
    }
}

impl From<reqwest::Error> for HttpError {
    fn from(err: reqwest::Error) -> Self {
        Self::Transport(err)
    }
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub reason: String,
    pub ttfb_ms: u128,
    pub body_read_ms: u128,
    pub elapsed_ms: u128,
    pub final_url: String,
    pub headers: Vec<(String, String)>,
    pub content_type: Option<String>,
    pub charset: Option<String>,
    /// Captured payload bytes, possibly redacted by `send_for_display`.
    pub body: Vec<u8>,
    /// Length of the captured payload before display redaction.
    pub captured_bytes: usize,
    /// Bytes delivered by reqwest after any automatic content decoding.
    pub decoded_bytes_observed: usize,
    /// The full body is not in the capture.
    pub truncated: bool,
    /// The body read stopped before EOF because it crossed the transfer limit.
    pub transfer_limited: bool,
}

pub struct BodyPreview<'a> {
    pub text: Cow<'a, str>,
    pub truncated: bool,
}

impl HttpResponse {
    /// Build a bounded UTF-8 or hex preview from this response's capture.
    pub fn body_preview(&self, max_text_bytes: usize) -> BodyPreview<'_> {
        let text = match std::str::from_utf8(&self.body) {
            Ok(text) => Some(text),
            // A capture may end in the middle of a UTF-8 character.
            Err(error) if self.truncated && error.error_len().is_none() => {
                std::str::from_utf8(&self.body[..error.valid_up_to()]).ok()
            }
            Err(_) => None,
        };
        if let Some(text) = text {
            let end = text
                .floor_char_boundary(text.len().min(max_text_bytes.min(MAX_TEXT_PREVIEW_BYTES)));
            return BodyPreview {
                text: Cow::Borrowed(&text[..end]),
                truncated: self.truncated || end < self.body.len(),
            };
        }
        let end = self.body.len().min(MAX_HEX_PREVIEW_BYTES);
        let mut hex = String::from("<non-UTF8 response: hex preview>");
        for row in self.body[..end].chunks(16) {
            hex.push('\n');
            for (index, byte) in row.iter().enumerate() {
                if index > 0 {
                    hex.push(' ');
                }
                let _ = write!(hex, "{byte:02x}");
            }
        }
        BodyPreview {
            text: Cow::Owned(hex),
            truncated: self.truncated || end < self.body.len(),
        }
    }

    pub fn size_summary(&self) -> String {
        let qualifier = if self.transfer_limited {
            "at least "
        } else {
            ""
        };
        format!(
            "{qualifier}{} decoded bytes observed · {} captured",
            self.decoded_bytes_observed, self.captured_bytes,
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RedirectDecision {
    Follow,
    Stop,
    TooMany,
}

pub(crate) fn same_origin(a: &Url, b: &Url) -> bool {
    a.scheme() == b.scheme()
        && a.host_str().is_some()
        && a.host_str() == b.host_str()
        && a.port_or_known_default() == b.port_or_known_default()
}

/// Only follow bounded, same-origin redirects without scheme downgrades or embedded userinfo.
/// Cross-origin and HTTPS-to-HTTP redirects stop before opening a new connection so custom
/// headers (e.g. `X-API-Key`), query secrets, and bodies never leak to third parties.
pub(crate) fn evaluate_redirect(initial: &Url, next: &Url, hops_so_far: usize) -> RedirectDecision {
    if hops_so_far > MAX_REDIRECT_HOPS {
        return RedirectDecision::TooMany;
    }
    if next.scheme() != "http" && next.scheme() != "https" {
        return RedirectDecision::Stop;
    }
    if initial.scheme() == "https" && next.scheme() == "http" {
        return RedirectDecision::Stop;
    }
    if !next.username().is_empty() || next.password().is_some() {
        return RedirectDecision::Stop;
    }
    if !same_origin(initial, next) {
        return RedirectDecision::Stop;
    }
    RedirectDecision::Follow
}

fn url_contains_secret(raw: &str, secret_values: &[&str]) -> bool {
    if secret_values.is_empty() {
        return false;
    }
    let decoded = percent_decode(&raw.replace('+', "%2B"));
    let form_decoded = percent_decode(raw);
    secret_values.iter().any(|secret| {
        !secret.is_empty()
            && (raw.contains(secret) || decoded.contains(secret) || form_decoded.contains(secret))
    })
}

pub(crate) fn sanitize_reqwest_error(
    err: reqwest::Error,
    secret_values: &[&str],
) -> reqwest::Error {
    let has_sensitive_url = err.url().is_some_and(|url| {
        url.query().is_some()
            || !url.username().is_empty()
            || url.password().is_some()
            || url_contains_secret(url.as_str(), secret_values)
    });
    if has_sensitive_url {
        err.without_url()
    } else {
        err
    }
}

/// Returns a redacted summary of active proxy environment variables, if set.
pub fn configured_env_proxy_summary() -> Option<String> {
    for var in [
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        if let Ok(val) = std::env::var(var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(format!("{var}={}", redact_url_secrets(trimmed)));
            }
        }
    }
    None
}

#[derive(Clone)]
pub struct HttpEngine {
    client: Client,
    insecure_client: Arc<OnceLock<Client>>,
    session: Option<Arc<ChainSession>>,
    attempt: Option<Arc<OnceLock<Instant>>>,
}

struct ChainSession {
    origins: Vec<Url>,
    cookies: Arc<Jar>,
}

struct DownloadTemp(Option<tempfile::TempPath>);

impl DownloadTemp {
    fn persist_noclobber(mut self, destination: &Path) -> Result<(), io::Error> {
        let temp = self.0.take().expect("download temp path");
        temp.persist_noclobber(destination)
            .map_err(|error| error.error)
    }
}

impl Drop for DownloadTemp {
    fn drop(&mut self) {
        let Some(temp) = self.0.take() else {
            return;
        };
        let path = temp.to_path_buf();
        if temp.close().is_ok() {
            return;
        }
        // On Windows, an in-flight async file write on the blocking pool can
        // transiently hold the handle open when a download future is dropped.
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn_blocking(move || {
                for _ in 0..20 {
                    match std::fs::remove_file(&path) {
                        Ok(()) => break,
                        Err(err) if err.kind() == io::ErrorKind::NotFound => break,
                        Err(_) => std::thread::sleep(Duration::from_millis(5)),
                    }
                }
            });
        }
    }
}

pub(crate) fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

impl HttpEngine {
    fn build_client(
        verify_tls: bool,
        session: Option<&ChainSession>,
        uploading: bool,
    ) -> Result<Client, reqwest::Error> {
        let chain = session.is_some();
        let policy = reqwest::redirect::Policy::custom(move |attempt| {
            if uploading {
                return if chain {
                    attempt.error("file upload redirect is not allowed")
                } else {
                    attempt.stop()
                };
            }
            let Some(initial) = attempt.previous().first() else {
                return attempt.stop();
            };
            match evaluate_redirect(initial, attempt.url(), attempt.previous().len()) {
                RedirectDecision::Follow => attempt.follow(),
                RedirectDecision::Stop if chain => attempt.error("blocked chain redirect"),
                RedirectDecision::Stop => attempt.stop(),
                RedirectDecision::TooMany => attempt.error("too many redirects"),
            }
        });
        let mut builder = Client::builder().referer(false).redirect(policy);
        if let Some(session) = session {
            builder = builder.cookie_provider(Arc::clone(&session.cookies));
        }
        if chain || uploading {
            builder = builder.retry(reqwest::retry::never());
        }
        if !verify_tls {
            builder = builder.danger_accept_invalid_certs(true);
        }
        builder.build()
    }

    pub fn new() -> Result<Self, HttpError> {
        let client = Self::build_client(true, None, false)?;
        Ok(Self {
            client,
            insecure_client: Arc::new(OnceLock::new()),
            session: None,
            attempt: None,
        })
    }

    /// Creates an isolated session. Create a fresh engine for each chain run.
    /// Explicit Cookie headers override the jar for that request. Trust adds
    /// direct request destinations; it does not allow cross-origin redirects.
    pub fn for_chain(primary_origin: &str, trusted_origins: &[String]) -> Result<Self, HttpError> {
        let origins = std::iter::once(primary_origin)
            .chain(trusted_origins.iter().map(String::as_str))
            .map(|origin| {
                Url::parse(origin)
                    .ok()
                    .filter(|url| {
                        matches!(url.scheme(), "https" | "http")
                            && url.host_str().is_some()
                            && url.username().is_empty()
                            && url.password().is_none()
                            && url.path() == "/"
                            && url.query().is_none()
                            && url.fragment().is_none()
                    })
                    .ok_or(HttpError::InvalidChainOrigin)
            })
            .collect::<Result<Vec<_>, _>>()?;
        if origins[0].scheme() == "https" && origins.iter().any(|url| url.scheme() == "http") {
            return Err(HttpError::InvalidChainOrigin);
        }
        Self::chain_session(origins)
    }

    pub(crate) fn isolated_cookies(&self) -> Result<Self, HttpError> {
        let session = self.session.as_ref().ok_or(HttpError::InvalidChainOrigin)?;
        Self::chain_session(session.origins.clone())
    }

    fn chain_session(origins: Vec<Url>) -> Result<Self, HttpError> {
        let session = Arc::new(ChainSession {
            origins,
            cookies: Arc::new(Jar::default()),
        });
        let client = Self::build_client(true, Some(&session), false)?;
        Ok(Self {
            client,
            insecure_client: Arc::new(OnceLock::new()),
            session: Some(session),
            attempt: None,
        })
    }

    /// Attach a one-shot marker that records when a validated request is handed
    /// to the HTTP client. Intended for a cloned engine used for a single send.
    pub fn with_attempt_marker(mut self, marker: Arc<OnceLock<Instant>>) -> Self {
        self.attempt = Some(marker);
        self
    }

    /// The only code path that performs network I/O. Nothing is sent until
    /// this method is explicitly called by the user.
    pub async fn send(
        &self,
        request: &ApiRequest,
        variables: &BTreeMap<String, String>,
    ) -> Result<HttpResponse, HttpError> {
        let empty_unresolved = BTreeMap::new();
        self.send_inner(request, variables, &empty_unresolved, &[], false, None)
            .await
    }

    /// Executes `request` with resolved plain and secret variables, reporting
    /// unresolved secret failures clearly and stripping secret values from error URLs.
    pub async fn send_with_secrets(
        &self,
        request: &ApiRequest,
        resolved: &ResolvedVariables,
    ) -> Result<HttpResponse, HttpError> {
        self.send_resolved(request, resolved, false).await
    }

    /// Send normally, but mask credentials in response content intended for display.
    pub async fn send_for_display(
        &self,
        request: &ApiRequest,
        resolved: &ResolvedVariables,
    ) -> Result<HttpResponse, HttpError> {
        self.send_resolved(request, resolved, true).await
    }

    async fn send_resolved(
        &self,
        request: &ApiRequest,
        resolved: &ResolvedVariables,
        redact_content: bool,
    ) -> Result<HttpResponse, HttpError> {
        let secret_values = resolved.secret_values();
        self.send_inner(
            request,
            &resolved.values,
            &resolved.unresolved_secrets,
            &secret_values,
            redact_content,
            None,
        )
        .await
    }

    /// Stream a successful response to a new file. Bytes are unredacted and
    /// reflect reqwest's automatic content decoding. Dropping the future before
    /// publication closes and removes the temporary file.
    pub async fn download(
        &self,
        request: &ApiRequest,
        resolved: &ResolvedVariables,
        destination: &Path,
    ) -> Result<usize, HttpError> {
        self.download_with_metadata(request, resolved, destination)
            .await
            .map(|(_, bytes)| bytes)
    }

    /// Return the response status and the decoded byte count of a saved download.
    pub async fn download_with_metadata(
        &self,
        request: &ApiRequest,
        resolved: &ResolvedVariables,
        destination: &Path,
    ) -> Result<(u16, usize), HttpError> {
        let destination_buf = destination.to_path_buf();
        let (file, temp_path) = tokio::task::spawn_blocking(move || {
            match destination_buf.symlink_metadata() {
                Ok(_) => {
                    return Err(io::Error::from(io::ErrorKind::AlreadyExists));
                }
                Err(error) if error.kind() != io::ErrorKind::NotFound => {
                    return Err(error);
                }
                Err(_) => {}
            }
            let parent = destination_buf
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            tempfile::Builder::new()
                .prefix(".fastman-download-")
                .tempfile_in(parent)
                .map(tempfile::NamedTempFile::into_parts)
        })
        .await
        .map_err(|error| HttpError::DownloadFile(io::Error::other(error)))?
        .map_err(HttpError::DownloadFile)?;
        // Declare temp guard before `output` so `output` drops before cleanup on cancellation.
        let temp_guard = DownloadTemp(Some(temp_path));
        let mut output = tokio::fs::File::from_std(file);
        let secrets = resolved.secret_values();
        let metadata = tokio::time::timeout(request_timeout_for(request), async {
            let response = self
                .send_inner(
                    request,
                    &resolved.values,
                    &resolved.unresolved_secrets,
                    &secrets,
                    false,
                    Some(&mut output),
                )
                .await?;
            output.flush().await.map_err(HttpError::DownloadFile)?;
            Ok::<_, HttpError>((response.status, response.decoded_bytes_observed))
        })
        .await
        .map_err(|_| HttpError::DownloadTimeout)??;
        drop(output);
        let destination_buf = destination.to_path_buf();
        tokio::task::spawn_blocking(move || temp_guard.persist_noclobber(&destination_buf))
            .await
            .map_err(|error| HttpError::DownloadFile(io::Error::other(error)))?
            .map_err(HttpError::DownloadFile)?;
        Ok(metadata)
    }

    pub(crate) fn resolve_url(
        &self,
        request: &ApiRequest,
        variables: &BTreeMap<String, String>,
        unresolved_secrets: &BTreeMap<String, String>,
    ) -> Result<Url, HttpError> {
        let mut url_text =
            interpolate_resolved(&request.url, variables, unresolved_secrets)?.into_owned();
        if !request.path_params.is_empty() {
            let mut resolved_path = Vec::with_capacity(request.path_params.len());
            for item in &request.path_params {
                if item.enabled && !item.key.trim().is_empty() {
                    let value = interpolate_resolved(&item.value, variables, unresolved_secrets)?;
                    resolved_path.push(KeyValue::new(item.key.trim(), value.into_owned()));
                }
            }
            url_text = crate::template::substitute_path_params(&url_text, &resolved_path, true);
        }
        let url = Url::parse(&url_text).map_err(|e| HttpError::InvalidUrl(e.to_string()))?;
        if url.scheme() != "https" && url.scheme() != "http" {
            return Err(HttpError::InvalidUrl(
                "Only HTTP and HTTPS are supported".into(),
            ));
        }
        if let Some(session) = &self.session
            && (!url.username().is_empty()
                || url.password().is_some()
                || !session
                    .origins
                    .iter()
                    .any(|origin| same_origin(origin, &url)))
        {
            return Err(HttpError::ChainDestination);
        }
        Ok(url)
    }

    async fn send_inner(
        &self,
        request: &ApiRequest,
        variables: &BTreeMap<String, String>,
        unresolved_secrets: &BTreeMap<String, String>,
        secret_values: &[&str],
        redact_content: bool,
        mut output: Option<&mut tokio::fs::File>,
    ) -> Result<HttpResponse, HttpError> {
        if !request.protocol.is_http() {
            return Err(HttpError::Protocol(
                "use the ws/sse session commands for WebSocket and SSE requests",
            ));
        }
        if !is_valid_http_method(&request.method) {
            return Err(HttpError::Method(request.method.clone()));
        }
        let method = Method::from_bytes(request.method.as_bytes())
            .map_err(|_| HttpError::Method(request.method.clone()))?;
        let mut url = self.resolve_url(request, variables, unresolved_secrets)?;
        let mut query_credential = None;
        if request
            .params
            .iter()
            .any(|item| item.enabled && !item.key.trim().is_empty())
            || matches!(request.auth, Auth::ApiKeyQuery { .. })
        {
            let mut pairs = url.query_pairs_mut();
            for item in &request.params {
                if item.enabled && !item.key.trim().is_empty() {
                    pairs.append_pair(
                        &interpolate_resolved(&item.key, variables, unresolved_secrets)?,
                        &interpolate_resolved(&item.value, variables, unresolved_secrets)?,
                    );
                }
            }
            if let Auth::ApiKeyQuery { name, value } = &request.auth {
                let key_text = interpolate_resolved(name, variables, unresolved_secrets)?;
                let key = key_text.trim();
                if key.is_empty() {
                    return Err(HttpError::EmptyApiKeyParam);
                }
                let value = interpolate_resolved(value, variables, unresolved_secrets)?;
                pairs.append_pair(key, &value);
                query_credential = Some(value.into_owned());
            }
        }
        let mut credentials = Vec::new();
        credentials.extend(query_credential);
        credentials.extend(
            url.query_pairs()
                .filter(|(key, _)| is_sensitive_param_name(key))
                .map(|(_, value)| value.into_owned()),
        );

        let resolved_api_key_header = match &request.auth {
            Auth::ApiKeyHeader { name, value } => {
                let name_text = interpolate_resolved(name, variables, unresolved_secrets)?;
                let trimmed = name_text.trim();
                if trimmed.is_empty() {
                    return Err(HttpError::HeaderName("API key header name is empty".into()));
                }
                let header_name = HeaderName::from_bytes(trimmed.as_bytes())
                    .map_err(|_| HttpError::HeaderName(name.clone()))?;
                let value_text = interpolate_resolved(value, variables, unresolved_secrets)?;
                let header_value = HeaderValue::from_str(&value_text)
                    .map_err(|_| HttpError::HeaderValue(name.clone()))?;
                credentials.push(value_text.into_owned());
                Some((header_name, header_value))
            }
            _ => None,
        };

        let auth_header_name: Option<HeaderName> = match &request.auth {
            Auth::Basic { .. } | Auth::Bearer { .. } => Some(AUTHORIZATION),
            Auth::ApiKeyHeader { .. } => resolved_api_key_header.as_ref().map(|(k, _)| k.clone()),
            Auth::None | Auth::ApiKeyQuery { .. } => None,
        };

        let mut header_map = HeaderMap::new();
        for header in &request.headers {
            if !header.enabled || header.key.trim().is_empty() {
                continue;
            }
            let name_text = interpolate_resolved(&header.key, variables, unresolved_secrets)?;
            let name = HeaderName::from_bytes(name_text.trim().as_bytes())
                .map_err(|_| HttpError::HeaderName(header.key.clone()))?;
            if self.session.is_some() && name == reqwest::header::HOST {
                return Err(HttpError::ChainDestination);
            }
            if auth_header_name.as_ref() == Some(&name) {
                continue;
            }
            let value_text = interpolate_resolved(&header.value, variables, unresolved_secrets)?;
            let value = HeaderValue::from_str(&value_text)
                .map_err(|_| HttpError::HeaderValue(header.key.clone()))?;
            if is_sensitive_header_name(name.as_str()) {
                if name == reqwest::header::COOKIE {
                    credentials.extend(value_text.split(';').filter_map(|pair| {
                        pair.split_once('=')
                            .map(|(_, value)| value.trim().to_owned())
                    }));
                } else if name == AUTHORIZATION
                    && let Some((_, credential)) = value_text.split_once(' ')
                {
                    credentials.push(credential.trim().to_owned());
                }
                credentials.push(value_text.into_owned());
            }
            if name == CONTENT_TYPE || name == AUTHORIZATION {
                header_map.insert(name, value);
            } else {
                header_map.append(name, value);
            }
        }

        if let Some(session) = &self.session {
            if auth_header_name
                .as_ref()
                .is_some_and(|name| name == reqwest::header::HOST)
            {
                return Err(HttpError::ChainDestination);
            }
            if !header_map.contains_key(reqwest::header::COOKIE)
                && let Some(cookies) = session.cookies.cookies(&url)
                && let Ok(cookies) = cookies.to_str()
            {
                credentials.extend(cookies.split(';').filter_map(|pair| {
                    pair.split_once('=')
                        .map(|(_, value)| value.trim().to_owned())
                }));
            }
        }
        let has_header = |name: HeaderName| {
            header_map.contains_key(&name) || auth_header_name.as_ref() == Some(&name)
        };
        let uploading = request.body.has_upload_file();
        let multipart = matches!(&request.body, HttpBody::Multipart(_));
        if (multipart || uploading || matches!(&request.body, HttpBody::Bytes(_)))
            && (has_header(CONTENT_LENGTH) || has_header(TRANSFER_ENCODING))
        {
            return Err(HttpError::Upload(
                "body framing headers are generated automatically",
            ));
        }
        if uploading && has_header(HOST) {
            return Err(HttpError::Upload(
                "file uploads do not allow a custom Host header",
            ));
        }
        let has_content_type = header_map.contains_key(CONTENT_TYPE);
        let has_binary_content_type = has_header(CONTENT_TYPE);
        if multipart && has_header(CONTENT_TYPE) {
            return Err(HttpError::Upload(
                "remove the top-level Content-Type header for multipart",
            ));
        }
        let upload_root = uploading.then(|| approved_root(&url)).transpose()?;
        let upload_client;
        let timeout = request_timeout_for(request);
        let client = if uploading {
            upload_client = Self::build_client(request.verify_tls, self.session.as_deref(), true)?;
            &upload_client
        } else if request.verify_tls {
            &self.client
        } else if let Some(cached) = self.insecure_client.get() {
            cached
        } else {
            let built = Self::build_client(false, self.session.as_deref(), false)?;
            self.insecure_client.get_or_init(|| built)
        };
        let mut builder = client.request(method, url).headers(header_map);
        if output.is_none() {
            builder = builder.timeout(timeout);
        }

        builder = match &request.auth {
            Auth::None | Auth::ApiKeyQuery { .. } => builder,
            Auth::Basic { username, password } => {
                let username = interpolate_resolved(username, variables, unresolved_secrets)?;
                let password = interpolate_resolved(password, variables, unresolved_secrets)?;
                let builder = builder.basic_auth(username.as_ref(), Some(password.as_ref()));
                let encoded = encode_base64(format!("{username}:{password}").as_bytes());
                if !encoded.is_empty() {
                    credentials.push(encoded);
                }
                credentials.push(password.into_owned());
                builder
            }
            Auth::Bearer { token } => {
                let token = interpolate_resolved(token, variables, unresolved_secrets)?;
                let builder = builder.bearer_auth(token.as_ref());
                credentials.push(token.into_owned());
                builder
            }
            Auth::ApiKeyHeader { .. } => {
                if let Some((header_name, header_value)) = resolved_api_key_header {
                    builder.header(header_name, header_value)
                } else {
                    builder
                }
            }
        };

        builder = match &request.body {
            HttpBody::None => builder,
            HttpBody::Text(text) => builder
                .body(interpolate_resolved(text, variables, unresolved_secrets)?.into_owned()),
            HttpBody::Json(text) => {
                if !has_content_type {
                    builder = builder.header(CONTENT_TYPE, "application/json");
                }
                builder
                    .body(interpolate_resolved(text, variables, unresolved_secrets)?.into_owned())
            }
            HttpBody::FormUrlEncoded(rows) => {
                let data = expand_pairs(rows, variables, unresolved_secrets)?;
                if has_content_type {
                    let mut dummy = Url::parse("http://localhost").expect("static URL");
                    {
                        let mut qp = dummy.query_pairs_mut();
                        for (k, v) in &data {
                            qp.append_pair(k, v);
                        }
                    }
                    builder.body(dummy.query().unwrap_or("").to_owned())
                } else {
                    builder.form(&data)
                }
            }
            HttpBody::Bytes(bytes) => {
                if !has_binary_content_type {
                    builder = builder.header(CONTENT_TYPE, "application/octet-stream");
                }
                builder.body(bytes.clone())
            }
            HttpBody::File(spec) => {
                if !has_binary_content_type {
                    builder = builder.header(CONTENT_TYPE, "application/octet-stream");
                }
                builder.header(CONTENT_LENGTH, spec.length).body(
                    file_body(upload_root.as_deref().expect("approved file body"), spec).await?,
                )
            }
            HttpBody::Multipart(parts) => {
                if parts.is_empty() || parts.len() > 128 {
                    return Err(HttpError::Upload("multipart requires 1 to 128 parts"));
                }
                let mut form = Form::new();
                for part in parts {
                    if !valid_part_label(&part.name) {
                        return Err(HttpError::Upload("invalid multipart part name"));
                    }
                    let mut payload = match &part.value {
                        MultipartValue::Text { text } => Part::text(
                            interpolate_resolved(text, variables, unresolved_secrets)?.into_owned(),
                        ),
                        MultipartValue::File { file, filename } => {
                            let filename = filename.as_deref().unwrap_or(&file.name);
                            if !valid_part_label(filename) || filename.contains(['/', '\\']) {
                                return Err(HttpError::Upload("invalid multipart filename"));
                            }
                            let root = upload_root.as_deref().expect("approved multipart file");
                            Part::stream_with_length(file_body(root, file).await?, file.length)
                                .file_name(filename.to_owned())
                        }
                    };
                    if let Some(content_type) = &part.content_type {
                        payload = payload
                            .mime_str(content_type)
                            .map_err(|_| HttpError::Upload("invalid multipart content type"))?;
                    }
                    form = form.part(part.name.clone(), payload);
                }
                builder.multipart(form)
            }
        };
        let mut display_secrets = secret_values.to_vec();
        display_secrets.extend(credentials.iter().map(String::as_str));
        let prepared = builder
            .build()
            .map_err(|err| sanitize_reqwest_error(err, &display_secrets))?;
        let started = Instant::now();
        if let Some(marker) = &self.attempt {
            let _ = marker.set(started);
        }
        let mut response = client
            .execute(prepared)
            .await
            .map_err(|err| sanitize_reqwest_error(err, &display_secrets))?;
        let headers_received = Instant::now();
        let ttfb_ms = headers_received
            .saturating_duration_since(started)
            .as_millis();
        let status = response.status();
        if output.is_some() && !status.is_success() {
            return Err(HttpError::DownloadStatus(status.as_u16()));
        }
        let display_url = redact_url_secrets(response.url().as_str());
        let final_url = if url_contains_secret(&display_url, &display_secrets) {
            "<REDACTED>".to_owned()
        } else {
            display_url
        };
        let headers: Vec<_> = response
            .headers()
            .iter()
            .map(|(k, v)| {
                let value = v.to_str().unwrap_or("<binary>");
                let value = if redact_content
                    && (is_sensitive_header_name(k.as_str())
                        || contains_secret(value, &display_secrets))
                {
                    "<REDACTED>"
                } else {
                    value
                };
                (k.to_string(), value.to_owned())
            })
            .collect();
        let content_type = headers
            .iter()
            .find(|(name, value)| {
                name == CONTENT_TYPE.as_str() && value != "<REDACTED>" && value != "<binary>"
            })
            .map(|(_, value)| value.clone());
        let charset = content_type
            .as_deref()
            .and_then(|value| value.parse::<mime::Mime>().ok())
            .and_then(|value| {
                value
                    .get_param(mime::CHARSET)
                    .map(|param| param.as_str().to_owned())
            });
        let mut body = Vec::new();
        let mut decoded_bytes_observed = 0;
        let mut transfer_limited = false;
        // reqwest's timeout covers headers and body. Its enabled decoders remove
        // Content-Length for decoded responses; chunk lengths are not wire sizes.
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|err| sanitize_reqwest_error(err, &display_secrets))?
        {
            decoded_bytes_observed += chunk.len();
            if let Some(file) = &mut output {
                if decoded_bytes_observed > MAX_DOWNLOAD_BYTES {
                    return Err(HttpError::DownloadLimit);
                }
                file.write_all(&chunk)
                    .await
                    .map_err(HttpError::DownloadFile)?;
                continue;
            }
            if decoded_bytes_observed > MAX_TRANSFER_BYTES {
                transfer_limited = true;
                break;
            }
            let take = chunk.len().min(MAX_CAPTURE_BYTES - body.len());
            let needed = body.len() + take;
            if needed > body.capacity() {
                let capacity = needed
                    .max(body.capacity() * 2)
                    .clamp(8192, MAX_CAPTURE_BYTES);
                body.reserve_exact(capacity - body.len());
            }
            body.extend_from_slice(&chunk[..take]);
        }
        let body_finished = Instant::now();
        let body_read_ms = body_finished
            .saturating_duration_since(headers_received)
            .as_millis();
        let elapsed_ms = body_finished.saturating_duration_since(started).as_millis();
        let captured_bytes = body.len();
        let truncated = decoded_bytes_observed > captured_bytes;
        if redact_content && !display_secrets.is_empty() {
            body = redact_response_body(body, &display_secrets);
        }
        Ok(HttpResponse {
            status: status.as_u16(),
            reason: status.canonical_reason().unwrap_or("").to_owned(),
            ttfb_ms,
            body_read_ms,
            elapsed_ms,
            final_url,
            headers,
            content_type,
            charset,
            body,
            captured_bytes,
            decoded_bytes_observed,
            truncated,
            transfer_limited,
        })
    }
}

pub(crate) fn request_timeout_for(request: &ApiRequest) -> Duration {
    Duration::from_millis(request.timeout_ms.clamp(100, 300_000))
}

fn contains_secret(text: &str, secrets: &[&str]) -> bool {
    secrets
        .iter()
        .any(|secret| !secret.is_empty() && text.contains(secret))
}

fn redact_response_body(body: Vec<u8>, secrets: &[&str]) -> Vec<u8> {
    let Ok(text) = std::str::from_utf8(&body) else {
        // Check original bytes before any caller can turn them into hex.
        if body
            .utf8_chunks()
            .any(|chunk| contains_secret(chunk.valid(), secrets))
        {
            return b"<REDACTED>".to_vec();
        }
        return body;
    };
    if !contains_secret(text, secrets) {
        return body;
    }
    if secrets
        .iter()
        .any(|secret| secret.contains('\n') && text.contains(secret))
    {
        return b"<REDACTED>".to_vec();
    }
    let mut redacted = String::new();
    for line in text.split_inclusive('\n') {
        let replacement = if !contains_secret(line, secrets) {
            line
        } else if line.ends_with('\n') {
            "<REDACTED>\n"
        } else {
            "<REDACTED>"
        };
        if redacted.len() + replacement.len() > MAX_CAPTURE_BYTES {
            return b"<REDACTED>".to_vec();
        }
        redacted.push_str(replacement);
    }
    redacted.into_bytes()
}

type ExpandedPairs<'a> = Vec<(Cow<'a, str>, Cow<'a, str>)>;

fn expand_pairs<'a>(
    items: &'a [KeyValue],
    variables: &'a BTreeMap<String, String>,
    unresolved_secrets: &'a BTreeMap<String, String>,
) -> Result<ExpandedPairs<'a>, HttpError> {
    items
        .iter()
        .filter(|item| item.enabled && !item.key.trim().is_empty())
        .map(|item| {
            Ok((
                interpolate_resolved(&item.key, variables, unresolved_secrets)?,
                interpolate_resolved(&item.value, variables, unresolved_secrets)?,
            ))
        })
        .collect()
}

pub(crate) fn interpolate_resolved<'a>(
    input: &'a str,
    variables: &'a BTreeMap<String, String>,
    unresolved_secrets: &'a BTreeMap<String, String>,
) -> Result<Cow<'a, str>, HttpError> {
    crate::template::expand(
        input,
        |name, _| {
            let name = name.ok_or(HttpError::UnclosedVariable)?;
            if let Some(value) = variables.get(name) {
                Ok(value.as_str())
            } else if let Some(reason) = unresolved_secrets.get(name) {
                Err(HttpError::UnresolvedSecret {
                    name: name.to_owned(),
                    reason: reason.clone(),
                })
            } else {
                Err(HttpError::MissingVariable(name.to_owned()))
            }
        },
        || HttpError::InterpolatedTooLarge(MAX_INTERPOLATED_BYTES),
    )
}

/// Single-pass substitution; values are not recursively interpreted and total
/// output length is bounded to prevent memory exhaustion bombs.
pub fn interpolate(input: &str, variables: &BTreeMap<String, String>) -> Result<String, HttpError> {
    interpolate_resolved(input, variables, &BTreeMap::new()).map(Cow::into_owned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    #[test]
    fn interpolation_is_single_pass_and_rejects_unknowns_and_bombs() {
        let vars = BTreeMap::from([
            ("host".to_string(), "https://example.com".to_string()),
            ("nested".to_string(), "{{host}}".to_string()),
            ("big".to_string(), "x".repeat(1024 * 1024)),
        ]);
        assert_eq!(
            interpolate("{{host}}/v1", &vars).unwrap(),
            "https://example.com/v1"
        );
        assert_eq!(interpolate("{{nested}}", &vars).unwrap(), "{{host}}");
        assert!(matches!(
            interpolate("{{unknown}}", &vars),
            Err(HttpError::MissingVariable(_))
        ));
        assert!(matches!(
            interpolate("{{host", &vars),
            Err(HttpError::UnclosedVariable)
        ));
        let bomb = "{{big}}".repeat(5);
        assert!(matches!(
            interpolate(&bomb, &vars),
            Err(HttpError::InterpolatedTooLarge(_))
        ));
    }

    #[test]
    fn redirect_policy_enforces_same_origin_scheme_port_and_hop_limit() {
        let https_origin = Url::parse("https://api.example.com/v1/login").unwrap();
        let same = Url::parse("https://api.example.com:443/v2/next").unwrap();
        let diff_port = Url::parse("https://api.example.com:8443/v2").unwrap();
        let diff_host = Url::parse("https://evil.example/steal").unwrap();
        let downgrade = Url::parse("http://api.example.com/v2").unwrap();
        let userinfo = Url::parse("https://user:pass@api.example.com/v2").unwrap();
        let file_url = Url::parse("file:///etc/passwd").unwrap();

        assert_eq!(
            evaluate_redirect(&https_origin, &same, 1),
            RedirectDecision::Follow
        );
        assert_eq!(
            evaluate_redirect(&https_origin, &same, 10),
            RedirectDecision::Follow
        );
        assert_eq!(
            evaluate_redirect(&https_origin, &same, 11),
            RedirectDecision::TooMany
        );
        assert_eq!(
            evaluate_redirect(&https_origin, &diff_port, 1),
            RedirectDecision::Stop
        );
        assert_eq!(
            evaluate_redirect(&https_origin, &diff_host, 1),
            RedirectDecision::Stop
        );
        assert_eq!(
            evaluate_redirect(&https_origin, &downgrade, 1),
            RedirectDecision::Stop
        );
        assert_eq!(
            evaluate_redirect(&https_origin, &userinfo, 1),
            RedirectDecision::Stop
        );
        assert_eq!(
            evaluate_redirect(&https_origin, &file_url, 1),
            RedirectDecision::Stop
        );
    }

    #[tokio::test]
    async fn localhost_http_roundtrip() {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (mut conn, _) = server.accept().await.unwrap();
            let mut buffer = [0u8; 4096];
            let _ = conn.read(&mut buffer).await.unwrap();
            conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .unwrap();
        });
        let mut request = ApiRequest::new("GET", "Local test", format!("http://{addr}/ping"));
        request.params.push(KeyValue::new("check", "yes"));
        let response = HttpEngine::new()
            .unwrap()
            .send(&request, &BTreeMap::new())
            .await
            .unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"ok");
        assert!(response.final_url.contains("check=yes"));
        task.await.unwrap();
    }

    #[tokio::test]
    async fn chain_cookies_are_scoped_and_isolated() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            for (path, expected_cookie, set_cookie) in [
                ("/login", None, Some("session=fixture; Path=/api")),
                ("/api", Some("session=fixture"), None),
                ("/outside", None, None),
                ("/api", Some("manual=fixture"), None),
                ("/api", None, None),
                (
                    "/api",
                    Some("session=fixture"),
                    Some("session=; Path=/api; Max-Age=0"),
                ),
                ("/api", None, None),
            ] {
                let (mut conn, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    request.push(conn.read_u8().await.unwrap());
                }
                let request = std::str::from_utf8(&request).unwrap();
                assert!(request.starts_with(&format!("GET {path} HTTP/")));
                assert_eq!(
                    request
                        .lines()
                        .find_map(|line| line.strip_prefix("cookie: ")),
                    expected_cookie
                );
                let header =
                    set_cookie.map_or(String::new(), |value| format!("Set-Cookie: {value}\r\n"));
                conn.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\n{header}Content-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            }
        });
        let session = HttpEngine::for_chain(&origin, &[]).unwrap();
        let isolated = HttpEngine::for_chain(&origin, &[]).unwrap();
        for (engine, path, verify_tls, manual) in [
            (&session, "/login", true, false),
            (&session, "/api", false, false),
            (&session, "/outside", true, false),
            (&session, "/api", true, true),
            (&isolated, "/api", true, false),
            (&session, "/api", true, false),
            (&session, "/api", true, false),
        ] {
            let mut request = ApiRequest::new("GET", "Cookie fixture", format!("{origin}{path}"));
            request.verify_tls = verify_tls;
            if manual {
                request
                    .headers
                    .push(KeyValue::new("Cookie", "manual=fixture"));
            }
            engine.send(&request, &BTreeMap::new()).await.unwrap();
        }
        server.await.unwrap();
    }

    #[test]
    fn chain_cookie_domain_and_secure_rules() {
        let session = HttpEngine::for_chain("https://api.example.com", &[]).unwrap();
        let jar = &session.session.as_ref().unwrap().cookies;
        let source = Url::parse("https://api.example.com/").unwrap();
        jar.add_cookie_str("host=fixture; Secure", &source);
        jar.add_cookie_str("domain=fixture; Domain=example.com; Secure", &source);
        jar.add_cookie_str("foreign=fixture; Domain=other.example", &source);
        let sibling = Url::parse("https://www.example.com/").unwrap();
        let insecure = Url::parse("http://api.example.com/").unwrap();
        let foreign = Url::parse("https://other.example/").unwrap();
        assert_eq!(jar.cookies(&sibling).unwrap(), "domain=fixture");
        assert!(jar.cookies(&insecure).is_none());
        assert!(jar.cookies(&foreign).is_none());
        assert!(
            jar.cookies(&source)
                .unwrap()
                .to_str()
                .unwrap()
                .contains("host=fixture")
        );
    }

    #[tokio::test]
    async fn chain_blocks_unapproved_resolved_origin_before_connecting() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let destination = format!("http://{}", listener.local_addr().unwrap());
        let session = HttpEngine::for_chain("http://localhost", &[]).unwrap();
        let request = ApiRequest::new("GET", "Origin fixture", "{{target}}/?token={{token}}");
        let variables = BTreeMap::from([
            ("target".into(), destination.clone()),
            ("token".into(), "fixture".into()),
        ]);
        assert!(matches!(
            session.send(&request, &variables).await,
            Err(HttpError::ChainDestination)
        ));
        let session = HttpEngine::for_chain("http://localhost", &[destination]).unwrap();
        let server = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(conn.read_u8().await.unwrap());
            }
            assert!(request.starts_with(b"GET /?token=fixture HTTP/"));
            conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
        });
        assert_eq!(
            session.send(&request, &variables).await.unwrap().status,
            200
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn query_credentials_reach_server_but_not_display_url() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut bytes = [0; 4096];
            let len = conn.read(&mut bytes).await.unwrap();
            let request = std::str::from_utf8(&bytes[..len]).unwrap();
            assert!(request.starts_with("GET /?custom=caf%C3%A9%2Bkey HTTP/"));
            conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
        });
        let mut request = ApiRequest::new("GET", "Query key", format!("http://{addr}/"));
        request.auth = Auth::ApiKeyQuery {
            name: "custom".into(),
            value: "café+key".into(),
        };
        let response = HttpEngine::new()
            .unwrap()
            .send_for_display(&request, &ResolvedVariables::default())
            .await
            .unwrap();
        assert_eq!(response.final_url, "<REDACTED>");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn display_masks_echoed_header_and_cookie_credentials() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut bytes = [0; 4096];
            let len = conn.read(&mut bytes).await.unwrap();
            let request = std::str::from_utf8(&bytes[..len]).unwrap();
            assert!(request.contains("x-custom: test-header-key\r\n"));
            assert!(request.contains("cookie: session=test-cookie-key\r\n"));
            let body = "ok\ntest-header-key\ntest-cookie-key\n";
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nX-Echo: test-header-key\r\nSet-Cookie: session=new-cookie-key; Path=/\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            conn.write_all(response.as_bytes()).await.unwrap();
        });
        let mut request = ApiRequest::new("GET", "Credentials", format!("http://{addr}/"));
        request.auth = Auth::ApiKeyHeader {
            name: "X-Custom".into(),
            value: "test-header-key".into(),
        };
        request
            .headers
            .push(KeyValue::new("Cookie", "session=test-cookie-key"));
        let response = HttpEngine::new()
            .unwrap()
            .send_for_display(&request, &ResolvedVariables::default())
            .await
            .unwrap();
        assert_eq!(response.body, b"ok\n<REDACTED>\n<REDACTED>\n");
        for name in ["x-echo", "set-cookie"] {
            assert!(
                response
                    .headers
                    .contains(&(name.into(), "<REDACTED>".into()))
            );
        }
        server.await.unwrap();
    }

    #[tokio::test]
    async fn cross_origin_redirects_do_not_leak_custom_api_keys() {
        for status in [301u16, 302, 303, 307, 308] {
            let target_hits = Arc::new(AtomicUsize::new(0));
            let target_hits_bg = Arc::clone(&target_hits);
            let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let target_addr = target.local_addr().unwrap();
            let target_task = tokio::spawn(async move {
                while let Ok((mut conn, _)) = target.accept().await {
                    target_hits_bg.fetch_add(1, Ordering::SeqCst);
                    let mut buf = [0u8; 1024];
                    let _ = conn.read(&mut buf).await;
                    let _ = conn
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                        .await;
                }
            });

            let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let origin_addr = origin.local_addr().unwrap();
            let origin_task = tokio::spawn(async move {
                let (mut conn, _) = origin.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let _ = conn.read(&mut buf).await.unwrap();
                let reply = format!(
                    "HTTP/1.1 {status} Redirect\r\nLocation: http://{target_addr}/collect\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                conn.write_all(reply.as_bytes()).await.unwrap();
            });

            let mut request = ApiRequest::new(
                "POST",
                "Redirect test",
                format!("http://{origin_addr}/start"),
            );
            request
                .headers
                .push(KeyValue::new("X-API-Key", "secret-hdr"));
            request.auth = Auth::ApiKeyQuery {
                name: "api_key".into(),
                value: "secret-qry".into(),
            };
            request.body = HttpBody::Text("secret-body".into());

            let error = HttpEngine::for_chain(
                &format!("http://{origin_addr}"),
                &[format!("http://{target_addr}")],
            )
            .unwrap()
            .send(&request, &BTreeMap::new())
            .await
            .unwrap_err();

            assert!(matches!(error, HttpError::Transport(error) if error.is_redirect()));
            assert_eq!(target_hits.load(Ordering::SeqCst), 0);

            origin_task.await.unwrap();
            target_task.abort();
        }
    }

    #[tokio::test]
    async fn same_origin_redirect_follows_without_referer() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (mut c1, _) = listener.accept().await.unwrap();
            let mut b1 = [0u8; 4096];
            let _ = c1.read(&mut b1).await.unwrap();
            c1.write_all(
                b"HTTP/1.1 302 Found\r\nLocation: /dest\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();

            let (mut c2, _) = listener.accept().await.unwrap();
            let mut b2 = [0u8; 4096];
            let n = c2.read(&mut b2).await.unwrap();
            let second_req = String::from_utf8_lossy(&b2[..n]).to_ascii_lowercase();
            assert!(
                !second_req.contains("referer:"),
                "unexpected referer: {second_req}"
            );
            c2.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndone")
                .await
                .unwrap();
        });

        let mut request = ApiRequest::new("GET", "Same origin", format!("http://{addr}/start"));
        request.auth = Auth::ApiKeyQuery {
            name: "api_key".into(),
            value: "secret".into(),
        };
        let response = HttpEngine::new()
            .unwrap()
            .send(&request, &BTreeMap::new())
            .await
            .unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"done");
        task.await.unwrap();
    }

    #[tokio::test]
    async fn response_timing_splits_ttfb_and_download() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = conn.read(&mut buf).await.unwrap();
            tokio::time::sleep(Duration::from_millis(40)).await;
            conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            conn.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(40)).await;
            conn.write_all(b"payload").await.unwrap();
            conn.flush().await.unwrap();
        });

        let request = ApiRequest::new("GET", "Timing test", format!("http://{addr}/timed"));
        let response = HttpEngine::new()
            .unwrap()
            .send(&request, &BTreeMap::new())
            .await
            .unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"payload");
        assert!(response.ttfb_ms >= 20, "ttfb_ms={}", response.ttfb_ms);
        assert!(
            response.body_read_ms >= 20,
            "body_read_ms={}",
            response.body_read_ms
        );
        assert!(response.ttfb_ms <= response.elapsed_ms);
        assert!(response.body_read_ms <= response.elapsed_ms);
        assert!(response.ttfb_ms + response.body_read_ms <= response.elapsed_ms);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn tls_verify_defaults_strict_and_opt_out_preserves_redirect_policy() {
        assert!(ApiRequest::new("GET", "Default TLS", "https://example.com").verify_tls);
        assert!(
            crate::curl::parse_curl("curl -k https://example.com")
                .unwrap()
                .verify_tls
        );

        let tls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tls_addr = tls_listener.local_addr().unwrap();
        let tls_task = tokio::spawn(async move {
            let (mut conn, _) = tls_listener.accept().await.unwrap();
            let _ = conn.write_all(b"not-tls").await;
        });

        let strict_req = ApiRequest::new("GET", "Strict TLS", format!("https://{tls_addr}/ping"));
        assert!(strict_req.verify_tls);
        let err = HttpEngine::new()
            .unwrap()
            .send(&strict_req, &BTreeMap::new())
            .await
            .unwrap_err();
        assert!(matches!(err, HttpError::Transport(_)));
        tls_task.await.unwrap();

        // Opt-out client still succeeds on plain HTTP and blocks cross-origin redirects.
        let target_hits = Arc::new(AtomicUsize::new(0));
        let target_hits_bg = Arc::clone(&target_hits);
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target.local_addr().unwrap();
        let target_task = tokio::spawn(async move {
            while let Ok((mut conn, _)) = target.accept().await {
                target_hits_bg.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 1024];
                let _ = conn.read(&mut buf).await;
                let _ = conn
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                    .await;
            }
        });

        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let origin_task = tokio::spawn(async move {
            let (mut c1, _) = origin.accept().await.unwrap();
            let mut b1 = [0u8; 4096];
            let _ = c1.read(&mut b1).await.unwrap();
            c1.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .unwrap();

            let (mut c2, _) = origin.accept().await.unwrap();
            let mut b2 = [0u8; 4096];
            let _ = c2.read(&mut b2).await.unwrap();
            let reply = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://{target_addr}/leak\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            c2.write_all(reply.as_bytes()).await.unwrap();
        });

        let engine = HttpEngine::new().unwrap();
        let mut ok_req = ApiRequest::new("GET", "Opt-out ok", format!("http://{origin_addr}/ok"));
        ok_req.verify_tls = false;
        let ok_resp = engine.send(&ok_req, &BTreeMap::new()).await.unwrap();
        assert_eq!(ok_resp.status, 200);
        assert_eq!(ok_resp.body, b"ok");

        let mut redir_req = ApiRequest::new(
            "GET",
            "Opt-out redirect",
            format!("http://{origin_addr}/redirect"),
        );
        redir_req.verify_tls = false;
        let redir_resp = engine.send(&redir_req, &BTreeMap::new()).await.unwrap();
        assert_eq!(redir_resp.status, 302);
        assert_eq!(target_hits.load(Ordering::SeqCst), 0);

        origin_task.await.unwrap();
        target_task.abort();
    }

    #[tokio::test]
    async fn extracted_query_params_roundtrip_over_http_without_double_encoding() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut request_lines = Vec::new();
            for _ in 0..2 {
                let (mut conn, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let n = conn.read(&mut buf).await.unwrap();
                let raw = String::from_utf8_lossy(&buf[..n]);
                let first_line = raw.lines().next().unwrap_or("").to_owned();
                request_lines.push(first_line);
                conn.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                )
                .await
                .unwrap();
            }
            request_lines
        });

        let raw_url = format!(
            "http://{addr}/search?q=hello%20world&q=second&expr=a%2Bb&raw=x%26y%3Dz&uni=caf%C3%A9&tpl={{{{var}}}}&empty=&flag#results"
        );
        let (cleaned_url, params) = crate::security::split_url_query(&raw_url).unwrap();
        assert_eq!(cleaned_url, format!("http://{addr}/search#results"));

        let mut req1 = ApiRequest::new("GET", "Roundtrip query", cleaned_url);
        req1.params = params;
        let vars = BTreeMap::from([("var".to_owned(), "a&b+c".to_owned())]);
        let engine = HttpEngine::new().unwrap();
        let resp1 = engine.send(&req1, &vars).await.unwrap();
        assert_eq!(resp1.status, 200);

        let req2 = ApiRequest::new(
            "GET",
            "Key-only bare query",
            format!("http://{addr}/bare?flag"),
        );
        let resp2 = engine.send(&req2, &BTreeMap::new()).await.unwrap();
        assert_eq!(resp2.status, 200);

        let lines = task.await.unwrap();
        let line1 = &lines[0];
        assert!(!line1.contains("%2520"), "double-encoded space: {line1}");
        assert!(!line1.contains("%252B"), "double-encoded plus: {line1}");
        assert!(!line1.contains("%2526"), "double-encoded amp: {line1}");
        assert!(!line1.contains("%253D"), "double-encoded eq: {line1}");

        let target = line1.split_whitespace().nth(1).unwrap();
        let (_, query_str) = target.split_once('?').unwrap();
        let decoded = crate::security::parse_urlencoded_pairs(query_str);
        assert_eq!(
            decoded,
            vec![
                KeyValue::new("q", "hello world"),
                KeyValue::new("q", "second"),
                KeyValue::new("expr", "a+b"),
                KeyValue::new("raw", "x&y=z"),
                KeyValue::new("uni", "café"),
                KeyValue::new("tpl", "a&b+c"),
                KeyValue::new("empty", ""),
                KeyValue::new("flag", ""),
            ]
        );

        assert!(
            lines[1].starts_with("GET /bare?flag HTTP/"),
            "bare key-only query mutated: {}",
            lines[1]
        );
    }

    #[tokio::test]
    async fn unresolved_secret_errors_only_when_referenced_and_error_urls_strip_path_secrets() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = closed_listener.local_addr().unwrap();
        drop(closed_listener);

        let server = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = conn.read(&mut buf).await.unwrap();
            conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .unwrap();
        });

        let resolved = ResolvedVariables {
            values: BTreeMap::from([("path_secret".into(), "super_path_canary_42".into())]),
            secret_names: std::collections::HashSet::from([
                "path_secret".to_owned(),
                "missing_secret".to_owned(),
            ]),
            unresolved_secrets: BTreeMap::from([(
                "missing_secret".into(),
                "missing from OS credential store".into(),
            )]),
        };
        let engine = HttpEngine::new().unwrap();

        // Request not referencing missing_secret succeeds despite unrelated unresolved secret.
        let ok_req = ApiRequest::new("GET", "Ok", format!("http://{addr}/ping"));
        let ok_resp = engine.send_with_secrets(&ok_req, &resolved).await.unwrap();
        assert_eq!(ok_resp.status, 200);
        server.await.unwrap();

        // Request referencing missing_secret fails explicitly with UnresolvedSecret.
        let bad_req = ApiRequest::new(
            "GET",
            "MissingSec",
            format!("http://{addr}/{{{{missing_secret}}}}"),
        );
        let err = engine
            .send_with_secrets(&bad_req, &resolved)
            .await
            .unwrap_err();
        assert!(
            matches!(err, HttpError::UnresolvedSecret { ref name, .. } if name == "missing_secret")
        );

        // Transport error must strip URL when a secret value was interpolated into path segments.
        let path_secret_req = ApiRequest::new(
            "GET",
            "PathSec",
            format!("http://{closed_addr}/v1/{{{{path_secret}}}}/token"),
        );
        let transport_err = engine
            .send_with_secrets(&path_secret_req, &resolved)
            .await
            .unwrap_err();
        assert!(
            !transport_err.to_string().contains("super_path_canary_42"),
            "{transport_err}"
        );
    }

    #[tokio::test]
    async fn attempt_marker_and_download_with_metadata_distinguish_preflight_from_http() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for response in [
                "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
                "HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\nConnection: close\r\n\r\nnope",
            ] {
                let (mut conn, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let _ = conn.read(&mut buf).await.unwrap();
                conn.write_all(response.as_bytes()).await.unwrap();
            }
        });

        let resolved = ResolvedVariables::default();
        let temp = tempfile::tempdir().unwrap();

        // Preflight URL error leaves attempt marker unset.
        let bad_marker = Arc::new(OnceLock::new());
        let bad_req = ApiRequest::new("GET", "Bad", "ftp://example.com/nope");
        assert!(
            HttpEngine::new()
                .unwrap()
                .with_attempt_marker(Arc::clone(&bad_marker))
                .send_with_secrets(&bad_req, &resolved)
                .await
                .is_err()
        );
        assert!(bad_marker.get().is_none());

        // Preflight download destination-exists error leaves attempt marker unset.
        let existing = temp.path().join("exists.bin");
        std::fs::write(&existing, b"keep").unwrap();
        let exists_marker = Arc::new(OnceLock::new());
        let req = ApiRequest::new("GET", "Dl", format!("http://{addr}/file"));
        assert!(
            HttpEngine::new()
                .unwrap()
                .with_attempt_marker(Arc::clone(&exists_marker))
                .download_with_metadata(&req, &resolved, &existing)
                .await
                .is_err()
        );
        assert!(exists_marker.get().is_none());

        // Successful download sets attempt marker and returns status + decoded bytes.
        let ok_marker = Arc::new(OnceLock::new());
        let out = temp.path().join("ok.bin");
        let (status, bytes) = HttpEngine::new()
            .unwrap()
            .with_attempt_marker(Arc::clone(&ok_marker))
            .download_with_metadata(&req, &resolved, &out)
            .await
            .unwrap();
        assert_eq!((status, bytes), (200, 5));
        assert!(ok_marker.get().is_some());
        assert_eq!(std::fs::read(&out).unwrap(), b"hello");

        // Non-2xx download still marks attempted and surfaces DownloadStatus.
        let err_marker = Arc::new(OnceLock::new());
        let missing = temp.path().join("missing.bin");
        let err = HttpEngine::new()
            .unwrap()
            .with_attempt_marker(Arc::clone(&err_marker))
            .download_with_metadata(&req, &resolved, &missing)
            .await
            .unwrap_err();
        assert!(matches!(err, HttpError::DownloadStatus(404)));
        assert!(err_marker.get().is_some());
        assert!(!missing.exists());

        server.await.unwrap();
    }
}

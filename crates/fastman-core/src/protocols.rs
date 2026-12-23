//! Bounded WebSocket and Server-Sent Events sessions.
//!
//! Streaming requests reuse the saved request definition (URL templates,
//! params, headers, auth, TLS policy, timeout) and resolve variables exactly
//! like HTTP. Nothing is persisted: session payloads live only in memory,
//! queues are bounded, and overflow terminates the session instead of
//! silently dropping events. Outgoing sends never block the caller; a full
//! queue is reported as [`ProtocolError::QueueFull`].

use crate::http::{
    encode_base64, interpolate_resolved, request_timeout_for, sanitize_reqwest_error,
};
use crate::model::{ApiRequest, Auth, HttpBody, KeyValue, RequestProtocol};
use crate::secrets::ResolvedVariables;
use crate::security::{percent_decode, redact_url_secrets};
use crate::template;
use futures_util::{SinkExt, StreamExt};
use reqwest::Url;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

const MAX_LIMIT_BYTES: usize = 16 * 1024 * 1024;
const MAX_QUEUE_MESSAGES: usize = 4096;
const MAX_SUBPROTOCOLS: usize = 16;
const MAX_CLOSE_WAIT: Duration = Duration::from_secs(2);

/// Resource bounds for one streaming session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtocolLimits {
    /// Maximum incoming message/event payload bytes.
    pub max_message_bytes: usize,
    /// Capacity of the bounded outgoing and incoming queues.
    pub queue_messages: usize,
    /// Suggested caller-side history cap; sessions do not store payloads.
    pub history_messages: usize,
}

impl Default for ProtocolLimits {
    fn default() -> Self {
        Self {
            max_message_bytes: 1024 * 1024,
            queue_messages: 128,
            history_messages: 500,
        }
    }
}

impl ProtocolLimits {
    fn validate(self) -> Result<Self, ProtocolError> {
        if self.max_message_bytes == 0 || self.max_message_bytes > MAX_LIMIT_BYTES {
            return Err(ProtocolError::InvalidRequest(
                "message size limit out of range",
            ));
        }
        if self.queue_messages == 0 || self.queue_messages > MAX_QUEUE_MESSAGES {
            return Err(ProtocolError::InvalidRequest(
                "queue size limit out of range",
            ));
        }
        if self.history_messages == 0 || self.history_messages > 100_000 {
            return Err(ProtocolError::InvalidRequest(
                "history size limit out of range",
            ));
        }
        Ok(self)
    }
}

#[derive(Debug)]
pub enum ProtocolError {
    MissingVariable(String),
    UnresolvedSecret { name: String, reason: String },
    UnclosedVariable,
    InterpolatedTooLarge,
    InvalidUrl(String),
    HeaderName(String),
    HeaderValue(String),
    InvalidRequest(&'static str),
    Timeout,
    QueueFull,
    TooLarge(usize),
    Closed,
    Transport(String),
}

impl fmt::Display for ProtocolError {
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
            Self::InterpolatedTooLarge => f.write_str("Interpolated value exceeds maximum size"),
            Self::InvalidUrl(msg) => write!(f, "Invalid URL: {msg}"),
            Self::HeaderName(name) => write!(f, "Invalid header name: {name}"),
            Self::HeaderValue(name) => write!(f, "Invalid header value for {name}"),
            Self::InvalidRequest(msg) => write!(f, "Invalid streaming request: {msg}"),
            Self::Timeout => f.write_str("Streaming operation timed out"),
            Self::QueueFull => f.write_str("Session queue is full; message not sent"),
            Self::TooLarge(max) => write!(f, "Message exceeds maximum size ({max} bytes)"),
            Self::Closed => f.write_str("Session is closed"),
            Self::Transport(msg) => write!(f, "Streaming session failed: {msg}"),
        }
    }
}

impl std::error::Error for ProtocolError {}

impl From<crate::http::HttpError> for ProtocolError {
    fn from(error: crate::http::HttpError) -> Self {
        use crate::http::HttpError;
        match error {
            HttpError::MissingVariable(name) => Self::MissingVariable(name),
            HttpError::UnresolvedSecret { name, reason } => Self::UnresolvedSecret { name, reason },
            HttpError::UnclosedVariable => Self::UnclosedVariable,
            HttpError::InterpolatedTooLarge(_) => Self::InterpolatedTooLarge,
            HttpError::InvalidUrl(msg) => Self::InvalidUrl(msg),
            HttpError::HeaderName(name) => Self::HeaderName(name),
            HttpError::HeaderValue(name) => Self::HeaderValue(name),
            HttpError::Transport(err) => Self::Transport(redact_url_secrets(&err.to_string())),
            other => Self::Transport(redact_url_secrets(&other.to_string())),
        }
    }
}

/// Replace resolved secret values in text destined for display or logs.
pub fn redact_secrets(text: &str, secrets: &[&str]) -> String {
    let mut owned: Vec<&str> = secrets.iter().filter(|s| !s.is_empty()).copied().collect();
    owned.sort_by_key(|s| std::cmp::Reverse(s.len()));
    let mut out = text.to_owned();
    for secret in owned {
        out = out.replace(secret, "<REDACTED>");
    }
    redact_url_secrets(&out)
}

fn sanitize(message: &str, secrets: &[String]) -> String {
    let refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
    let redacted = redact_secrets(message, &refs);
    // Catch percent-encoded secrets in URLs embedded in transport errors.
    if refs
        .iter()
        .any(|secret| !secret.is_empty() && percent_decode(&redacted).contains(secret))
    {
        redacted
            .split_whitespace()
            .map(|token| {
                if token.contains("://")
                    && refs
                        .iter()
                        .any(|s| !s.is_empty() && percent_decode(token).contains(s))
                {
                    "<REDACTED_URL>"
                } else {
                    token
                }
            })
            .collect::<Vec<_>>()
            .join(" ")
    } else {
        redacted
    }
}

fn set_terminal<T>(slot: &Mutex<Option<T>>, event: T) {
    if let Ok(mut guard) = slot.lock()
        && guard.is_none()
    {
        *guard = Some(event);
    }
}

fn take_terminal<T>(slot: &Mutex<Option<T>>) -> Option<T> {
    slot.lock().ok().and_then(|mut guard| guard.take())
}

fn resolve<'a>(
    input: &'a str,
    resolved: &'a ResolvedVariables,
) -> Result<std::borrow::Cow<'a, str>, ProtocolError> {
    interpolate_resolved(input, &resolved.values, &resolved.unresolved_secrets)
        .map_err(ProtocolError::from)
}

fn validate_handshake(
    request: &ApiRequest,
    expected: RequestProtocol,
) -> Result<(), ProtocolError> {
    if request.protocol != expected {
        return Err(ProtocolError::InvalidRequest(
            "saved request protocol does not match this session type",
        ));
    }
    if !request.method.eq_ignore_ascii_case("GET") {
        return Err(ProtocolError::InvalidRequest(
            "streaming handshakes use GET",
        ));
    }
    if !matches!(request.body, HttpBody::None) {
        return Err(ProtocolError::InvalidRequest(
            "streaming handshakes do not send a saved request body",
        ));
    }
    Ok(())
}

fn resolve_stream_url(
    request: &ApiRequest,
    resolved: &ResolvedVariables,
    websocket: bool,
) -> Result<Url, ProtocolError> {
    let mut url_text = resolve(&request.url, resolved)?.into_owned();
    if !request.path_params.is_empty() {
        let mut resolved_path = Vec::with_capacity(request.path_params.len());
        for item in &request.path_params {
            if item.enabled && !item.key.trim().is_empty() {
                let value = resolve(&item.value, resolved)?;
                resolved_path.push(KeyValue::new(item.key.trim(), value.into_owned()));
            }
        }
        url_text = template::substitute_path_params(&url_text, &resolved_path, true);
    }
    let mut url = Url::parse(&url_text).map_err(|e| ProtocolError::InvalidUrl(e.to_string()))?;
    let scheme = url.scheme().to_owned();
    let mapped = match (websocket, scheme.as_str()) {
        (true, "http") => Some("ws"),
        (true, "https") => Some("wss"),
        (true, other @ ("ws" | "wss")) => Some(other),
        (false, other @ ("http" | "https")) => Some(other),
        _ => None,
    }
    .ok_or_else(|| {
        ProtocolError::InvalidUrl(if websocket {
            "Only WS, WSS, HTTP, and HTTPS URLs are supported".into()
        } else {
            "Only HTTP and HTTPS URLs are supported for SSE".into()
        })
    })?;
    if mapped != scheme {
        url.set_scheme(mapped)
            .map_err(|_| ProtocolError::InvalidUrl("Invalid scheme".into()))?;
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(ProtocolError::InvalidUrl(
            "URLs with embedded credentials are not supported".into(),
        ));
    }
    if url.host_str().is_none() {
        return Err(ProtocolError::InvalidUrl("URL must include a host".into()));
    }
    url.set_fragment(None);
    let mut pairs = url.query_pairs_mut();
    for item in &request.params {
        if item.enabled && !item.key.trim().is_empty() {
            let key = resolve(&item.key, resolved)?.into_owned();
            let value = resolve(&item.value, resolved)?.into_owned();
            pairs.append_pair(&key, &value);
        }
    }
    if let Auth::ApiKeyQuery { name, value } = &request.auth {
        let key = resolve(name, resolved)?.into_owned();
        let key = key.trim();
        if key.is_empty() {
            return Err(ProtocolError::HeaderName(
                "API key parameter name is empty".into(),
            ));
        }
        let value = resolve(value, resolved)?.into_owned();
        pairs.append_pair(key, &value);
    }
    drop(pairs);
    Ok(url)
}

/// Headers generated for the handshake, excluding framing and protocol-owned
/// headers (Host, Connection, Upgrade, Sec-WebSocket-*, Content-*).
fn resolve_headers(
    request: &ApiRequest,
    resolved: &ResolvedVariables,
) -> Result<Vec<(String, String)>, ProtocolError> {
    use reqwest::header::{HeaderName, HeaderValue};
    let mut out: Vec<(String, String)> = Vec::new();
    let auth_name: Option<String> = match &request.auth {
        Auth::Basic { .. } | Auth::Bearer { .. } => Some("authorization".into()),
        Auth::ApiKeyHeader { name, .. } => {
            Some(resolve(name, resolved)?.trim().to_ascii_lowercase())
        }
        _ => None,
    };
    let mut push = |name: String, value: String| -> Result<(), ProtocolError> {
        let parsed = HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| ProtocolError::HeaderName(name.clone()))?;
        let lower = parsed.as_str().to_owned();
        if matches!(
            lower.as_str(),
            "host"
                | "connection"
                | "upgrade"
                | "content-length"
                | "transfer-encoding"
                | "accept"
                | "cache-control"
        ) || lower.starts_with("sec-websocket-")
        {
            return Ok(());
        }
        HeaderValue::from_str(&value).map_err(|_| ProtocolError::HeaderValue(name.clone()))?;
        out.push((lower, value));
        Ok(())
    };
    for header in &request.headers {
        if !header.enabled || header.key.trim().is_empty() {
            continue;
        }
        let name = resolve(&header.key, resolved)?.trim().to_owned();
        if auth_name.as_deref() == Some(name.to_ascii_lowercase().as_str()) {
            continue;
        }
        let value = resolve(&header.value, resolved)?.into_owned();
        push(name, value)?;
    }
    match &request.auth {
        Auth::None | Auth::ApiKeyQuery { .. } => {}
        Auth::Basic { username, password } => {
            let user = resolve(username, resolved)?;
            let pass = resolve(password, resolved)?;
            let encoded = encode_base64(format!("{user}:{pass}").as_bytes());
            push("authorization".into(), format!("Basic {encoded}"))?;
        }
        Auth::Bearer { token } => {
            let token = resolve(token, resolved)?;
            push("authorization".into(), format!("Bearer {token}"))?;
        }
        Auth::ApiKeyHeader { name, value } => {
            let name = resolve(name, resolved)?.into_owned();
            if name.trim().is_empty() {
                return Err(ProtocolError::HeaderName(
                    "API key header name is empty".into(),
                ));
            }
            let value = resolve(value, resolved)?.into_owned();
            push(name, value)?;
        }
    }
    Ok(out)
}

fn valid_subprotocol(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 128
        && token.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

// ---------------------------------------------------------------------------
// WebSocket

#[derive(Clone, PartialEq, Eq)]
pub enum WsEvent {
    Text(String),
    Binary(Vec<u8>),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    Closed { code: Option<u16>, reason: String },
    Overflowed,
    Failed(String),
}

impl fmt::Debug for WsEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(text) => write!(f, "Text(<{} chars>)", text.chars().count()),
            Self::Binary(bytes) => write!(f, "Binary(<{} bytes>)", bytes.len()),
            Self::Ping(bytes) => write!(f, "Ping(<{} bytes>)", bytes.len()),
            Self::Pong(bytes) => write!(f, "Pong(<{} bytes>)", bytes.len()),
            Self::Closed { code, reason } => f
                .debug_struct("Closed")
                .field("code", code)
                .field("reason", &sanitize_reason(reason))
                .finish(),
            Self::Overflowed => f.write_str("Overflowed"),
            Self::Failed(msg) => write!(f, "Failed({})", sanitize_reason(msg)),
        }
    }
}

fn sanitize_reason(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_control() && c != ' ' {
            out.push('?');
        } else {
            out.push(c);
        }
    }
    out.chars().take(200).collect()
}

enum WsCommand {
    Send(tokio_tungstenite::tungstenite::protocol::Message),
}

pub struct WsSession {
    cmd_tx: Option<mpsc::Sender<WsCommand>>,
    close_tx: Option<oneshot::Sender<()>>,
    event_rx: mpsc::Receiver<WsEvent>,
    terminal: Arc<Mutex<Option<WsEvent>>>,
    task: Option<JoinHandle<()>>,
    negotiated: Option<String>,
    secrets: Vec<String>,
    max_message_bytes: usize,
}

/// Options for [`WsSession::connect`].
#[derive(Debug, Clone, Default)]
pub struct WsOptions {
    pub subprotocols: Vec<String>,
    pub limits: ProtocolLimits,
}

impl WsSession {
    /// Connect with the saved request definition. The handshake is bounded
    /// by the request timeout (clamped like HTTP, 100 ms to 300 s).
    pub async fn connect(
        request: &ApiRequest,
        resolved: &ResolvedVariables,
        options: WsOptions,
    ) -> Result<Self, ProtocolError> {
        use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
        use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
        validate_handshake(request, RequestProtocol::WebSocket)?;
        let limits = options.limits.validate()?;
        if options.subprotocols.len() > MAX_SUBPROTOCOLS
            || !options.subprotocols.iter().all(|p| valid_subprotocol(p))
        {
            return Err(ProtocolError::InvalidRequest(
                "invalid WebSocket subprotocol",
            ));
        }
        let url = resolve_stream_url(request, resolved, true)?;
        let headers = resolve_headers(request, resolved)?;
        let secrets: Vec<String> = resolved
            .secret_values()
            .into_iter()
            .map(str::to_owned)
            .collect();
        let uri: tokio_tungstenite::tungstenite::http::Uri = url.as_str().parse().map_err(
            |e: tokio_tungstenite::tungstenite::http::uri::InvalidUri| {
                ProtocolError::InvalidUrl(e.to_string())
            },
        )?;
        let mut builder = tokio_tungstenite::tungstenite::client::ClientRequestBuilder::new(uri);
        for (name, value) in &headers {
            builder = builder.with_header(name.clone(), value.clone());
        }
        for protocol in &options.subprotocols {
            builder = builder.with_sub_protocol(protocol.clone());
        }
        let handshake = builder
            .into_client_request()
            .map_err(|e| ProtocolError::Transport(sanitize(&e.to_string(), &secrets)))?;
        let mut config = WebSocketConfig::default();
        config.max_message_size = Some(limits.max_message_bytes);
        config.max_frame_size = Some(limits.max_message_bytes);
        let connector = if url.scheme() == "wss" {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
            if !request.verify_tls {
                Some(tokio_tungstenite::Connector::Rustls(Arc::new(
                    insecure_rustls_config(),
                )))
            } else {
                None
            }
        } else {
            None
        };
        let (socket, response) = tokio::time::timeout(
            request_timeout_for(request),
            tokio_tungstenite::connect_async_tls_with_config(
                handshake,
                Some(config),
                false,
                connector,
            ),
        )
        .await
        .map_err(|_| ProtocolError::Timeout)?
        .map_err(|e| ProtocolError::Transport(sanitize(&e.to_string(), &secrets)))?;
        let negotiated = response
            .headers()
            .get("sec-websocket-protocol")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        drop(response);
        let (cmd_tx, mut cmd_rx) = mpsc::channel::<WsCommand>(limits.queue_messages);
        let (close_tx, close_rx) = oneshot::channel::<()>();
        let (event_tx, event_rx) = mpsc::channel::<WsEvent>(limits.queue_messages);
        let terminal = Arc::new(Mutex::new(None));
        let task_terminal = Arc::clone(&terminal);
        let task_secrets = secrets.clone();
        let task = tokio::spawn(async move {
            ws_task(
                socket,
                &mut cmd_rx,
                close_rx,
                event_tx,
                task_terminal,
                task_secrets,
            )
            .await;
        });
        Ok(Self {
            cmd_tx: Some(cmd_tx),
            close_tx: Some(close_tx),
            event_rx,
            terminal,
            task: Some(task),
            negotiated,
            secrets,
            max_message_bytes: limits.max_message_bytes,
        })
    }

    pub fn negotiated_subprotocol(&self) -> Option<&str> {
        self.negotiated.as_deref()
    }

    pub fn secret_values(&self) -> &[String] {
        &self.secrets
    }

    fn send_command(&self, command: WsCommand) -> Result<(), ProtocolError> {
        let Some(tx) = &self.cmd_tx else {
            return Err(ProtocolError::Closed);
        };
        tx.try_send(command).map_err(|e| match e {
            mpsc::error::TrySendError::Full(_) => ProtocolError::QueueFull,
            mpsc::error::TrySendError::Closed(_) => ProtocolError::Closed,
        })
    }

    pub fn send_text(&self, text: impl Into<String>) -> Result<(), ProtocolError> {
        let text = text.into();
        if text.len() > self.max_message_bytes {
            return Err(ProtocolError::TooLarge(self.max_message_bytes));
        }
        self.send_command(WsCommand::Send(
            tokio_tungstenite::tungstenite::protocol::Message::text(text),
        ))
    }

    pub fn send_binary(&self, bytes: Vec<u8>) -> Result<(), ProtocolError> {
        if bytes.len() > self.max_message_bytes {
            return Err(ProtocolError::TooLarge(self.max_message_bytes));
        }
        self.send_command(WsCommand::Send(
            tokio_tungstenite::tungstenite::protocol::Message::binary(bytes),
        ))
    }

    pub fn ping(&self, payload: Vec<u8>) -> Result<(), ProtocolError> {
        if payload.len() > 125 {
            return Err(ProtocolError::InvalidRequest(
                "ping payload exceeds 125 bytes",
            ));
        }
        self.send_command(WsCommand::Send(
            tokio_tungstenite::tungstenite::protocol::Message::Ping(payload.into()),
        ))
    }

    pub async fn recv(&mut self) -> Option<WsEvent> {
        match self.event_rx.recv().await {
            Some(event) => Some(event),
            None => take_terminal(&self.terminal),
        }
    }

    /// Non-blocking drain for UI pollers. `Ok(None)` means no event is ready.
    pub fn try_recv(&mut self) -> Result<Option<WsEvent>, ProtocolError> {
        match self.event_rx.try_recv() {
            Ok(event) => Ok(Some(event)),
            Err(mpsc::error::TryRecvError::Empty) => Ok(None),
            Err(mpsc::error::TryRecvError::Disconnected) => Ok(take_terminal(&self.terminal)),
        }
    }

    pub fn is_finished(&self) -> bool {
        self.task.as_ref().is_some_and(JoinHandle::is_finished)
    }

    /// Read events until one contains `needle`, bounded by `timeout`.
    /// Non-matching events are consumed.
    pub async fn wait_for_text(
        &mut self,
        needle: &str,
        timeout: Duration,
    ) -> Result<WsWaitOutcome, ProtocolError> {
        let mut skipped = 0usize;
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let Some(event) = (tokio::time::timeout_at(deadline, self.recv()).await)
                .map_err(|_| ProtocolError::Timeout)?
            else {
                return Err(ProtocolError::Closed);
            };
            if matches!(
                event,
                WsEvent::Closed { .. } | WsEvent::Failed(_) | WsEvent::Overflowed
            ) {
                return Err(match event {
                    WsEvent::Overflowed => {
                        ProtocolError::Transport("incoming queue overflowed".into())
                    }
                    WsEvent::Closed { .. } => ProtocolError::Closed,
                    WsEvent::Failed(msg) => ProtocolError::Transport(msg),
                    _ => ProtocolError::Closed,
                });
            }
            if let WsEvent::Text(text) = &event
                && text.contains(needle)
            {
                return Ok(WsWaitOutcome { event, skipped });
            }
            skipped += 1;
        }
    }

    /// Send a clean close frame and wait briefly for the task to finish.
    pub async fn close(&mut self) {
        self.cmd_tx = None;
        if let Some(tx) = self.close_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            let abort = task.abort_handle();
            if tokio::time::timeout(MAX_CLOSE_WAIT, task).await.is_err() {
                abort.abort();
            }
        }
    }
}

pub struct WsWaitOutcome {
    pub event: WsEvent,
    pub skipped: usize,
}

impl Drop for WsSession {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

async fn ws_task(
    mut socket: tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
    cmd_rx: &mut mpsc::Receiver<WsCommand>,
    mut close_rx: oneshot::Receiver<()>,
    event_tx: mpsc::Sender<WsEvent>,
    terminal: Arc<Mutex<Option<WsEvent>>>,
    secrets: Vec<String>,
) {
    use tokio_tungstenite::tungstenite::protocol::Message;
    loop {
        tokio::select! {
            biased;
            _ = &mut close_rx => {
                let _ = socket.close(None).await;
                break;
            }
            cmd = cmd_rx.recv() => {
                match cmd {
                    Some(WsCommand::Send(message)) => {
                        if let Err(e) = socket.send(message).await {
                            set_terminal(&terminal, WsEvent::Failed(sanitize(&e.to_string(), &secrets)));
                            break;
                        }
                    }
                    None => {
                        let _ = socket.close(None).await;
                        break;
                    }
                }
            }
            next = socket.next() => {
                match next {
                    Some(Ok(message)) => {
                        let event = match message {
                            Message::Text(text) => Some(WsEvent::Text(text.to_string())),
                            Message::Binary(bytes) => Some(WsEvent::Binary(bytes.to_vec())),
                            Message::Ping(bytes) => Some(WsEvent::Ping(bytes.to_vec())),
                            Message::Pong(bytes) => Some(WsEvent::Pong(bytes.to_vec())),
                            Message::Close(frame) => {
                                let (code, reason) = match frame {
                                    Some(f) => (Some(u16::from(f.code)), f.reason.to_string()),
                                    None => (None, String::new()),
                                };
                                set_terminal(
                                    &terminal,
                                    WsEvent::Closed {
                                        code,
                                        reason: sanitize(&reason, &secrets),
                                    },
                                );
                                break;
                            }
                            Message::Frame(_) => None,
                        };
                        if let Some(event) = event
                            && event_tx.try_send(event).is_err()
                        {
                            set_terminal(&terminal, WsEvent::Overflowed);
                            break;
                        }
                    }
                    Some(Err(e)) => {
                        set_terminal(&terminal, WsEvent::Failed(sanitize(&e.to_string(), &secrets)));
                        break;
                    }
                    None => {
                        set_terminal(
                            &terminal,
                            WsEvent::Closed {
                                code: None,
                                reason: String::new(),
                            },
                        );
                        break;
                    }
                }
            }
        }
    }
}

impl fmt::Debug for WsSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WsSession")
            .field("negotiated_subprotocol", &self.negotiated)
            .field("finished", &self.is_finished())
            .finish()
    }
}

impl fmt::Debug for SseSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SseSession")
            .field("finished", &self.is_finished())
            .finish()
    }
}

impl fmt::Debug for WsWaitOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WsWaitOutcome")
            .field("event", &self.event)
            .field("skipped", &self.skipped)
            .finish()
    }
}

impl fmt::Debug for SseWaitOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SseWaitOutcome")
            .field("event", &self.event)
            .field("skipped", &self.skipped)
            .finish()
    }
}

fn insecure_rustls_config() -> rustls::ClientConfig {
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{DigitallySignedStruct, Error as RustlsError, SignatureScheme};
    #[derive(Debug)]
    struct NoVerifier;
    impl ServerCertVerifier for NoVerifier {
        fn verify_server_cert(
            &self,
            _: &CertificateDer,
            _: &[CertificateDer],
            _: &ServerName,
            _: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, RustlsError> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, RustlsError> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &CertificateDer,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, RustlsError> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            rustls::crypto::aws_lc_rs::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("aws-lc-rs supports default TLS versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerifier))
        .with_no_client_auth()
}

// ---------------------------------------------------------------------------
// Server-Sent Events

#[derive(Clone, PartialEq, Eq)]
pub struct SseEvent {
    pub event: String,
    pub data: String,
    pub id: Option<String>,
}

impl fmt::Debug for SseEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SseEvent")
            .field("event", &self.event)
            .field("data_len", &self.data.len())
            .field("id", &self.id)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum SseSessionEvent {
    Event(SseEvent),
    /// Automatic reconnect is about to happen (explicit opt-in only).
    Reconnecting {
        attempt: u32,
        delay_ms: u64,
    },
    Closed,
    Overflowed,
    Failed(String),
}

impl fmt::Debug for SseSessionEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Event(event) => write!(f, "Event({event:?})"),
            Self::Reconnecting { attempt, delay_ms } => f
                .debug_struct("Reconnecting")
                .field("attempt", attempt)
                .field("delay_ms", delay_ms)
                .finish(),
            Self::Closed => f.write_str("Closed"),
            Self::Overflowed => f.write_str("Overflowed"),
            Self::Failed(msg) => write!(f, "Failed({})", sanitize_reason(msg)),
        }
    }
}

/// Incremental SSE parser: handles lines split across chunks, CRLF/LF/CR,
/// comments, multi-line data, `id`, and `retry`. Incomplete trailing events
/// are discarded on `finish` (per spec).
pub(crate) struct SseParser {
    prefix: Vec<u8>,
    prefix_done: bool,
    line: Vec<u8>,
    cr_pending: bool,
    data_lines: Vec<String>,
    data_bytes: usize,
    event_type: String,
    last_id: Option<String>,
    retry_ms: Option<u64>,
    max_line_bytes: usize,
    max_data_bytes: usize,
}

impl SseParser {
    pub(crate) fn new(limits: ProtocolLimits) -> Self {
        Self {
            prefix: Vec::new(),
            prefix_done: false,
            line: Vec::new(),
            cr_pending: false,
            data_lines: Vec::new(),
            data_bytes: 0,
            event_type: String::new(),
            last_id: None,
            retry_ms: None,
            max_line_bytes: limits.max_message_bytes.saturating_add(1024),
            max_data_bytes: limits.max_message_bytes,
        }
    }

    pub(crate) fn last_event_id(&self) -> Option<&str> {
        self.last_id.as_deref()
    }

    pub(crate) fn retry_ms(&self) -> Option<u64> {
        self.retry_ms
    }

    pub(crate) fn feed(&mut self, chunk: &[u8]) -> Result<Vec<SseEvent>, ProtocolError> {
        let mut events = Vec::new();
        if !self.prefix_done {
            self.prefix.extend_from_slice(chunk);
            if self.prefix.len() < 3 {
                // Cannot decide about the BOM yet unless bytes already diverge.
                if [0xEF_u8, 0xBB, 0xBF]
                    .iter()
                    .zip(self.prefix.iter())
                    .all(|(a, b)| a == b)
                {
                    return Ok(events);
                }
            }
            self.prefix_done = true;
            let bytes = std::mem::take(&mut self.prefix);
            let skip = if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
                3
            } else {
                0
            };
            self.consume(&bytes[skip..], &mut events)?;
            return Ok(events);
        }
        self.consume(chunk, &mut events)?;
        Ok(events)
    }

    fn consume(&mut self, chunk: &[u8], events: &mut Vec<SseEvent>) -> Result<(), ProtocolError> {
        for &byte in chunk {
            if self.cr_pending {
                self.cr_pending = false;
                if byte == b'\n' {
                    continue;
                }
            }
            match byte {
                b'\r' => {
                    self.dispatch_line(events)?;
                    self.cr_pending = true;
                }
                b'\n' => self.dispatch_line(events)?,
                _ => {
                    self.line.push(byte);
                    if self.line.len() > self.max_line_bytes {
                        return Err(ProtocolError::TooLarge(self.max_line_bytes));
                    }
                }
            }
        }
        Ok(())
    }

    pub(crate) fn finish(&mut self) {
        self.prefix.clear();
        self.prefix_done = false;
        self.line.clear();
        self.data_lines.clear();
        self.data_bytes = 0;
        self.event_type.clear();
        self.cr_pending = false;
    }

    fn dispatch_line(&mut self, events: &mut Vec<SseEvent>) -> Result<(), ProtocolError> {
        let line = std::mem::take(&mut self.line);
        let line = String::from_utf8_lossy(&line).into_owned();
        if line.is_empty() {
            if !self.data_lines.is_empty() {
                if self.data_bytes > self.max_data_bytes {
                    return Err(ProtocolError::TooLarge(self.max_data_bytes));
                }
                events.push(SseEvent {
                    event: if self.event_type.is_empty() {
                        "message".into()
                    } else {
                        std::mem::take(&mut self.event_type)
                    },
                    data: self.data_lines.join("\n"),
                    id: self.last_id.clone(),
                });
            }
            self.data_lines.clear();
            self.data_bytes = 0;
            self.event_type.clear();
            return Ok(());
        }
        if let Some(rest) = line.strip_prefix(':') {
            let _ = rest;
            return Ok(());
        }
        let (field, value) = match line.split_once(':') {
            Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
            None => (line.as_str(), ""),
        };
        match field {
            "data" => {
                let added = value.len() + usize::from(!self.data_lines.is_empty());
                if self.data_bytes.saturating_add(added) > self.max_data_bytes {
                    return Err(ProtocolError::TooLarge(self.max_data_bytes));
                }
                self.data_bytes += added;
                self.data_lines.push(value.to_owned());
            }
            "event" => self.event_type = value.to_owned(),
            "id" => {
                if !value.contains('\0') {
                    self.last_id = Some(value.to_owned());
                }
            }
            "retry" => {
                if !value.is_empty()
                    && value.bytes().all(|b| b.is_ascii_digit())
                    && let Ok(ms) = value.parse::<u64>()
                {
                    self.retry_ms = Some(ms);
                }
            }
            _ => {}
        }
        Ok(())
    }
}

/// Options for [`SseSession::connect`]. Reconnect is opt-in and bounded.
#[derive(Debug, Clone)]
pub struct SseOptions {
    pub reconnect: bool,
    pub max_attempts: u32,
    pub backoff: Duration,
    pub limits: ProtocolLimits,
}

impl Default for SseOptions {
    fn default() -> Self {
        Self {
            reconnect: false,
            max_attempts: 3,
            backoff: Duration::from_millis(500),
            limits: ProtocolLimits::default(),
        }
    }
}

pub struct SseSession {
    close_tx: Option<oneshot::Sender<()>>,
    event_rx: mpsc::Receiver<SseSessionEvent>,
    terminal: Arc<Mutex<Option<SseSessionEvent>>>,
    task: Option<JoinHandle<()>>,
    secrets: Vec<String>,
}

impl SseSession {
    pub async fn connect(
        request: ApiRequest,
        resolved: ResolvedVariables,
        options: SseOptions,
    ) -> Result<Self, ProtocolError> {
        validate_handshake(&request, RequestProtocol::ServerSentEvents)?;
        let limits = options.limits.validate()?;
        if options.max_attempts > 32 {
            return Err(ProtocolError::InvalidRequest(
                "reconnect attempts out of range",
            ));
        }
        let url = resolve_stream_url(&request, &resolved, false)?;
        let headers = resolve_headers(&request, &resolved)?;
        let secrets: Vec<String> = resolved
            .secret_values()
            .into_iter()
            .map(str::to_owned)
            .collect();
        let (event_tx, event_rx) = mpsc::channel(limits.queue_messages);
        let (close_tx, close_rx) = oneshot::channel::<()>();
        let terminal = Arc::new(Mutex::new(None));
        let task_terminal = Arc::clone(&terminal);
        let task_secrets = secrets.clone();
        let task = tokio::spawn(async move {
            sse_task(
                request,
                url,
                headers,
                options,
                limits,
                task_secrets,
                event_tx,
                task_terminal,
                close_rx,
            )
            .await;
        });
        Ok(Self {
            close_tx: Some(close_tx),
            event_rx,
            terminal,
            task: Some(task),
            secrets,
        })
    }

    pub fn secret_values(&self) -> &[String] {
        &self.secrets
    }

    pub async fn recv(&mut self) -> Option<SseSessionEvent> {
        match self.event_rx.recv().await {
            Some(event) => Some(event),
            None => take_terminal(&self.terminal),
        }
    }

    pub fn try_recv(&mut self) -> Result<Option<SseSessionEvent>, ProtocolError> {
        match self.event_rx.try_recv() {
            Ok(event) => Ok(Some(event)),
            Err(mpsc::error::TryRecvError::Empty) => Ok(None),
            Err(mpsc::error::TryRecvError::Disconnected) => Ok(take_terminal(&self.terminal)),
        }
    }

    pub fn is_finished(&self) -> bool {
        self.task.as_ref().is_some_and(JoinHandle::is_finished)
    }

    /// Read events until `data` contains `needle` (and the type matches when
    /// given), bounded by `timeout`. Non-matching events are consumed.
    pub async fn wait_for(
        &mut self,
        event_type: Option<&str>,
        needle: Option<&str>,
        timeout: Duration,
    ) -> Result<SseWaitOutcome, ProtocolError> {
        let mut skipped = 0usize;
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let Some(event) = (tokio::time::timeout_at(deadline, self.recv()).await)
                .map_err(|_| ProtocolError::Timeout)?
            else {
                return Err(ProtocolError::Closed);
            };
            match event {
                SseSessionEvent::Event(found) => {
                    let type_ok = event_type.is_none_or(|t| found.event == t);
                    let data_ok = needle.is_none_or(|n| found.data.contains(n));
                    if type_ok && data_ok {
                        return Ok(SseWaitOutcome {
                            event: found,
                            skipped,
                        });
                    }
                    skipped += 1;
                }
                SseSessionEvent::Reconnecting { .. } => skipped += 1,
                SseSessionEvent::Closed => return Err(ProtocolError::Closed),
                SseSessionEvent::Overflowed => {
                    return Err(ProtocolError::Transport("incoming queue overflowed".into()));
                }
                SseSessionEvent::Failed(msg) => return Err(ProtocolError::Transport(msg)),
            }
        }
    }

    pub async fn close(&mut self) {
        if let Some(tx) = self.close_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            let abort = task.abort_handle();
            if tokio::time::timeout(MAX_CLOSE_WAIT, task).await.is_err() {
                abort.abort();
            }
        }
    }
}

pub struct SseWaitOutcome {
    pub event: SseEvent,
    pub skipped: usize,
}

impl Drop for SseSession {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

fn sse_client(verify_tls: bool) -> Result<reqwest::Client, ProtocolError> {
    use crate::http::{RedirectDecision, evaluate_redirect};
    let policy = reqwest::redirect::Policy::custom(|attempt| {
        let Some(initial) = attempt.previous().first() else {
            return attempt.stop();
        };
        match evaluate_redirect(initial, attempt.url(), attempt.previous().len()) {
            RedirectDecision::Follow => attempt.follow(),
            RedirectDecision::Stop => attempt.stop(),
            RedirectDecision::TooMany => attempt.error("too many redirects"),
        }
    });
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .referer(false)
        .redirect(policy);
    if !verify_tls {
        builder = builder.danger_accept_invalid_certs(true);
    }
    builder
        .build()
        .map_err(|e| ProtocolError::Transport(redact_url_secrets(&e.to_string())))
}

#[allow(clippy::too_many_arguments)]
async fn sse_task(
    request: ApiRequest,
    url: Url,
    headers: Vec<(String, String)>,
    options: SseOptions,
    limits: ProtocolLimits,
    secrets: Vec<String>,
    event_tx: mpsc::Sender<SseSessionEvent>,
    terminal: Arc<Mutex<Option<SseSessionEvent>>>,
    mut close_rx: oneshot::Receiver<()>,
) {
    let secret_refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
    let client = match sse_client(request.verify_tls) {
        Ok(client) => client,
        Err(e) => {
            set_terminal(&terminal, SseSessionEvent::Failed(e.to_string()));
            return;
        }
    };
    let mut parser = SseParser::new(limits);
    let mut attempt: u32 = 0;
    loop {
        let resume_id = parser
            .last_event_id()
            .and_then(|id| reqwest::header::HeaderValue::from_str(id).ok());
        let mut builder = client.get(url.clone());
        for (name, value) in &headers {
            if resume_id.is_some() && name == "last-event-id" {
                continue;
            }
            builder = builder.header(name.as_str(), value.as_str());
        }
        builder = builder
            .header("accept", "text/event-stream")
            .header("cache-control", "no-cache");
        if let Some(id) = resume_id {
            builder = builder.header("last-event-id", id);
        }
        let response = tokio::select! {
            biased;
            _ = &mut close_rx => return,
            result = tokio::time::timeout(request_timeout_for(&request), builder.send()) => {
                match result {
                    Err(_) => {
                        set_terminal(&terminal, SseSessionEvent::Failed("connect timed out".into()));
                        return;
                    }
                    Ok(Err(e)) => {
                        let cleaned = sanitize_reqwest_error(e, &secret_refs);
                        let msg = sanitize(&cleaned.to_string(), &secrets);
                        set_terminal(&terminal, SseSessionEvent::Failed(msg));
                        return;
                    }
                    Ok(Ok(response)) => response,
                }
            }
        };
        if !response.status().is_success() {
            let msg = format!("server returned HTTP {}", response.status().as_u16());
            set_terminal(&terminal, SseSessionEvent::Failed(msg));
            return;
        }
        let is_event_stream = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .and_then(|ct| ct.split(';').next())
            .is_some_and(|essence| essence.trim().eq_ignore_ascii_case("text/event-stream"));
        if !is_event_stream {
            set_terminal(
                &terminal,
                SseSessionEvent::Failed("response is not text/event-stream".into()),
            );
            return;
        }
        let mut response = response;
        let mut stream_error: Option<String> = None;
        loop {
            tokio::select! {
                biased;
                _ = &mut close_rx => return,
                chunk = response.chunk() => {
                    match chunk {
                        Ok(Some(bytes)) => {
                            match parser.feed(&bytes) {
                                Ok(events) => {
                                    for event in events {
                                        if event_tx.try_send(SseSessionEvent::Event(event)).is_err() {
                                            set_terminal(&terminal, SseSessionEvent::Overflowed);
                                            return;
                                        }
                                    }
                                }
                                Err(e) => {
                                    set_terminal(&terminal, SseSessionEvent::Failed(e.to_string()));
                                    return;
                                }
                            }
                        }
                        Ok(None) => break,
                        Err(e) => {
                            let cleaned = sanitize_reqwest_error(e, &secret_refs);
                            stream_error = Some(sanitize(&cleaned.to_string(), &secrets));
                            break;
                        }
                    }
                }
            }
        }
        parser.finish();
        if !options.reconnect || attempt >= options.max_attempts {
            set_terminal(
                &terminal,
                match stream_error {
                    Some(msg) => SseSessionEvent::Failed(msg),
                    None => SseSessionEvent::Closed,
                },
            );
            return;
        }
        attempt += 1;
        let base_ms = parser
            .retry_ms()
            .map(|ms| ms.clamp(100, 30_000))
            .unwrap_or_else(|| {
                let exp = u64::try_from(options.backoff.as_millis()).unwrap_or(u64::MAX);
                exp.saturating_mul(1u64 << attempt.saturating_sub(1).min(6))
                    .min(30_000)
            });
        let delay = Duration::from_millis(base_ms.max(1));
        if event_tx
            .try_send(SseSessionEvent::Reconnecting {
                attempt,
                delay_ms: base_ms,
            })
            .is_err()
        {
            set_terminal(&terminal, SseSessionEvent::Overflowed);
            return;
        }
        tokio::select! {
            biased;
            _ = &mut close_rx => return,
            () = tokio::time::sleep(delay) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feed_all(parser: &mut SseParser, chunks: &[&[u8]]) -> Vec<SseEvent> {
        let mut out = Vec::new();
        for chunk in chunks {
            out.extend(parser.feed(chunk).unwrap());
        }
        out
    }

    #[test]
    fn parser_handles_chunk_splits_multiline_comments_and_crlf() {
        let mut parser = SseParser::new(ProtocolLimits::default());
        let events = feed_all(
            &mut parser,
            &[
                b": banner\r\nid: 7\r\n",
                b"event: upd",
                b"ate\r",
                b"\ndata: first\r\ndata: second\n\n",
                b"data: lone",
            ],
        );
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event, "update");
        assert_eq!(events[0].data, "first\nsecond");
        assert_eq!(events[0].id.as_deref(), Some("7"));
        parser.finish();
        // Trailing incomplete event discarded.
        let mut again = Vec::new();
        parser
            .feed(b"\n\n")
            .unwrap()
            .drain(..)
            .for_each(|e| again.push(e));
        assert!(again.is_empty());
    }

    #[test]
    fn parser_bom_retry_and_id_rules() {
        let mut parser = SseParser::new(ProtocolLimits::default());
        parser.feed(&[0xEF]).unwrap();
        parser.feed(&[0xBB, 0xBF]).unwrap();
        let events = feed_all(
            &mut parser,
            &[b"retry: 250\nid: bad\0id\ndata: x\n\nid: good\ndata: y\n\n"],
        );
        assert_eq!(parser.retry_ms(), Some(250));
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].id, None); // NUL-containing id ignored
        assert_eq!(events[1].id.as_deref(), Some("good"));
    }

    #[test]
    fn parser_rejects_oversized_data() {
        let limits = ProtocolLimits {
            max_message_bytes: 8,
            ..Default::default()
        };
        let mut parser = SseParser::new(limits);
        // Exact limit fits on a single line.
        let exact = parser.feed(b"data: 12345678\n\n").unwrap();
        assert_eq!(exact.len(), 1);
        assert_eq!(exact[0].data, "12345678");
        assert!(parser.feed(b"data: 0123456789\n\n").is_err());
    }

    #[test]
    fn parser_resets_bom_on_finish_and_handles_many_empty_data_lines_linearly() {
        let mut parser = SseParser::new(ProtocolLimits::default());
        let first = parser.feed(b"\xEF\xBB\xBFdata: a\n\n").unwrap();
        assert_eq!(first[0].data, "a");
        parser.finish();
        let second = parser.feed(b"\xEF\xBB\xBFdata: b\n\n").unwrap();
        assert_eq!(second.len(), 1);
        assert_eq!(second[0].data, "b");

        let mut many = Vec::with_capacity(50_000 * 6 + 2);
        for _ in 0..50_000 {
            many.extend_from_slice(b"data:\n");
        }
        many.push(b'\n');
        let events = parser.feed(&many).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].data.len(), 49_999);
    }

    #[test]
    fn limits_and_subprotocol_validation() {
        assert!(
            ProtocolLimits {
                max_message_bytes: 0,
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            ProtocolLimits {
                queue_messages: 0,
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(valid_subprotocol("chat.v2"));
        assert!(!valid_subprotocol("bad protocol"));
        assert!(!valid_subprotocol(""));
    }

    #[test]
    fn redaction_replaces_secrets_longest_first() {
        let out = redact_secrets("token=abc123 other=abc", &["abc", "abc123"]);
        assert_eq!(out, "token=<REDACTED> other=<REDACTED>");
    }
}

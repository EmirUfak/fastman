use crate::workspace::WorkspaceView;
use fastman_core::model::{ApiRequest, RequestProtocol};
use fastman_core::protocols::{
    ProtocolError, ProtocolLimits, SseOptions, SseSession, SseSessionEvent, WsEvent, WsOptions,
    WsSession, redact_secrets,
};
use gpui_kit::component::{
    ActiveTheme as _, Sizable as _, button::Button, button::ButtonVariants as _, input::Input,
};
use gpui_kit::*;
use std::collections::VecDeque;
use std::time::Duration;

const MAX_STREAM_LINE_BYTES: usize = 4 * 1024;
const MAX_STREAM_HISTORY_BYTES: usize = 256 * 1024;

pub(super) enum StreamSessionState {
    Ws(WsSession),
    Sse(SseSession),
}

pub(super) struct StreamLine {
    kind: String,
    text: String,
}

pub(super) struct StreamPanelState {
    websocket: bool,
    session: Option<StreamSessionState>,
    connecting: bool,
    lines: VecDeque<StreamLine>,
    total_bytes: usize,
    secrets: Vec<String>,
}

impl StreamPanelState {
    fn is_connected(&self) -> bool {
        self.session.is_some()
    }

    fn is_active(&self) -> bool {
        self.connecting || self.session.is_some()
    }
}

fn contains_secret_bytes(bytes: &[u8], secrets: &[&str]) -> bool {
    secrets.iter().any(|secret| {
        !secret.is_empty()
            && bytes
                .windows(secret.len())
                .any(|window| window == secret.as_bytes())
    })
}

fn truncate_utf8(text: String, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = text[..end].to_owned();
    out.push('…');
    out
}

fn hex_preview(bytes: &[u8], max: usize) -> String {
    let mut out = String::new();
    for byte in bytes.iter().take(max) {
        out.push_str(&format!("{byte:02x}"));
    }
    if bytes.len() > max {
        out.push('…');
    }
    out
}

fn push_line(state: &mut StreamPanelState, kind: &str, text: String) {
    let cap = ProtocolLimits::default().history_messages;
    let text = truncate_utf8(text, MAX_STREAM_LINE_BYTES);
    state.total_bytes = state.total_bytes.saturating_add(text.len());
    state.lines.push_back(StreamLine {
        kind: kind.into(),
        text,
    });
    while state.lines.len() > cap
        || (state.total_bytes > MAX_STREAM_HISTORY_BYTES && state.lines.len() > 1)
    {
        if let Some(removed) = state.lines.pop_front() {
            state.total_bytes = state.total_bytes.saturating_sub(removed.text.len());
        }
    }
}

impl WorkspaceView {
    pub(super) fn start_stream_session(&mut self, request: ApiRequest, cx: &mut Context<Self>) {
        if self
            .stream_session
            .as_ref()
            .is_some_and(StreamPanelState::is_active)
        {
            self.set_status("Streaming session already active", false, cx);
            return;
        }
        if let Err(error) = self.ensure_http_runtime() {
            self.set_status(
                format!("Cannot initialize networking runtime: {error:#}"),
                true,
                cx,
            );
            return;
        }
        let Some(runtime) = self.runtime.as_ref() else {
            self.set_status("Networking runtime unavailable", true, cx);
            return;
        };
        self.stream_generation = self.stream_generation.wrapping_add(1);
        let generation = self.stream_generation;
        let websocket = matches!(request.protocol, RequestProtocol::WebSocket);
        let reconnect = self.stream_reconnect;
        let resolved = self.resolved_variables.clone();
        let secrets: Vec<String> = resolved
            .secret_values()
            .into_iter()
            .map(str::to_owned)
            .collect();
        let label = request.protocol.label();
        let endpoint = fastman_core::security::redact_url_secrets(&request.url);
        self.stream_session = Some(StreamPanelState {
            websocket,
            session: None,
            connecting: true,
            lines: VecDeque::new(),
            total_bytes: 0,
            secrets,
        });
        let handle = runtime.spawn(async move {
            if websocket {
                WsSession::connect(&request, &resolved, WsOptions::default())
                    .await
                    .map(StreamSessionState::Ws)
            } else {
                SseSession::connect(
                    request,
                    resolved,
                    SseOptions {
                        reconnect,
                        ..SseOptions::default()
                    },
                )
                .await
                .map(StreamSessionState::Sse)
            }
        });
        self.set_status(format!("Connecting {label} {endpoint}…"), false, cx);
        cx.spawn(async move |this, cx| {
            let result = handle.await;
            _ = this.update(cx, |view, cx| {
                if view.stream_generation != generation {
                    if let Ok(Ok(session)) = result {
                        view.close_stream_handle(session);
                    }
                    return;
                }
                match result {
                    Ok(Ok(session)) => {
                        if let Some(state) = &mut view.stream_session {
                            state.session = Some(session);
                            state.connecting = false;
                        } else {
                            view.close_stream_handle(session);
                            return;
                        }
                        view.set_status(format!("{label} connected"), false, cx);
                        view.start_stream_poll(generation, cx);
                    }
                    Ok(Err(error)) => {
                        if let Some(state) = &mut view.stream_session {
                            state.connecting = false;
                            push_line(state, "end", format!("Cannot connect: {error}"));
                        }
                        view.set_status(format!("Cannot connect: {error}"), true, cx);
                    }
                    Err(_) => {
                        if let Some(state) = &mut view.stream_session {
                            state.connecting = false;
                            push_line(state, "end", "Connection interrupted".into());
                        }
                        view.set_status("Connection interrupted", true, cx);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn start_stream_poll(&self, generation: u64, cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(50))
                    .await;
                let alive = this
                    .update(cx, |view, cx| {
                        if view.stream_generation != generation {
                            return false;
                        }
                        view.poll_stream_events(cx);
                        view.stream_session
                            .as_ref()
                            .is_some_and(StreamPanelState::is_connected)
                    })
                    .unwrap_or(false);
                if !alive {
                    break;
                }
            }
        })
        .detach();
    }

    /// Stop any active stream and discard panel history (used when switching requests/protocols).
    pub(super) fn stop_stream_session(&mut self) {
        self.stream_generation = self.stream_generation.wrapping_add(1);
        if let Some(mut state) = self.stream_session.take()
            && let Some(session) = state.session.take()
        {
            self.close_stream_handle(session);
        }
    }

    /// Disconnect the active stream while preserving received lines on screen.
    pub(super) fn disconnect_stream_session(&mut self) {
        self.stream_generation = self.stream_generation.wrapping_add(1);
        if let Some(state) = &mut self.stream_session {
            state.connecting = false;
            if let Some(session) = state.session.take() {
                push_line(state, "end", "disconnected".into());
                self.close_stream_handle(session);
            }
        }
    }

    fn close_stream_handle(&self, session: StreamSessionState) {
        let Some(runtime) = self.runtime.as_ref() else {
            return;
        };
        match session {
            StreamSessionState::Ws(mut session) => {
                runtime.spawn(async move { session.close().await });
            }
            StreamSessionState::Sse(mut session) => {
                runtime.spawn(async move { session.close().await });
            }
        }
    }

    fn poll_stream_events(&mut self, cx: &mut Context<Self>) {
        // Drain first so line history can be mutated without holding the
        // session borrow; the queue bound caps how much can accumulate here.
        enum Drained {
            Ws(Vec<WsEvent>, bool),
            Sse(Vec<SseSessionEvent>, bool),
        }
        let drained = {
            let Some(state) = &mut self.stream_session else {
                return;
            };
            let Some(session) = &mut state.session else {
                return;
            };
            match session {
                StreamSessionState::Ws(session) => {
                    let mut events = Vec::new();
                    for _ in 0..1000 {
                        match session.try_recv() {
                            Ok(Some(event)) => {
                                let terminal = matches!(
                                    event,
                                    WsEvent::Closed { .. }
                                        | WsEvent::Overflowed
                                        | WsEvent::Failed(_)
                                );
                                events.push(event);
                                if terminal {
                                    break;
                                }
                            }
                            _ => break,
                        }
                    }
                    let finished = session.is_finished();
                    Drained::Ws(events, finished)
                }
                StreamSessionState::Sse(session) => {
                    let mut events = Vec::new();
                    for _ in 0..1000 {
                        match session.try_recv() {
                            Ok(Some(event)) => {
                                let terminal = matches!(
                                    event,
                                    SseSessionEvent::Closed
                                        | SseSessionEvent::Overflowed
                                        | SseSessionEvent::Failed(_)
                                );
                                events.push(event);
                                if terminal {
                                    break;
                                }
                            }
                            _ => break,
                        }
                    }
                    let finished = session.is_finished();
                    Drained::Sse(events, finished)
                }
            }
        };
        let Some(state) = &mut self.stream_session else {
            return;
        };
        let secrets_owned = state.secrets.clone();
        let secret_refs: Vec<&str> = secrets_owned.iter().map(String::as_str).collect();
        let mut changed = false;
        let mut ended: Option<(String, bool)> = None;
        match drained {
            Drained::Ws(events, finished) => {
                for event in events {
                    changed = true;
                    match event {
                        WsEvent::Text(text) => {
                            push_line(state, "in", redact_secrets(&text, &secret_refs));
                        }
                        WsEvent::Binary(bytes) => {
                            let text = if contains_secret_bytes(&bytes, &secret_refs) {
                                format!("<{} bytes> <REDACTED>", bytes.len())
                            } else {
                                format!("<{} bytes> {}", bytes.len(), hex_preview(&bytes, 32))
                            };
                            push_line(state, "bin", text);
                        }
                        WsEvent::Ping(bytes) => {
                            let preview = if contains_secret_bytes(&bytes, &secret_refs) {
                                "<REDACTED>".into()
                            } else {
                                hex_preview(&bytes, 125)
                            };
                            push_line(state, "ping", preview);
                        }
                        WsEvent::Pong(bytes) => {
                            let preview = if contains_secret_bytes(&bytes, &secret_refs) {
                                "<REDACTED>".into()
                            } else {
                                hex_preview(&bytes, 125)
                            };
                            push_line(state, "pong", preview);
                        }
                        WsEvent::Closed { code, reason } => {
                            let msg = match code {
                                Some(code) if !reason.is_empty() => {
                                    format!("closed ({code}) {reason}")
                                }
                                Some(code) => format!("closed ({code})"),
                                None => "closed".into(),
                            };
                            ended = Some((msg, false));
                        }
                        WsEvent::Overflowed => {
                            ended = Some((
                                "incoming queue overflowed; session terminated".into(),
                                true,
                            ));
                        }
                        WsEvent::Failed(msg) => {
                            ended = Some((redact_secrets(&msg, &secret_refs), true));
                        }
                    }
                }
                if ended.is_none() && finished {
                    ended = Some(("closed".into(), false));
                }
            }
            Drained::Sse(events, finished) => {
                for event in events {
                    changed = true;
                    match event {
                        SseSessionEvent::Event(event) => {
                            let evt_name = redact_secrets(&event.event, &secret_refs);
                            let data = redact_secrets(&event.data, &secret_refs);
                            let text = match &event.id {
                                Some(id) => format!(
                                    "[{}] {evt_name}: {data}",
                                    redact_secrets(id, &secret_refs)
                                ),
                                None => format!("{evt_name}: {data}"),
                            };
                            push_line(state, "evt", text);
                        }
                        SseSessionEvent::Reconnecting { attempt, delay_ms } => {
                            push_line(
                                state,
                                "retry",
                                format!("reconnect attempt {attempt} in {delay_ms} ms"),
                            );
                        }
                        SseSessionEvent::Closed => ended = Some(("closed".into(), false)),
                        SseSessionEvent::Overflowed => {
                            ended = Some((
                                "incoming queue overflowed; session terminated".into(),
                                true,
                            ));
                        }
                        SseSessionEvent::Failed(msg) => {
                            ended = Some((redact_secrets(&msg, &secret_refs), true));
                        }
                    }
                }
                if ended.is_none() && finished {
                    ended = Some(("closed".into(), false));
                }
            }
        }
        if let Some((reason, is_error)) = ended {
            changed = true;
            let handle = if let Some(state) = &mut self.stream_session {
                state.connecting = false;
                push_line(state, "end", reason.clone());
                state.session.take()
            } else {
                None
            };
            if let Some(session) = handle {
                self.close_stream_handle(session);
            }
            self.set_status(reason, is_error, cx);
        }
        if changed {
            cx.notify();
        }
    }
    pub(super) fn send_stream_message(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let text = self.stream_input.read(cx).value().to_string();
        let result = match self.stream_session.as_ref().and_then(|state| {
            state
                .session
                .as_ref()
                .map(|session| (state.websocket, session))
        }) {
            Some((true, StreamSessionState::Ws(session))) => session.send_text(text.clone()),
            Some(_) => Err(ProtocolError::InvalidRequest(
                "SSE sessions cannot send messages",
            )),
            None => Err(ProtocolError::Closed),
        };
        match result {
            Ok(()) => {
                Self::set_input(&self.stream_input, "", window, cx);
                if let Some(state) = &mut self.stream_session {
                    let secrets_owned = state.secrets.clone();
                    let secret_refs: Vec<&str> = secrets_owned.iter().map(String::as_str).collect();
                    push_line(state, "out", redact_secrets(&text, &secret_refs));
                }
            }
            Err(error) => self.set_status(format!("Cannot send: {error}"), true, cx),
        }
        cx.notify();
    }

    pub(super) fn render_stream_panel(&self, cx: &mut Context<Self>) -> AnyElement {
        let bg = cx.theme().background;
        let tab_bar_bg = cx.theme().tab_bar;
        let border = cx.theme().border;
        let muted_fg = cx.theme().muted_foreground;
        let mono = cx.theme().mono_font_family.clone();
        let label = self.protocol.label();
        let connected = self
            .stream_session
            .as_ref()
            .is_some_and(StreamPanelState::is_connected);
        let connecting = self
            .stream_session
            .as_ref()
            .is_some_and(|state| state.connecting);
        let websocket = self
            .stream_session
            .as_ref()
            .map(|state| state.websocket)
            .unwrap_or(matches!(self.protocol, RequestProtocol::WebSocket));

        let mut actions = div().flex().items_center().gap_1p5();
        if !websocket {
            actions = actions.child(
                Button::new("stream-reconnect-toggle")
                    .ghost()
                    .small()
                    .label(if self.stream_reconnect {
                        "Reconnect: On"
                    } else {
                        "Reconnect: Off"
                    })
                    .on_click(cx.listener(|view, _, _, cx| {
                        view.stream_reconnect = !view.stream_reconnect;
                        cx.notify();
                    })),
            );
        }
        actions = if connected || connecting {
            actions.child(
                Button::new("stream-disconnect")
                    .small()
                    .primary()
                    .label(if connecting { "Cancel" } else { "Disconnect" })
                    .on_click(cx.listener(|view, _, _, cx| {
                        view.disconnect_stream_session();
                        view.set_status("Disconnected", false, cx);
                        cx.notify();
                    })),
            )
        } else {
            actions.child(
                Button::new("stream-connect")
                    .small()
                    .primary()
                    .label("Connect")
                    .on_click(cx.listener(|view, _, window, cx| {
                        view.send(Some(window), cx);
                    })),
            )
        };

        let header = div()
            .h(px(36.))
            .px_3()
            .flex_shrink_0()
            .flex()
            .items_center()
            .justify_between()
            .gap_2()
            .bg(tab_bar_bg)
            .border_b_1()
            .border_color(border)
            .child(
                div()
                    .flex_shrink_0()
                    .text_size(px(11.))
                    .font_weight(FontWeight::MEDIUM)
                    .child(format!(
                        "{label} session{}",
                        if connected {
                            " · connected"
                        } else if connecting {
                            " · connecting…"
                        } else {
                            ""
                        }
                    )),
            )
            .child(actions);

        let mut body = div()
            .id("stream-messages")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .py_1();
        match &self.stream_session {
            Some(state) if !state.lines.is_empty() || connected || connecting => {
                // Render the newest window; the ring buffer keeps at most the
                // protocol history cap and byte cap.
                for line in state.lines.iter().rev().take(100).rev() {
                    body = body.child(
                        div()
                            .flex()
                            .gap_2()
                            .px_3()
                            .py_0p5()
                            .items_start()
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .w(px(36.))
                                    .text_size(px(10.))
                                    .text_color(muted_fg)
                                    .child(line.kind.clone()),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .font_family(mono.clone())
                                    .text_size(px(11.))
                                    .child(line.text.clone()),
                            ),
                    );
                }
            }
            _ => {
                body = body.child(
                    div().px_3().py_2().text_size(px(11.5)).text_color(muted_fg).child(
                        "No session. Press Connect (or Send) to open the stream; payloads stay in memory and are never saved.",
                    ),
                );
            }
        }

        let mut panel = div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .bg(bg)
            .child(header)
            .child(body);
        if connected && websocket {
            panel = panel.child(
                div()
                    .flex_shrink_0()
                    .flex()
                    .items_center()
                    .gap_2()
                    .px_3()
                    .py_2()
                    .border_t_1()
                    .border_color(border)
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(Input::new(&self.stream_input).small()),
                    )
                    .child(
                        Button::new("stream-send")
                            .small()
                            .primary()
                            .label("Send")
                            .on_click(cx.listener(|view, _, window, cx| {
                                view.send_stream_message(window, cx);
                            })),
                    ),
            );
        }
        panel.into_any_element()
    }
}

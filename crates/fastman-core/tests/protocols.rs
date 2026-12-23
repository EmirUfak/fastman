use fastman_core::model::{ApiRequest, Auth, RequestProtocol};
use fastman_core::protocols::{
    ProtocolLimits, SseOptions, SseSession, SseSessionEvent, WsEvent, WsOptions, WsSession,
};
use fastman_core::secrets::ResolvedVariables;
use futures_util::{SinkExt, StreamExt};
use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::protocol::Message;
use tokio_tungstenite::tungstenite::protocol::frame::Frame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::{Data as OpData, OpCode};

const SENTINEL: &str = "SENTINEL-SECRET-VALUE-1234567890";

fn resolved(pairs: &[(&str, &str)], secrets: &[&str]) -> ResolvedVariables {
    ResolvedVariables {
        values: pairs
            .iter()
            .map(|(k, v)| ((*k).into(), (*v).into()))
            .collect::<BTreeMap<_, _>>(),
        secret_names: secrets.iter().map(|s| (*s).into()).collect::<HashSet<_>>(),
        unresolved_secrets: BTreeMap::new(),
    }
}

fn ws_request(url: String) -> ApiRequest {
    let mut req = ApiRequest::new("GET", "WS fixture", url);
    req.protocol = RequestProtocol::WebSocket;
    req.timeout_ms = 5_000;
    req
}

fn sse_request(url: String) -> ApiRequest {
    let mut req = ApiRequest::new("GET", "SSE fixture", url);
    req.protocol = RequestProtocol::ServerSentEvents;
    req.timeout_ms = 5_000;
    req
}

type RecordedHeaders = Arc<Mutex<Vec<(String, String)>>>;

#[allow(clippy::result_large_err)]
async fn ws_echo_server(listener: TcpListener, recorded: RecordedHeaders, behavior: WsBehavior) {
    let (stream, _) = listener.accept().await.unwrap();
    let headers_for_cb = Arc::clone(&recorded);
    let mut ws = tokio_tungstenite::accept_hdr_async(
        stream,
        move |request: &tokio_tungstenite::tungstenite::http::Request<()>,
              mut response: tokio_tungstenite::tungstenite::http::Response<()>| {
            let mut seen = headers_for_cb.lock().unwrap();
            for (name, value) in request.headers() {
                seen.push((name.to_string(), value.to_str().unwrap_or("").to_owned()));
            }
            if let Some(offered) = request.headers().get("sec-websocket-protocol")
                && let Ok(text) = offered.to_str()
                && let Some(first) = text.split(',').next()
            {
                response
                    .headers_mut()
                    .insert("sec-websocket-protocol", first.trim().parse().unwrap());
            }
            Ok(response)
        },
    )
    .await
    .unwrap();
    match behavior {
        WsBehavior::Echo => {
            while let Some(Ok(message)) = ws.next().await {
                match &message {
                    Message::Text(text) if text.as_str() == "fragment" => {
                        let first =
                            Frame::message("hel".as_bytes(), OpCode::Data(OpData::Text), false);
                        let second =
                            Frame::message("lo".as_bytes(), OpCode::Data(OpData::Continue), true);
                        if ws.send(Message::Frame(first)).await.is_err() {
                            break;
                        }
                        if ws.send(Message::Frame(second)).await.is_err() {
                            break;
                        }
                    }
                    Message::Text(text) => {
                        if ws
                            .send(Message::text(format!("echo:{text}")))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Message::Binary(bytes) => {
                        if ws.send(Message::binary(bytes.to_vec())).await.is_err() {
                            break;
                        }
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            }
        }
        WsBehavior::Flood(count) => {
            for i in 0..count {
                if ws.send(Message::text(format!("flood-{i}"))).await.is_err() {
                    break;
                }
            }
            // Hold the socket open until the client goes away.
            while ws.next().await.is_some() {}
        }
        WsBehavior::Oversized => {
            let _ = ws.send(Message::text("x".repeat(4096))).await;
            while ws.next().await.is_some() {}
        }
    }
}

#[derive(Clone, Copy)]
enum WsBehavior {
    Echo,
    Flood(usize),
    Oversized,
}

async fn start_ws(behavior: WsBehavior) -> (String, RecordedHeaders, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let recorded: RecordedHeaders = Arc::new(Mutex::new(Vec::new()));
    let for_server = Arc::clone(&recorded);
    let handle = tokio::spawn(async move { ws_echo_server(listener, for_server, behavior).await });
    (format!("ws://{addr}/socket"), recorded, handle)
}

#[tokio::test]
async fn websocket_handshake_auth_subprotocol_text_binary_fragment_and_ping() {
    let (url, recorded, server) = start_ws(WsBehavior::Echo).await;
    let mut req = ws_request(url);
    req.auth = Auth::Bearer {
        token: "{{token}}".into(),
    };
    let vars = resolved(&[("token", SENTINEL)], &["token"]);
    let mut session = WsSession::connect(
        &req,
        &vars,
        WsOptions {
            subprotocols: vec!["chat.v2".into(), "other".into()],
            limits: ProtocolLimits::default(),
        },
    )
    .await
    .unwrap();
    assert_eq!(session.negotiated_subprotocol(), Some("chat.v2"));
    let saw_auth = {
        let headers = recorded.lock().unwrap();
        headers.iter().any(|(n, v)| {
            n.eq_ignore_ascii_case("authorization") && v == &format!("Bearer {SENTINEL}")
        })
    };
    assert!(saw_auth);

    session.send_text("hello").unwrap();
    session.send_binary(vec![0_u8, 159, 255]).unwrap();
    session.ping(b"hi".to_vec()).unwrap();

    let mut texts = Vec::new();
    let mut got_binary = false;
    let mut got_pong = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !(got_binary && got_pong && texts.iter().any(|t| t == "echo:hello")) {
        let event = tokio::time::timeout_at(deadline, session.recv())
            .await
            .expect("timed out waiting for events")
            .expect("session closed early");
        match event {
            WsEvent::Text(text) => texts.push(text),
            WsEvent::Binary(bytes) => {
                assert_eq!(bytes, vec![0_u8, 159, 255]);
                got_binary = true;
            }
            WsEvent::Pong(bytes) => {
                assert_eq!(bytes, b"hi".to_vec());
                got_pong = true;
            }
            WsEvent::Ping(_) => {}
            other => panic!("unexpected event {other:?}"),
        }
    }
    assert!(texts.contains(&"echo:hello".to_owned()));

    session.send_text("fragment").unwrap();
    let outcome = session
        .wait_for_text("hello", Duration::from_secs(5))
        .await
        .unwrap();
    match outcome.event {
        WsEvent::Text(text) => assert_eq!(text, "hello"),
        other => panic!("expected reassembled fragment, got {other:?}"),
    }

    session.close().await;
    assert!(session.send_text("late").is_err());
    let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
}

#[tokio::test]
async fn websocket_wait_for_text_skips_non_matches_within_timeout() {
    let (url, _recorded, server) = start_ws(WsBehavior::Echo).await;
    let req = ws_request(url);
    let mut session = WsSession::connect(&req, &resolved(&[], &[]), WsOptions::default())
        .await
        .unwrap();
    session.send_text("noise").unwrap();
    session.send_text("need-this").unwrap();
    let outcome = session
        .wait_for_text("need-this", Duration::from_secs(5))
        .await
        .unwrap();
    assert!(outcome.skipped >= 1, "skipped={}", outcome.skipped);
    let timed_out = session
        .wait_for_text("never-arrives", Duration::from_millis(150))
        .await;
    assert!(matches!(
        timed_out,
        Err(fastman_core::protocols::ProtocolError::Timeout)
    ));
    session.close().await;
    let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
}

#[tokio::test]
async fn websocket_incoming_overflow_terminates_bounded_session() {
    let (url, _recorded, server) = start_ws(WsBehavior::Flood(50)).await;
    let req = ws_request(url);
    let mut session = WsSession::connect(
        &req,
        &resolved(&[], &[]),
        WsOptions {
            subprotocols: vec![],
            limits: ProtocolLimits {
                queue_messages: 2,
                ..ProtocolLimits::default()
            },
        },
    )
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut texts = 0usize;
    let mut saw_overflow = false;
    while let Ok(Some(event)) = session.try_recv() {
        match event {
            WsEvent::Text(_) => texts += 1,
            WsEvent::Overflowed => {
                saw_overflow = true;
                break;
            }
            _ => {}
        }
        if texts > 10 {
            break;
        }
    }
    assert!(texts <= 2, "bounded queue leaked {texts} events");
    assert!(
        saw_overflow,
        "overflow must deliver WsEvent::Overflowed after buffered messages"
    );
    session.close().await;
    let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
}

#[tokio::test]
async fn websocket_oversized_message_is_rejected_without_delivery() {
    let (url, _recorded, server) = start_ws(WsBehavior::Oversized).await;
    let req = ws_request(url);
    let mut session = WsSession::connect(
        &req,
        &resolved(&[], &[]),
        WsOptions {
            subprotocols: vec![],
            limits: ProtocolLimits {
                max_message_bytes: 16,
                ..ProtocolLimits::default()
            },
        },
    )
    .await
    .unwrap();
    let mut saw_large_text = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let Some(event) = tokio::time::timeout_at(deadline, session.recv())
            .await
            .ok()
            .flatten()
        else {
            break;
        };
        match &event {
            WsEvent::Text(text) if text.len() > 16 => saw_large_text = true,
            WsEvent::Failed(_) | WsEvent::Closed { .. } | WsEvent::Overflowed => break,
            _ => {}
        }
    }
    assert!(!saw_large_text);
    session.close().await;
    let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
}

#[tokio::test]
async fn websocket_unresolved_secret_and_embedded_password_fail_before_connect() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut req = ws_request(format!("ws://{addr}/socket"));
    req.auth = Auth::Bearer {
        token: "{{token}}".into(),
    };
    let mut vars = resolved(&[], &["token"]);
    vars.unresolved_secrets
        .insert("token".into(), "not in store".into());
    let error = WsSession::connect(&req, &vars, WsOptions::default())
        .await
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "Secret variable {{token}} could not be resolved: not in store"
    );
    let accepted = tokio::time::timeout(Duration::from_millis(200), listener.accept()).await;
    assert!(accepted.is_err(), "no connection may be attempted");

    let mut bad = ws_request(format!("ws://user:{SENTINEL}@127.0.0.1:9/socket"));
    bad.auth = Auth::None;
    let error = WsSession::connect(&bad, &resolved(&[], &[]), WsOptions::default())
        .await
        .unwrap_err();
    let message = error.to_string();
    assert!(message.contains("embedded credentials"), "{message}");
    assert!(!message.contains(SENTINEL), "{message}");
}

#[tokio::test]
async fn websocket_event_debug_never_contains_payload() {
    let debug = format!("{:?}", WsEvent::Text(SENTINEL.to_owned()));
    assert!(!debug.contains(SENTINEL));
    let out = fastman_core::protocols::redact_secrets(&format!("got {SENTINEL} ok"), &[SENTINEL]);
    assert_eq!(out, "got <REDACTED> ok");
}

#[tokio::test]
async fn websocket_config_limits_are_enforced() {
    let (url, _recorded, server) = start_ws(WsBehavior::Echo).await;
    let req = ws_request(url);
    let error = WsSession::connect(
        &req,
        &resolved(&[], &[]),
        WsOptions {
            subprotocols: vec![],
            limits: ProtocolLimits {
                max_message_bytes: 0,
                ..Default::default()
            },
        },
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("limit out of range"));
    let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
}

// --- SSE fixtures -----------------------------------------------------------

async fn read_request_head(stream: &mut tokio::net::TcpStream) -> String {
    let mut buf = Vec::new();
    let mut byte = [0_u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        if stream.read_exact(&mut byte).await.is_err() {
            break;
        }
        buf.push(byte[0]);
        if buf.len() > 64 * 1024 {
            break;
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

async fn write_sse_head(stream: &mut tokio::net::TcpStream) {
    stream
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
}

#[tokio::test]
async fn sse_events_arrive_across_chunk_boundaries() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _head = read_request_head(&mut stream).await;
        write_sse_head(&mut stream).await;
        for piece in [
            &b"id: 42\r\nevent: upd"[..],
            b"ate\r",
            b"\ndata: first\r\ndata: second\n\n",
            b": comment\ndata: lonely\n\n",
        ] {
            stream.write_all(piece).await.unwrap();
            stream.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    });
    let req = sse_request(format!("http://{addr}/stream"));
    let mut session = SseSession::connect(req, resolved(&[], &[]), SseOptions::default())
        .await
        .unwrap();
    let first = session
        .wait_for(Some("update"), Some("first"), Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(first.event.data, "first\nsecond");
    assert_eq!(first.event.id.as_deref(), Some("42"));
    let second = session
        .wait_for(Some("message"), Some("lonely"), Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(second.event.data, "lonely");
    let timed_out = session
        .wait_for(None, Some("absent"), Duration::from_millis(150))
        .await;
    assert!(matches!(
        timed_out,
        Err(fastman_core::protocols::ProtocolError::Timeout)
    ));
    session.close().await;
    server.abort();
}

#[tokio::test]
async fn sse_reconnect_sends_last_event_id_only_when_opted_in() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let heads: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let heads_server = Arc::clone(&heads);
    let server = tokio::spawn(async move {
        for attempt in 0..2 {
            let (mut stream, _) = listener.accept().await.unwrap();
            let head = read_request_head(&mut stream).await;
            heads_server.lock().unwrap().push(head);
            write_sse_head(&mut stream).await;
            if attempt == 0 {
                stream
                    .write_all(b"retry: 10\nid: 7\ndata: one\n\n")
                    .await
                    .unwrap();
                stream.flush().await.unwrap();
                tokio::time::sleep(Duration::from_millis(20)).await;
            } else {
                stream.write_all(b"id: 8\ndata: two\n\n").await.unwrap();
                stream.flush().await.unwrap();
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
        }
    });
    let req = sse_request(format!("http://{addr}/stream"));
    let mut session = SseSession::connect(
        req,
        resolved(&[], &[]),
        SseOptions {
            reconnect: true,
            max_attempts: 2,
            backoff: Duration::from_millis(10),
            limits: ProtocolLimits::default(),
        },
    )
    .await
    .unwrap();
    let first = session
        .wait_for(None, Some("one"), Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(first.event.id.as_deref(), Some("7"));
    let second = session
        .wait_for(None, Some("two"), Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(second.event.id.as_deref(), Some("8"));
    assert!(
        second.skipped >= 1,
        "reconnecting notice expected, skipped={}",
        second.skipped
    );
    let heads_ok = {
        let recorded = heads.lock().unwrap();
        recorded.len() == 2 && recorded[1].to_lowercase().contains("last-event-id: 7")
    };
    assert!(heads_ok);
    session.close().await;
    server.abort();
}

#[tokio::test]
async fn sse_without_reconnect_opt_in_closes_after_disconnect() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _head = read_request_head(&mut stream).await;
        write_sse_head(&mut stream).await;
        stream.write_all(b"id: 1\ndata: once\n\n").await.unwrap();
        stream.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
    });
    let req = sse_request(format!("http://{addr}/stream"));
    let mut session = SseSession::connect(req, resolved(&[], &[]), SseOptions::default())
        .await
        .unwrap();
    let got = session
        .wait_for(None, Some("once"), Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(got.event.data, "once");
    let closed = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            match session.recv().await {
                Some(SseSessionEvent::Closed) => break,
                Some(SseSessionEvent::Reconnecting { .. }) => {
                    panic!("must not reconnect without opt-in")
                }
                Some(_) => continue,
                None => break,
            }
        }
    })
    .await;
    assert!(closed.is_ok());
    let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
}

#[tokio::test]
async fn sse_wrong_content_type_and_http_error_are_terminal() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _head = read_request_head(&mut stream).await;
        stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nhello",
            )
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_secs(5)).await;
    });
    let req = sse_request(format!("http://{addr}/stream"));
    let mut session = SseSession::connect(req, resolved(&[], &[]), SseOptions::default())
        .await
        .unwrap();
    let error = session
        .wait_for(None, None, Duration::from_secs(5))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("text/event-stream"), "{error}");
    server.abort();
}

#[tokio::test]
async fn wss_connect_initializes_tls_provider_without_panicking() {
    for verify_tls in [true, false] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                drop(stream);
            }
        });
        let mut req = ws_request(format!("wss://{addr}/socket"));
        req.verify_tls = verify_tls;
        req.timeout_ms = 2_000;
        let err = WsSession::connect(&req, &resolved(&[], &[]), WsOptions::default())
            .await
            .unwrap_err();
        assert!(
            matches!(err, fastman_core::protocols::ProtocolError::Transport(_)),
            "expected TLS/transport error for verify_tls={verify_tls}, got {err:?}"
        );
        let _ = server.await;
    }
}

#[tokio::test]
async fn websocket_outgoing_enforces_configured_max_message_bytes() {
    let (url, _recorded, server) = start_ws(WsBehavior::Echo).await;
    let req = ws_request(url);
    let mut session = WsSession::connect(
        &req,
        &resolved(&[], &[]),
        WsOptions {
            subprotocols: vec![],
            limits: ProtocolLimits {
                max_message_bytes: 8,
                ..ProtocolLimits::default()
            },
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        session.send_text("123456789"),
        Err(fastman_core::protocols::ProtocolError::TooLarge(8))
    ));
    assert!(matches!(
        session.send_binary(vec![0u8; 9]),
        Err(fastman_core::protocols::ProtocolError::TooLarge(8))
    ));
    session.send_text("123").unwrap();
    let got = session
        .wait_for_text("echo:123", Duration::from_secs(3))
        .await
        .unwrap();
    assert_eq!(got.event, WsEvent::Text("echo:123".into()));
    session.close().await;
    let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
}

#[tokio::test]
async fn sse_overflow_missing_content_type_http_error_and_midstream_drop() {
    // Missing Content-Type must be rejected.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _ = read_request_head(&mut stream).await;
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\ndata: hi\n\n")
            .await
            .unwrap();
    });
    let mut session = SseSession::connect(
        sse_request(format!("http://{addr}/no-ct")),
        resolved(&[], &[]),
        SseOptions::default(),
    )
    .await
    .unwrap();
    let err = session
        .wait_for(None, None, Duration::from_secs(3))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("text/event-stream"), "{err}");
    let _ = server.await;

    // Non-2xx status must be terminal Failed.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _ = read_request_head(&mut stream).await;
        stream
            .write_all(b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
    });
    let mut session = SseSession::connect(
        sse_request(format!("http://{addr}/503")),
        resolved(&[], &[]),
        SseOptions::default(),
    )
    .await
    .unwrap();
    let err = session
        .wait_for(None, None, Duration::from_secs(3))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("503"), "{err}");
    let _ = server.await;

    // Incoming SSE queue overflow must deliver SseSessionEvent::Overflowed.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _ = read_request_head(&mut stream).await;
        let mut payload =
            String::from("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n");
        for i in 0..20 {
            payload.push_str(&format!("data: evt-{i}\n\n"));
        }
        let _ = stream.write_all(payload.as_bytes()).await;
        tokio::time::sleep(Duration::from_secs(2)).await;
    });
    let mut session = SseSession::connect(
        sse_request(format!("http://{addr}/flood")),
        resolved(&[], &[]),
        SseOptions {
            limits: ProtocolLimits {
                queue_messages: 2,
                ..ProtocolLimits::default()
            },
            ..SseOptions::default()
        },
    )
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(250)).await;
    let mut events = 0usize;
    let mut saw_overflow = false;
    while let Ok(Some(ev)) = session.try_recv() {
        match ev {
            SseSessionEvent::Event(_) => events += 1,
            SseSessionEvent::Overflowed => {
                saw_overflow = true;
                break;
            }
            _ => {}
        }
    }
    assert!(events <= 2);
    assert!(saw_overflow, "SSE overflow must deliver Overflowed event");
    session.close().await;
    server.abort();

    // Mid-stream truncated chunked body without reconnect must emit Failed, not Closed.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _ = read_request_head(&mut stream).await;
        let _ = stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n9\r\ndata: a\n\n\r\n",
            )
            .await;
        // Close without terminating 0-length chunk.
        drop(stream);
    });
    let mut session = SseSession::connect(
        sse_request(format!("http://{addr}/drop")),
        resolved(&[], &[]),
        SseOptions::default(),
    )
    .await
    .unwrap();
    let mut saw_failed = false;
    while let Some(ev) = session.recv().await {
        if matches!(ev, SseSessionEvent::Failed(_)) {
            saw_failed = true;
            break;
        }
        assert!(
            !matches!(ev, SseSessionEvent::Closed),
            "mid-stream transport drop must not report clean Closed"
        );
    }
    assert!(
        saw_failed,
        "expected SseSessionEvent::Failed on mid-stream drop"
    );
    let _ = server.await;
}

#[test]
fn streaming_requests_are_rejected_by_storage_http_export_and_curl() {
    use fastman_core::{ChainStep, HttpEngine, Project, ProjectStore, RequestChain, curl, export};

    let dir = tempfile::tempdir().unwrap();
    let store = ProjectStore::at(dir.path());
    let mut project = Project::new("Stream Guards");
    let mut non_get = ws_request("ws://127.0.0.1:1/ws".into());
    non_get.method = "POST".into();
    project.collections[0].requests.push(non_get);
    assert!(store.save(&project).is_err());

    project.collections[0].requests[0].method = "GET".into();
    let ws_id = project.collections[0].requests[0].id.clone();
    project.chains.push(RequestChain {
        id: "bad-chain".into(),
        name: "Bad".into(),
        version: 1,
        steps: vec![ChainStep::new(ws_id)],
    });
    assert!(store.save(&project).is_err());

    let ws = ws_request("ws://127.0.0.1:1/ws".into());
    assert!(curl::to_curl_export(&ws, &Default::default(), false).is_err());
    let mut export_proj = Project::new("Export Guard");
    let col_id = export_proj.collections[0].id.clone();
    export_proj.collections[0].requests.push(ws.clone());
    let exported = export::postman(&export_proj, &col_id).unwrap();
    assert!(
        exported.warnings.iter().any(|w| w.contains("not exported")
            || w.contains("streaming")
            || w.contains("WebSocket")),
        "expected Postman export warning for streaming request, got {:?}",
        exported.warnings
    );

    let rt = tokio::runtime::Runtime::new().unwrap();
    let engine = HttpEngine::new().unwrap();
    assert!(rt.block_on(engine.send(&ws, &Default::default())).is_err());
}

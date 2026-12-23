use fastman_core::ProjectStore;
use fastman_core::model::{ApiRequest, Auth, RequestProtocol, SecretRef};
use futures_util::{SinkExt, StreamExt};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::protocol::Message;

const SENTINEL: &str = "SENTINEL-SECRET-VALUE-1234567890";

fn run_cli(home: &std::path::Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_fastman-cli"))
        .env("FASTMAN_HOME", home)
        .env("FASTMAN_TEST_TOKEN", SENTINEL)
        .args(args)
        .output()
        .unwrap()
}

type AuthSlot = Arc<Mutex<Option<String>>>;

#[allow(clippy::result_large_err)]
#[tokio::test(flavor = "multi_thread")]
async fn cli_ws_echo_redacts_echoed_secret_and_sse_streams() {
    // WebSocket echo fixture.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = listener.local_addr().unwrap();
    let auth_slot: AuthSlot = Arc::new(Mutex::new(None));
    let slot_server = Arc::clone(&auth_slot);
    let ws_server = tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let slot_conn = Arc::clone(&slot_server);
            tokio::spawn(async move {
                let slot_cb = Arc::clone(&slot_conn);
                let mut ws = tokio_tungstenite::accept_hdr_async(
            stream,
            move |request: &tokio_tungstenite::tungstenite::http::Request<()>, response: tokio_tungstenite::tungstenite::http::Response<()>| {
                *slot_cb.lock().unwrap() = request
                    .headers()
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                Ok(response)
            },
        )
        .await
        .unwrap();
                while let Some(Ok(message)) = ws.next().await {
                    match message {
                        Message::Text(text) if text.as_str() == "leak" => {
                            let secret = slot_conn
                                .lock()
                                .unwrap()
                                .clone()
                                .unwrap_or_default()
                                .replace("Bearer ", "");
                            if ws.send(Message::text(secret)).await.is_err() {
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
            });
        }
    });

    // SSE fixture.
    let sse_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sse_addr = sse_listener.local_addr().unwrap();
    let sse_server = tokio::spawn(async move {
        let (mut stream, _) = sse_listener.accept().await.unwrap();
        let mut head = Vec::new();
        let mut byte = [0_u8; 1];
        while !head.ends_with(b"\r\n\r\n") && stream.read_exact(&mut byte).await.is_ok() {
            head.push(byte[0]);
        }
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\nid: 1\ndata: first\n\nid: 2\ndata: second\n\n")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_secs(10)).await;
    });

    let home = tempfile::tempdir().unwrap();
    let store = ProjectStore::at(home.path());
    let mut project = store.create("Streaming API").unwrap();
    project.secret_variables.insert(
        "token".into(),
        SecretRef::Env {
            var: "FASTMAN_TEST_TOKEN".into(),
        },
    );
    let mut ws_req = ApiRequest::new("GET", "Echo socket", format!("ws://{ws_addr}/echo"));
    ws_req.protocol = RequestProtocol::WebSocket;
    ws_req.auth = Auth::Bearer {
        token: "{{token}}".into(),
    };
    let ws_id = ws_req.id.clone();
    let mut sse_req = ApiRequest::new("GET", "Feed", format!("http://{sse_addr}/stream"));
    sse_req.protocol = RequestProtocol::ServerSentEvents;
    let sse_id = sse_req.id.clone();
    project.collections[0].requests.push(ws_req);
    project.collections[0].requests.push(sse_req);
    store.save(&project).unwrap();

    // Plain `send` refuses streaming requests.
    let refused = run_cli(home.path(), &["send", &project.id, &ws_id]);
    assert!(!refused.status.success());
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("ws or sse command"),
        "{}",
        String::from_utf8_lossy(&refused.stderr)
    );

    // Wrong subcommand for the protocol also fails fast.
    let wrong = run_cli(home.path(), &["sse", &project.id, &ws_id]);
    assert!(!wrong.status.success());
    assert!(
        String::from_utf8_lossy(&wrong.stderr).contains("not a SSE request"),
        "{}",
        String::from_utf8_lossy(&wrong.stderr)
    );

    let output = run_cli(
        home.path(),
        &[
            "ws",
            &project.id,
            &ws_id,
            "--send",
            "hello",
            "--wait-for",
            "echo:hello",
            "--timeout-ms",
            "5000",
        ],
    );
    assert!(
        output.status.success(),
        "{} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("echo:hello"), "{stdout}");
    assert!(!stdout.contains(SENTINEL), "{stdout}");
    let expected_auth = format!("Bearer {SENTINEL}");
    assert_eq!(
        auth_slot.lock().unwrap().as_deref(),
        Some(expected_auth.as_str())
    );

    // Server echoes the credential back; CLI output must redact it.
    let leak = run_cli(
        home.path(),
        &[
            "ws",
            &project.id,
            &ws_id,
            "--send",
            "leak",
            "--wait-for",
            SENTINEL,
            "--timeout-ms",
            "5000",
        ],
    );
    assert!(
        leak.status.success(),
        "{}",
        String::from_utf8_lossy(&leak.stderr)
    );
    let leak_stdout = String::from_utf8(leak.stdout).unwrap();
    assert!(!leak_stdout.contains(SENTINEL), "{leak_stdout}");
    assert!(leak_stdout.contains("<REDACTED>"), "{leak_stdout}");

    let sse = run_cli(
        home.path(),
        &[
            "sse",
            &project.id,
            &sse_id,
            "--wait-for",
            "second",
            "--timeout-ms",
            "5000",
        ],
    );
    assert!(
        sse.status.success(),
        "{} {}",
        String::from_utf8_lossy(&sse.stdout),
        String::from_utf8_lossy(&sse.stderr)
    );
    let sse_stdout = String::from_utf8(sse.stdout).unwrap();
    let lines: Vec<serde_json::Value> = sse_stdout
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert!(lines.iter().any(|line| line["data"] == "first"));
    assert!(
        lines
            .iter()
            .any(|line| line["data"] == "second" && line["id"] == "2"),
        "{sse_stdout}"
    );

    ws_server.abort();
    sse_server.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_ws_invalid_send_hex_fails_before_connect_and_sse_event_filters() {
    let sse_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sse_addr = sse_listener.local_addr().unwrap();
    let sse_server = tokio::spawn(async move {
        let (mut stream, _) = sse_listener.accept().await.unwrap();
        let mut head = Vec::new();
        let mut byte = [0_u8; 1];
        while !head.ends_with(b"\r\n\r\n") && stream.read_exact(&mut byte).await.is_ok() {
            head.push(byte[0]);
        }
        let body = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\nevent: noise\nid: {SENTINEL}\ndata: skip-me\n\nevent: alert\nid: {SENTINEL}\ndata: keep-me\n\n"
        );
        stream.write_all(body.as_bytes()).await.unwrap();
    });

    let home = tempfile::tempdir().unwrap();
    let store = ProjectStore::at(home.path());
    let mut project = store.create("CLI Filters").unwrap();
    project.secret_variables.insert(
        "token".into(),
        SecretRef::Env {
            var: "FASTMAN_TEST_TOKEN".into(),
        },
    );
    let mut ws_req = ApiRequest::new("GET", "Closed socket", "ws://127.0.0.1:1/ws");
    ws_req.protocol = RequestProtocol::WebSocket;
    let ws_id = ws_req.id.clone();
    let mut sse_req = ApiRequest::new("GET", "Filtered feed", format!("http://{sse_addr}/events"));
    sse_req.protocol = RequestProtocol::ServerSentEvents;
    let sse_id = sse_req.id.clone();
    project.collections[0].requests.push(ws_req);
    project.collections[0].requests.push(sse_req);
    store.save(&project).unwrap();

    // Invalid hex must fail during argument parsing before attempting to connect.
    let bad_hex = run_cli(
        home.path(),
        &["ws", &project.id, &ws_id, "--send-hex", "zz"],
    );
    assert!(!bad_hex.status.success());
    let stderr = String::from_utf8_lossy(&bad_hex.stderr);
    assert!(stderr.contains("Invalid hex"), "{stderr}");

    // `--event alert` must filter out `noise` events and redact secrets in `id`.
    let filtered = run_cli(
        home.path(),
        &[
            "sse",
            &project.id,
            &sse_id,
            "--event",
            "alert",
            "--timeout-ms",
            "5000",
        ],
    );
    assert!(
        filtered.status.success(),
        "{}",
        String::from_utf8_lossy(&filtered.stderr)
    );
    let stdout = String::from_utf8(filtered.stdout).unwrap();
    assert!(!stdout.contains("skip-me"), "{stdout}");
    assert!(stdout.contains("keep-me"), "{stdout}");
    assert!(!stdout.contains(SENTINEL), "{stdout}");
    assert!(stdout.contains("<REDACTED>"), "{stdout}");

    let _ = tokio::time::timeout(Duration::from_secs(2), sse_server).await;
}

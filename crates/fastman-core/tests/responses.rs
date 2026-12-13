use fastman_core::{
    ApiRequest, CaptureError, CaptureFailure, CaptureRule, CaptureSource, ChainStep, HttpEngine,
    HttpError, ResolvedVariables, capture_step_response,
};
use flate2::{Compression, write::GzEncoder};
use std::{io::Write as _, time::Duration};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{TcpListener, TcpStream},
};

const CAP: usize = 2 * 1024 * 1024;
const TRANSFER_LIMIT: usize = 64 * 1024 * 1024;

async fn fixture() -> (TcpListener, ApiRequest) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let request = ApiRequest::new(
        "GET",
        "fixture",
        format!("http://{}", listener.local_addr().unwrap()),
    );
    (listener, request)
}

async fn accept(listener: TcpListener) -> TcpStream {
    let (mut connection, _) = listener.accept().await.unwrap();
    let mut headers = Vec::new();
    while !headers.ends_with(b"\r\n\r\n") {
        headers.push(connection.read_u8().await.unwrap());
    }
    connection
}

#[tokio::test]
async fn compressed_expansion_is_bounded_and_counted_after_decoding() {
    let mut gzip = GzEncoder::new(Vec::new(), Compression::fast());
    let buffer = [b'x'; 64 * 1024];
    for _ in 0..=TRANSFER_LIMIT / buffer.len() {
        gzip.write_all(&buffer).unwrap();
    }
    let compressed = gzip.finish().unwrap();
    let (listener, request) = fixture().await;
    let server = tokio::spawn(async move {
        let mut connection = accept(listener).await;
        connection.write_all(format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nContent-Type: text/plain; charset=\"UTF-8\"\r\n\r\n",
            compressed.len(),
        ).as_bytes()).await.unwrap();
        // The client may close at its decoded limit before all compressed bytes arrive.
        let _ = connection.write_all(&compressed).await;
    });
    let response = HttpEngine::new()
        .unwrap()
        .send_for_display(&request, &ResolvedVariables::default())
        .await
        .unwrap();
    assert_eq!(response.captured_bytes, CAP);
    assert_eq!(response.body.len(), CAP);
    assert!(response.body.iter().all(|&byte| byte == b'x'));
    assert!(response.decoded_bytes_observed > TRANSFER_LIMIT);
    assert!(response.decoded_bytes_observed <= TRANSFER_LIMIT + buffer.len());
    assert!(response.transfer_limited);
    assert!(response.truncated);
    assert_eq!(
        response.content_type.as_deref(),
        Some("text/plain; charset=\"UTF-8\"")
    );
    assert!(response.charset.unwrap().eq_ignore_ascii_case("utf-8"));
    assert!(
        !response
            .headers
            .iter()
            .any(|(key, _)| key == "content-length")
    );
    server.await.unwrap();
}

#[tokio::test]
async fn extraction_accepts_complete_json_with_wrong_type_but_rejects_incomplete_capture() {
    let engine = HttpEngine::new().unwrap();
    for padding in [1, CAP] {
        let (listener, request) = fixture().await;
        let server = tokio::spawn(async move {
            let mut connection = accept(listener).await;
            let prefix = b"{\"id\":42}";
            // Even a syntactically complete captured prefix is not the full body.
            connection.write_all(format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
                prefix.len() + padding,
            ).as_bytes()).await.unwrap();
            connection.write_all(prefix).await.unwrap();
            connection.write_all(&vec![b' '; padding]).await.unwrap();
        });
        let response = engine
            .send_with_secrets(&request, &ResolvedVariables::default())
            .await
            .unwrap();
        let mut step = ChainStep::new(&request.id);
        step.captures.push(CaptureRule {
            name: "id".into(),
            source: CaptureSource::JsonField {
                pointer: "/id".into(),
            },
            required: true,
            sensitive: false,
        });
        let capture = capture_step_response(&step, &response);
        if padding == 1 {
            assert_eq!(capture.unwrap()[0].value, 42);
        } else {
            assert!(matches!(
                capture,
                Err(CaptureFailure::Extraction {
                    reason: CaptureError::TruncatedBody,
                    ..
                })
            ));
        }
        server.await.unwrap();
    }
}

#[tokio::test]
async fn download_decodes_and_streams_past_capture_limit() {
    let (listener, request) = fixture().await;
    let mut gzip = GzEncoder::new(Vec::new(), Compression::fast());
    let body = vec![0xff; CAP + 1];
    gzip.write_all(&body).unwrap();
    let compressed = gzip.finish().unwrap();
    let server = tokio::spawn(async move {
        let mut connection = accept(listener).await;
        connection
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
                    compressed.len(),
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        connection.write_all(&compressed).await.unwrap();
    });
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("response.bin");
    let count = HttpEngine::new()
        .unwrap()
        .download(&request, &ResolvedVariables::default(), &path)
        .await
        .unwrap();
    assert_eq!(count, body.len());
    assert_eq!(std::fs::read(&path).unwrap(), body);
    assert_eq!(dir.path().read_dir().unwrap().count(), 1);
    server.await.unwrap();
}

#[tokio::test]
async fn failed_download_does_not_publish_or_leave_temporary_files() {
    let engine = HttpEngine::new().unwrap();
    let directory = tempfile::tempdir().unwrap();
    let destination = directory.path().join("response");
    for response in [
        b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\npartial".as_slice(),
        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n",
    ] {
        let (listener, request) = fixture().await;
        let server = tokio::spawn(async move {
            accept(listener).await.write_all(response).await.unwrap();
        });
        assert!(
            engine
                .download(&request, &ResolvedVariables::default(), &destination)
                .await
                .is_err()
        );
        assert_eq!(directory.path().read_dir().unwrap().count(), 0);
        server.await.unwrap();
    }
}

#[tokio::test]
async fn cancelled_or_racing_download_never_replaces_destination() {
    for cancel in [true, false] {
        let (listener, request) = fixture().await;
        let directory = tempfile::tempdir().unwrap();
        let destination = directory.path().join("response");
        let (finish, wait) = tokio::sync::oneshot::channel();
        let (response_started, response_started_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let mut connection = accept(listener).await;
            connection
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabc")
                .await
                .unwrap();
            response_started.send(()).unwrap();
            if wait.await.is_ok() {
                connection.write_all(b"d").await.unwrap();
            }
        });
        let path = destination.clone();
        let download = tokio::spawn(async move {
            HttpEngine::new()
                .unwrap()
                .download(&request, &ResolvedVariables::default(), &path)
                .await
        });
        tokio::time::timeout(Duration::from_secs(5), response_started_rx)
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let has_temp_file = directory.path().read_dir().unwrap().next().is_some();
                if has_temp_file {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(!destination.exists());
        if cancel {
            download.abort();
            assert!(download.await.unwrap_err().is_cancelled());
            drop(finish);
            assert_eq!(directory.path().read_dir().unwrap().count(), 0);
        } else {
            std::fs::write(&destination, b"previous file").unwrap();
            finish.send(()).unwrap();
            assert!(
                matches!(download.await.unwrap(), Err(HttpError::DownloadFile(error))
                if error.kind() == std::io::ErrorKind::AlreadyExists)
            );
            assert_eq!(std::fs::read(&destination).unwrap(), b"previous file");
            assert_eq!(directory.path().read_dir().unwrap().count(), 1);
        }
        server.await.unwrap();
    }
}

#[tokio::test]
async fn basic_auth_wire_token_is_redacted_in_display_and_split_utf8_previews_as_text() {
    let (listener, mut request) = fixture().await;
    request.auth = fastman_core::Auth::Basic {
        username: "alice".into(),
        password: "secret-basic-canary".into(),
    };
    let server = tokio::spawn(async move {
        let mut connection = accept(listener).await;
        // Echo the Base64 Authorization header value ("YWxpY2U6c2VjcmV0LWJhc2ljLWNhbmFyeQ==").
        let body = "echo Authorization: Basic YWxpY2U6c2VjcmV0LWJhc2ljLWNhbmFyeQ==";
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        connection.write_all(response.as_bytes()).await.unwrap();
    });
    let response = HttpEngine::new()
        .unwrap()
        .send_for_display(&request, &ResolvedVariables::default())
        .await
        .unwrap();
    let preview = response.body_preview(1024);
    assert!(
        !preview
            .text
            .contains("YWxpY2U6c2VjcmV0LWJhc2ljLWNhbmFyeQ==")
    );
    assert!(preview.text.contains("<REDACTED>"));
    server.await.unwrap();

    // Truncated multi-byte UTF-8 capture (first byte of 2-byte 'é' = 0xC3 at end) previews as UTF-8 text.
    let mut split = response;
    split.body = vec![b'h', b'i', 0xc3];
    split.captured_bytes = 3;
    split.decoded_bytes_observed = 4;
    split.truncated = true;
    let split_preview = split.body_preview(1024);
    assert_eq!(split_preview.text, "hi");
    assert!(split_preview.truncated);
}

#[tokio::test]
async fn download_timeout_returns_download_timeout_and_cleans_up_temp_file() {
    let (listener, mut request) = fixture().await;
    request.timeout_ms = 100;
    let directory = tempfile::tempdir().unwrap();
    let destination = directory.path().join("slow.bin");
    let server = tokio::spawn(async move {
        let mut connection = accept(listener).await;
        let _ = connection
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nabc")
            .await;
        tokio::time::sleep(Duration::from_millis(300)).await;
    });
    let err = HttpEngine::new()
        .unwrap()
        .download(&request, &ResolvedVariables::default(), &destination)
        .await
        .unwrap_err();
    assert!(matches!(err, HttpError::DownloadTimeout), "{err:?}");
    assert!(!destination.exists());
    assert_eq!(directory.path().read_dir().unwrap().count(), 0);
    server.await.unwrap();
}

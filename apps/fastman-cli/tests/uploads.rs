use fastman_core::{
    ApiRequest, ChainStep, HttpBody, MultipartPart, MultipartValue, ProjectStore, RequestChain,
    UploadFile,
};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

fn accept(listener: &TcpListener) -> TcpStream {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                return stream;
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(Instant::now() < deadline, "missing upload connection");
                thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("{error}"),
        }
    }
}

fn read_headers(stream: &mut impl BufRead) -> String {
    let mut headers = String::new();
    loop {
        assert_ne!(stream.read_line(&mut headers).unwrap(), 0);
        if headers.ends_with("\r\n\r\n") {
            return headers;
        }
    }
}

fn content_length(headers: &str) -> usize {
    headers
        .lines()
        .find_map(|line| line.strip_prefix("content-length: "))
        .unwrap()
        .parse()
        .unwrap()
}

fn file(name: &str, length: u64) -> UploadFile {
    UploadFile {
        name: name.into(),
        length,
        modified_ms: None,
    }
}

#[test]
fn sends_binary_and_multipart_and_rejects_unapproved_or_invalid_files() {
    let home = tempfile::tempdir().unwrap();
    let inputs = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let store = ProjectStore::at(home.path());
    let mut project = store.create("Uploads").unwrap();
    let bytes = b"file-canary\0\xff\x80";
    fs::write(inputs.path().join("data.bin"), bytes).unwrap();
    fs::write(inputs.path().join("empty.bin"), []).unwrap();
    let large_size = 64 * 1024 * 1024;
    fs::File::create(inputs.path().join("large.bin"))
        .unwrap()
        .set_len(large_size)
        .unwrap();

    let multipart = HttpBody::Multipart(vec![
        MultipartPart {
            name: "message".into(),
            content_type: Some("text/plain".into()),
            value: MultipartValue::Text {
                text: "hello".into(),
            },
        },
        MultipartPart {
            name: "upload".into(),
            content_type: Some("application/octet-stream".into()),
            value: MultipartValue::File {
                file: file("data.bin", bytes.len() as u64),
                filename: Some("payload.bin".into()),
            },
        },
        MultipartPart {
            name: "empty".into(),
            content_type: None,
            value: MultipartValue::File {
                file: file("empty.bin", 0),
                filename: None,
            },
        },
    ]);
    let add = |project: &mut fastman_core::Project, body: HttpBody, timeout_ms| {
        let mut request = ApiRequest::new("POST", "Upload", &origin);
        request.body = body;
        request.timeout_ms = timeout_ms;
        let id = request.id.clone();
        project.collections[0].requests.push(request);
        id
    };
    let inline = add(&mut project, HttpBody::Bytes(vec![0, 255, 128]), 2000);
    let raw_file = add(
        &mut project,
        HttpBody::File(file("data.bin", bytes.len() as u64)),
        2000,
    );
    let multi = add(&mut project, multipart.clone(), 2000);
    let slow = add(
        &mut project,
        HttpBody::File(file("large.bin", large_size)),
        500,
    );
    let mut chain = RequestChain::new("Upload then stop");
    chain
        .steps
        .extend([ChainStep::new(&slow), ChainStep::new(&inline)]);
    project.chains.push(chain.clone());
    let mut bad_metadata = multipart;
    if let HttpBody::Multipart(parts) = &mut bad_metadata {
        parts[0].content_type = Some("text/plain\r\nX-Extra: bad".into());
    }
    let mut invalid = vec![
        add(&mut project, bad_metadata, 1000),
        add(&mut project, HttpBody::File(file("missing.bin", 1)), 1000),
        add(&mut project, HttpBody::File(file("data.bin", 0)), 1000),
        add(
            &mut project,
            HttpBody::File(file("../data.bin", bytes.len() as u64)),
            1000,
        ),
        add(
            &mut project,
            HttpBody::File(UploadFile {
                modified_ms: Some(0),
                ..file("data.bin", bytes.len() as u64)
            }),
            1000,
        ),
    ];
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("data.bin", inputs.path().join("linked.bin")).unwrap();
        invalid.push(add(
            &mut project,
            HttpBody::File(file("linked.bin", bytes.len() as u64)),
            1000,
        ));
    }
    invalid.push(add(&mut project, HttpBody::File(file(".", 0)), 1000));
    store.save(&project).unwrap();

    let cli = || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_fastman-cli"));
        command
            .env("FASTMAN_HOME", home.path())
            .env("FASTMAN_UPLOAD_DIR", inputs.path())
            .env("FASTMAN_UPLOAD_ORIGIN", &origin)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    };
    let send = |id: &str| {
        let mut command = cli();
        command.args(["send", &project.id, id]);
        command
    };
    for id in invalid {
        let failure = send(&id).output().unwrap();
        assert!(!failure.status.success());
        assert!(String::from_utf8_lossy(&failure.stderr).contains("Invalid request body"));
    }
    assert!(
        !send(&raw_file)
            .env_remove("FASTMAN_UPLOAD_DIR")
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(
        !send(&raw_file)
            .env("FASTMAN_UPLOAD_ORIGIN", "http://example.invalid")
            .output()
            .unwrap()
            .status
            .success()
    );
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );

    for id in [&inline, &raw_file, &multi] {
        let child = send(id).spawn().unwrap();
        let mut stream = BufReader::new(accept(&listener));
        let headers = read_headers(&mut stream);
        let mut received = vec![0; content_length(&headers)];
        stream.read_exact(&mut received).unwrap();
        if id == &multi {
            let boundary = headers
                .lines()
                .find_map(|line| line.strip_prefix("content-type: multipart/form-data; boundary="))
                .unwrap();
            let mut expected = format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"message\"\r\nContent-Type: text/plain\r\n\r\nhello\r\n\
                 --{boundary}\r\nContent-Disposition: form-data; name=\"upload\"; filename=\"payload.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n"
            ).into_bytes();
            expected.extend_from_slice(bytes);
            expected.extend_from_slice(format!(
                "\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"empty\"; filename=\"empty.bin\"\r\n\r\n\r\n--{boundary}--\r\n"
            ).as_bytes());
            assert_eq!(received, expected);
        } else {
            assert!(headers.contains("content-type: application/octet-stream\r\n"));
            assert_eq!(
                received,
                if id == &inline {
                    &[0, 255, 128][..]
                } else {
                    bytes
                }
            );
        }
        stream
            .get_mut()
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .unwrap();
        assert!(child.wait_with_output().unwrap().status.success());
    }
    let run_chain = || {
        let mut command = cli();
        command.args([
            "chain",
            "run",
            "--project",
            &project.id,
            "--chain",
            &chain.id,
            "--origin",
            &origin,
            "--json",
        ]);
        command
    };
    let child = run_chain().spawn().unwrap();
    let mut stalled = BufReader::new(accept(&listener));
    assert_eq!(
        content_length(&read_headers(&mut stalled)),
        large_size as usize
    );
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(3));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["steps"][0]["failure"], "request_timeout");
    assert_eq!(report["steps"][1]["state"], "skipped");

    #[cfg(unix)]
    {
        // Use a longer request budget so the interrupt is the cause of failure.
        project.collections[0]
            .requests
            .iter_mut()
            .find(|request| request.id == slow)
            .unwrap()
            .timeout_ms = 5000;
        store.save(&project).unwrap();
        let child = run_chain().spawn().unwrap();
        let mut stalled = BufReader::new(accept(&listener));
        assert_eq!(
            content_length(&read_headers(&mut stalled)),
            large_size as usize
        );
        #[cfg(target_os = "linux")]
        {
            // A stalled 64 MiB upload must not read the whole file into memory.
            let status = fs::read_to_string(format!("/proc/{}/status", child.id())).unwrap();
            let high_water_kib: u64 = status
                .lines()
                .find_map(|line| line.strip_prefix("VmHWM:"))
                .unwrap()
                .split_whitespace()
                .next()
                .unwrap()
                .parse()
                .unwrap();
            assert!(high_water_kib * 1024 < large_size);
        }
        assert!(
            Command::new("kill")
                .args(["-s", "INT", &child.id().to_string()])
                .status()
                .unwrap()
                .success()
        );
        let output = child.wait_with_output().unwrap();
        assert_eq!(output.status.code(), Some(3));
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["steps"][0]["failure"], "cancelled");
        assert_eq!(report["steps"][1]["state"], "skipped");
    }
    let saved = fs::read_to_string(store.root().join(&project.id).join("project.json")).unwrap();
    assert!(!saved.contains("file-canary"));
    assert!(!saved.contains(inputs.path().to_str().unwrap()));
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

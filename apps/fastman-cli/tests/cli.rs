use fastman_core::{
    ApiRequest, AssertionRule, CaptureRule, CaptureSource, ChainInput, ChainInputTarget, ChainStep,
    Environment, KeyValue, ProjectStore, RequestChain, SecretRef,
};
use std::{
    fs,
    io::{Read, Write},
    net::TcpListener,
    process::Command,
};

#[test]
fn chain_exit_codes_environment_and_redacted_summaries() {
    let home = tempfile::tempdir().unwrap();
    let root_store = ProjectStore::at(home.path());
    let workspace = root_store.create_workspace("CI").unwrap();
    let store = root_store.for_workspace(&workspace.id).unwrap();
    let mut project = store.create("Chain fixture").unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let secret = "chain-canary-secret";
    let mut environment = Environment::new("staging");
    environment
        .variables
        .insert("stage".into(), "staging".into());
    environment.secret_variables.insert(
        "key".into(),
        SecretRef::Env {
            var: "FASTMAN_TEST_CHAIN_KEY".into(),
        },
    );
    project.environments.push(environment);
    let mut request = ApiRequest::new("GET", "Fixture", format!("{origin}/{{{{stage}}}}"));
    request.headers.push(KeyValue::new("X-Api-Key", "{{key}}"));
    request.timeout_ms = 1000;
    let step = ChainStep::new(&request.id);
    project.collections[0].requests.push(request);
    let mut passing = RequestChain::new("Passing");
    passing.steps.push(step.clone());
    let mut asserting = RequestChain::new("Assertion failure");
    let mut assertion_step = step.clone();
    assertion_step
        .assertions
        .push(AssertionRule::Status { expected: 204 });
    asserting
        .steps
        .extend([assertion_step, ChainStep::new(&step.request_id)]);
    let mut continuing = RequestChain::new("Continue after assertion failure");
    let mut producer = asserting.steps[0].clone();
    producer.continue_on_failure = true;
    producer.assertions.push(AssertionRule::Header {
        name: "set-cookie".into(),
        expected: "expected-assertion-canary".into(),
    });
    producer.captures.push(CaptureRule {
        name: "token".into(),
        source: CaptureSource::Header {
            name: "set-cookie".into(),
        },
        required: true,
        sensitive: true,
    });
    let mut dependent = ChainStep::new(&step.request_id);
    dependent.continue_on_failure = true;
    dependent.inputs.push(ChainInput {
        source_step_id: producer.id.clone(),
        capture_name: "token".into(),
        target: ChainInputTarget::BearerToken,
    });
    let implicit = ApiRequest::new("GET", "Legacy capture", format!("{origin}/{{{{token}}}}"));
    let mut implicit_step = ChainStep::new(&implicit.id);
    implicit_step.continue_on_failure = true;
    project.collections[0].requests.push(implicit);
    project
        .variables
        .insert("token".into(), "stale-fallback".into());
    continuing.steps.extend([
        producer,
        dependent,
        implicit_step,
        ChainStep::new(&step.request_id),
    ]);
    let mut expected_error = RequestChain::new("Expected HTTP error");
    let mut expected_step = step.clone();
    expected_step
        .assertions
        .push(AssertionRule::StatusRange { min: 400, max: 499 });
    expected_error.steps.push(expected_step);
    let mut cleanup_chain = RequestChain::new("Always run cleanup");
    let mut cleanup = ChainStep::new(&step.request_id);
    cleanup.always_run = true;
    cleanup_chain
        .steps
        .extend([step.clone(), ChainStep::new(&step.request_id), cleanup]);
    let mut capturing = RequestChain::new("Capture failure");
    let mut capture_step = step.clone();
    capture_step.captures.push(CaptureRule {
        name: "missing".into(),
        source: CaptureSource::Header {
            name: "X-Missing".into(),
        },
        required: true,
        sensitive: true,
    });
    capturing.steps.push(capture_step);
    let mut legacy_stale = RequestChain::new("Stopped producer and implicit cleanup");
    let mut stopped_producer = continuing.steps[0].clone();
    stopped_producer.continue_on_failure = false;
    let mut implicit_cleanup = continuing.steps[2].clone();
    implicit_cleanup.always_run = true;
    legacy_stale
        .steps
        .extend([stopped_producer, implicit_cleanup]);

    let mut graph = RequestChain::new("Graph cleanup failure");
    graph.version = 2;
    let mut finalizer = ChainStep::new(&step.request_id);
    finalizer.finalizer = true;
    finalizer.captures = capturing.steps[0].captures.clone();
    graph.steps.extend([finalizer, asserting.steps[0].clone()]);
    project.chains.extend([
        passing.clone(),
        asserting.clone(),
        continuing.clone(),
        expected_error.clone(),
        cleanup_chain.clone(),
        capturing.clone(),
        legacy_stale.clone(),
        graph.clone(),
    ]);
    store.save(&project).unwrap();
    let file = store.root().join(&project.id).join("project.json");
    let saved = fs::read(&file).unwrap();
    #[cfg(unix)]
    let (in_flight, connected) = std::sync::mpsc::channel();
    let server = std::thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        for status in [
            Some("200 OK"),
            Some("500 Internal Server Error"),
            Some("500 Internal Server Error"),
            Some("200 OK"),
            Some("500 Internal Server Error"),
            Some("404 Not Found"),
            Some("200 OK"),
            Some("200 OK"),
            Some("200 OK"),
            Some("200 OK"),
            None,
            Some("200 OK"),
            Some("200 OK"),
            Some("200 OK"),
            #[cfg(unix)]
            Some("interrupt"),
        ] {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(
                            std::time::Instant::now() < deadline,
                            "missing fixture connection"
                        );
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(error) => panic!("{error}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(2)))
                .unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                stream.read_exact(&mut byte).unwrap();
                request.push(byte[0]);
            }
            let request = String::from_utf8(request).unwrap();
            assert!(request.starts_with("GET /staging HTTP/"));
            assert!(request.contains(&format!("x-api-key: {secret}\r\n")));
            #[cfg(unix)]
            if status == Some("interrupt") {
                in_flight.send(()).unwrap();
                assert_eq!(stream.read(&mut [0]).unwrap(), 0);
                break;
            }
            if let Some(status) = status {
                write!(stream, "HTTP/1.1 {status}\r\nConnection: close\r\nSet-Cookie: token={secret}\r\nContent-Length: {}\r\n\r\n{secret}", secret.len()).unwrap();
            }
        }
    });
    let command = |action: &str, chain_id: &str, env: &str, origin: &str| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_fastman-cli"));
        command
            .env("FASTMAN_HOME", home.path())
            .env("FASTMAN_TEST_CHAIN_KEY", secret)
            .args([
                "chain",
                action,
                "--workspace",
                &workspace.id,
                "--project",
                &project.id,
                "--chain",
                chain_id,
                "--origin",
                origin,
                "--env",
                env,
            ]);
        command
    };
    let run = |chain_id: &str, env: &str, additional: &[&str]| {
        let output = command("run", chain_id, env, &origin)
            .args(additional)
            .output()
            .unwrap();
        assert!(!String::from_utf8_lossy(&output.stdout).contains(secret));
        assert!(!String::from_utf8_lossy(&output.stderr).contains(secret));
        assert!(!String::from_utf8_lossy(&output.stdout).contains("expected-assertion-canary"));
        assert!(!String::from_utf8_lossy(&output.stderr).contains("expected-assertion-canary"));
        output
    };
    let validation = command("validate", &passing.id, "staging", &origin)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(validation.status.code(), Some(0));
    let report: serde_json::Value = serde_json::from_slice(&validation.stdout).unwrap();
    assert_eq!(report["outcome"], "valid");
    assert_eq!(report["steps"], serde_json::json!([]));
    assert_eq!(
        command("validate", &passing.id, "staging", "http://example.invalid")
            .output()
            .unwrap()
            .status
            .code(),
        Some(2)
    );
    let timed_out = run(&passing.id, "staging", &["--timeout-ms", "0", "--json"]);
    assert_eq!(timed_out.status.code(), Some(3));
    let report: serde_json::Value = serde_json::from_slice(&timed_out.stdout).unwrap();
    assert_eq!(report["steps"][0]["failure"], "run_timeout");
    let strict = "--fail-on-http-error";
    let passed = run(&passing.id, "staging", &[strict]);
    assert_eq!(passed.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&passed.stdout).contains("Step 1: passed"));
    let legacy = run(&passing.id, "staging", &[]);
    assert_eq!(legacy.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&legacy.stdout).contains("HTTP 500"));
    let report_file = home.path().join("chain-report.json");
    let report_path = report_file.to_str().unwrap();
    let failed = run(
        &cleanup_chain.id,
        "staging",
        &[strict, "--json", "--report", report_path],
    );
    assert_eq!(fs::read(&report_file).unwrap(), failed.stdout);
    assert_eq!(
        run(&cleanup_chain.id, "staging", &["--report", report_path])
            .status
            .code(),
        Some(2)
    );
    assert_eq!(fs::read(&report_file).unwrap(), failed.stdout);
    assert_eq!(failed.status.code(), Some(4));
    let report: serde_json::Value = serde_json::from_slice(&failed.stdout).unwrap();
    assert_eq!(report["schema_version"], 1);
    assert_eq!(report["outcome"], "failed");
    assert_eq!(report["exit_code"], 4);
    assert_eq!(report["steps"][0]["state"], "failed");
    assert_eq!(report["steps"][0]["failure"], "http_status_policy");
    assert_eq!(report["steps"][0]["response"]["status"], 500);
    assert_eq!(report["steps"][1]["state"], "skipped");
    assert_eq!(report["steps"][2]["state"], "passed");
    let failed = run(&passing.id, "staging", &[strict]);
    assert_eq!(failed.status.code(), Some(4));
    assert!(String::from_utf8_lossy(&failed.stdout).contains("unexpected HTTP 500"));
    assert_eq!(
        run(&expected_error.id, "staging", &[strict]).status.code(),
        Some(0)
    );
    let failed = run(&asserting.id, "staging", &[strict, "--json"]);
    assert_eq!(failed.status.code(), Some(4));
    let report: serde_json::Value = serde_json::from_slice(&failed.stdout).unwrap();
    assert_eq!(report["steps"][0]["failure"], "assertion");
    assert_eq!(report["steps"][1]["state"], "skipped");
    assert_eq!(run(&capturing.id, "staging", &[]).status.code(), Some(5));
    let failed = run(&continuing.id, "staging", &["--json"]);
    assert_eq!(failed.status.code(), Some(4));
    let report: serde_json::Value = serde_json::from_slice(&failed.stdout).unwrap();
    assert_eq!(
        report["steps"][0]["assertion_failures"],
        serde_json::json!([
            {"rule_index": 0, "reason": "status_mismatch"},
            {"rule_index": 1, "reason": "header_mismatch"},
        ])
    );
    assert_eq!(report["steps"][1]["failure"], "missing_dependency");
    assert_eq!(report["steps"][1]["response"], serde_json::Value::Null);
    assert_eq!(report["steps"][2]["failure"], "missing_dependency");
    assert_eq!(report["steps"][2]["response"], serde_json::Value::Null);
    assert_eq!(report["steps"][3]["state"], "passed");
    assert_eq!(run(&passing.id, "staging", &[]).status.code(), Some(3));
    assert_eq!(run(&passing.id, "missing", &[]).status.code(), Some(2));
    let failed = run(&legacy_stale.id, "staging", &["--json"]);
    assert_eq!(failed.status.code(), Some(4));
    let report: serde_json::Value = serde_json::from_slice(&failed.stdout).unwrap();
    assert_eq!(report["steps"][1]["failure"], "missing_dependency");
    assert_eq!(report["steps"][1]["response"], serde_json::Value::Null);

    let report_path = home.path().join("graph-report.json");
    let failed = run(
        &graph.id,
        "staging",
        &["--json", "--report", report_path.to_str().unwrap()],
    );
    assert_eq!(fs::read(report_path).unwrap(), failed.stdout);
    assert_eq!(failed.status.code(), Some(4));
    let report: serde_json::Value = serde_json::from_slice(&failed.stdout).unwrap();
    assert_eq!(report["steps"][0]["finalizer"], true);
    assert_eq!(report["steps"][0]["failure"], "capture");
    assert_eq!(report["steps"][0]["completion_index"], 1);
    assert_eq!(report["steps"][1]["failure"], "assertion");
    assert_eq!(report["steps"][1]["completion_index"], 0);
    #[cfg(unix)]
    {
        let child = command("run", &cleanup_chain.id, "staging", &origin)
            .arg("--json")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        connected
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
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
        assert_eq!(report["outcome"], "cancelled");
        assert_eq!(report["steps"][0]["failure"], "cancelled");
        assert_eq!(report["steps"][1]["state"], "skipped");
        assert_eq!(report["steps"][2]["state"], "skipped");
        assert!(!String::from_utf8_lossy(&output.stdout).contains(secret));
        assert!(!String::from_utf8_lossy(&output.stderr).contains(secret));
    }
    server.join().unwrap();

    assert_eq!(fs::read(&file).unwrap(), saved);
    assert!(!fs::read_to_string(&file).unwrap().contains(secret));
    let mut broken = project.clone();
    broken.chains[0].steps[0].request_id = "missing".into();
    fs::write(file, serde_json::to_vec(&broken).unwrap()).unwrap();
    let invalid = run(&passing.id, "staging", &["--json"]);
    assert_eq!(invalid.status.code(), Some(2));
    let report: serde_json::Value = serde_json::from_slice(&invalid.stdout).unwrap();
    assert_eq!(report["exit_code"], 2);
    assert_eq!(report["steps"], serde_json::json!([]));
}

#[test]
fn import_list_and_error_paths() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("data");
    let input = dir.path().join("collection.json");
    fs::write(&input, r#"{"info":{"name":"CLI Collection","schema":"https://example.com/schema/collection/v2.1.0/collection.json"},"event":[],"item":[{"name":"Request","request":{"method":"GET","url":"http://localhost"}}]}"#).unwrap();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_fastman-cli"))
            .env("FASTMAN_HOME", &home)
            .args(args)
            .output()
            .unwrap()
    };
    let empty = run(&["list"]);
    assert!(empty.status.success());
    assert!(empty.stdout.is_empty());
    let imported = run(&["import-collection", input.to_str().unwrap()]);
    assert!(imported.status.success());
    assert!(String::from_utf8_lossy(&imported.stdout).contains("Imported 1 request(s)"));
    assert!(String::from_utf8_lossy(&imported.stderr).contains("Collection scripts not imported"));
    let listed = run(&["list"]);
    assert!(listed.status.success());
    assert!(String::from_utf8_lossy(&listed.stdout).contains("CLI Collection"));
    let version = run(&["--version"]);
    assert!(version.status.success());
    assert_eq!(
        String::from_utf8_lossy(&version.stdout).trim(),
        format!("fastman-cli {}", env!("CARGO_PKG_VERSION"))
    );
    let help = run(&["--help"]);
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stderr).contains(env!("CARGO_PKG_VERSION")));
    let bad = run(&["send", "not-a-uuid", "missing"]);
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("Invalid project ID"));
    assert!(!run(&["unknown"]).status.success());
}

#[test]
fn import_blocks_plaintext_secrets_by_default_and_escapes_terminal_sequences() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("data");
    let secret_col = dir.path().join("secret.json");
    fs::write(
        &secret_col,
        r#"{"info":{"name":"Evil\u001b[31mAPI","schema":"https://example.com/schema/collection/v2.1.0/collection.json"},"item":[{"name":"AuthReq","request":{"method":"GET","url":"https://example.com?api_key=q_canary","header":[{"key":"Authorization","value":"Token secret_canary"},{"key":"Accept","value":"application/json"}]}}]}"#,
    )
    .unwrap();

    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_fastman-cli"))
            .env("FASTMAN_HOME", &home)
            .args(args)
            .output()
            .unwrap()
    };

    // Default import must refuse to persist sensitive fields.
    let refused = run(&["import-collection", secret_col.to_str().unwrap()]);
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("--strip-secrets"));
    assert!(run(&["list"]).stdout.is_empty());

    // --strip-secrets saves project without persisting any canary secrets.
    let stripped = run(&[
        "import-collection",
        "--strip-secrets",
        secret_col.to_str().unwrap(),
    ]);
    assert!(
        stripped.status.success(),
        "{:?}",
        String::from_utf8_lossy(&stripped.stderr)
    );
    let stdout = String::from_utf8_lossy(&stripped.stdout);
    assert!(!stdout.contains('\x1b'));
    assert!(stdout.contains("\\u{1b}[31m"));

    let listed = run(&["list"]);
    let list_out = String::from_utf8_lossy(&listed.stdout);
    assert!(!list_out.contains('\x1b'));
    assert!(list_out.contains("\\u{1b}[31m"));

    let store = ProjectStore::at(&home);
    let projects = store.list().unwrap();
    assert_eq!(projects.len(), 1);
    let json = fs::read_to_string(home.join(&projects[0].id).join("project.json")).unwrap();
    assert!(!json.contains("secret_canary"));
    assert!(!json.contains("q_canary"));

    // --allow-plaintext-secrets explicitly permits storage with warning.
    let allowed = run(&[
        "import-collection",
        "--allow-plaintext-secrets",
        secret_col.to_str().unwrap(),
    ]);
    assert!(allowed.status.success());
    assert!(String::from_utf8_lossy(&allowed.stderr).contains("Warning: persisting"));
}

#[test]
fn send_escapes_control_sequences_unless_raw_is_specified() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("data");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let server = std::thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf);
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nhi\x1b[2Jend!")
                .unwrap();
        }
    });

    let store = ProjectStore::at(&home);
    let mut project = store.create("EscapeTest").unwrap();
    let req = ApiRequest::new("GET", "Ping", format!("http://{addr}/ping"));
    let req_id = req.id.clone();
    project.collections[0].requests.push(req);
    store.save(&project).unwrap();

    let safe = Command::new(env!("CARGO_BIN_EXE_fastman-cli"))
        .env("FASTMAN_HOME", &home)
        .args(["send", &project.id, &req_id])
        .output()
        .unwrap();
    assert!(safe.status.success());
    let safe_out = String::from_utf8_lossy(&safe.stdout);
    assert!(!safe_out.contains('\x1b'));
    assert!(safe_out.contains("hi\\u{1b}[2Jend!"));

    let raw = Command::new(env!("CARGO_BIN_EXE_fastman-cli"))
        .env("FASTMAN_HOME", &home)
        .args(["send", "--raw", &project.id, &req_id])
        .output()
        .unwrap();
    assert!(raw.status.success());
    assert!(raw.stdout.windows(4).any(|w| w == b"\x1b[2J"));

    server.join().unwrap();
}

#[test]
fn send_resolves_environments_and_env_secret_refs_without_plaintext_on_disk() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("data");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let server = std::thread::spawn(move || {
        for _ in 0..3 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut raw = Vec::new();
            let mut chunk = [0u8; 512];
            while !raw.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = stream.read(&mut chunk).unwrap_or(0);
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&chunk[..n]);
                if raw.len() > 16 * 1024 {
                    break;
                }
            }
            let text = String::from_utf8_lossy(&raw);
            let request_line = text.lines().next().unwrap_or("");
            let api_key_line = text
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("x-api-key:"))
                .unwrap_or("");
            let body = format!("{request_line}\n{api_key_line}");
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(response.as_bytes()).unwrap();
        }
    });

    let store = ProjectStore::at(&home);
    let mut project = store.create("EnvSecretCli").unwrap();
    project.variables.insert("host".into(), addr.to_string());
    project.variables.insert("stage".into(), "base".into());
    project.secret_variables.insert(
        "api_key".into(),
        SecretRef::Env {
            var: "FASTMAN_TEST_CLI_SECRET".into(),
        },
    );

    let mut local_env = Environment::new("local");
    local_env.variables.insert("stage".into(), "local".into());
    let local_id = local_env.id.clone();

    let mut staging_env = Environment::new("staging");
    staging_env
        .variables
        .insert("stage".into(), "staging".into());

    project.environments = vec![local_env, staging_env];
    project.active_environment = Some(local_id.clone());

    let mut req = ApiRequest::new("GET", "Check", "http://{{host}}/{{stage}}");
    req.headers.push(KeyValue::new("X-Api-Key", "{{api_key}}"));
    let req_id = req.id.clone();
    project.collections[0].requests.push(req);
    store.save(&project).unwrap();

    // Ensure disk JSON stores only the env var reference, never the runtime secret.
    let disk_json = fs::read_to_string(home.join(&project.id).join("project.json")).unwrap();
    assert!(disk_json.contains("FASTMAN_TEST_CLI_SECRET"));
    assert!(!disk_json.contains("super_secret_cli_token"));

    // 1) Default active environment (`local`)
    let active_out = Command::new(env!("CARGO_BIN_EXE_fastman-cli"))
        .env("FASTMAN_HOME", &home)
        .env("FASTMAN_TEST_CLI_SECRET", "super_secret_cli_token")
        .args(["send", &project.id, &req_id])
        .output()
        .unwrap();
    assert!(
        active_out.status.success(),
        "{}",
        String::from_utf8_lossy(&active_out.stderr)
    );
    let active_stdout = String::from_utf8_lossy(&active_out.stdout);
    assert!(active_stdout.contains("GET /local HTTP/1.1"));
    assert!(!active_stdout.contains("super_secret_cli_token"));
    assert!(active_stdout.contains("<REDACTED>"));

    // 2) Override by name; explicit raw output preserves the server's echo.
    let staging_out = Command::new(env!("CARGO_BIN_EXE_fastman-cli"))
        .env("FASTMAN_HOME", &home)
        .env("FASTMAN_TEST_CLI_SECRET", "super_secret_cli_token")
        .args(["send", "--raw", "--env", "staging", &project.id, &req_id])
        .output()
        .unwrap();
    assert!(
        staging_out.status.success(),
        "{}",
        String::from_utf8_lossy(&staging_out.stderr)
    );
    let staging_stdout = String::from_utf8_lossy(&staging_out.stdout);
    assert!(staging_stdout.contains("GET /staging HTTP/1.1"));
    assert!(staging_stdout.contains("super_secret_cli_token"));

    // 3) Override with `--env=<id>` form
    let id_flag = format!("--env={local_id}");
    let by_id_out = Command::new(env!("CARGO_BIN_EXE_fastman-cli"))
        .env("FASTMAN_HOME", &home)
        .env("FASTMAN_TEST_CLI_SECRET", "super_secret_cli_token")
        .args(["send", &id_flag, &project.id, &req_id])
        .output()
        .unwrap();
    assert!(by_id_out.status.success());
    assert!(String::from_utf8_lossy(&by_id_out.stdout).contains("GET /local HTTP/1.1"));

    // 4) Unknown `--env` fails non-zero before making a network call
    let bad_env = Command::new(env!("CARGO_BIN_EXE_fastman-cli"))
        .env("FASTMAN_HOME", &home)
        .env("FASTMAN_TEST_CLI_SECRET", "super_secret_cli_token")
        .args(["send", "--env", "nonexistent", &project.id, &req_id])
        .output()
        .unwrap();
    assert!(!bad_env.status.success());
    assert!(String::from_utf8_lossy(&bad_env.stderr).contains("Environment not found"));

    // 5) Missing secret env var fails non-zero with unresolved secret message
    let missing_secret = Command::new(env!("CARGO_BIN_EXE_fastman-cli"))
        .env("FASTMAN_HOME", &home)
        .env_remove("FASTMAN_TEST_CLI_SECRET")
        .args(["send", &project.id, &req_id])
        .output()
        .unwrap();
    assert!(!missing_secret.status.success());
    let missing_err = String::from_utf8_lossy(&missing_secret.stderr);
    assert!(missing_err.contains("api_key"));

    server.join().unwrap();

    #[cfg(target_os = "linux")]
    {
        project.secret_variables.insert(
            "api_key".into(),
            SecretRef::Keychain {
                key: "smoke-missing-backend".into(),
            },
        );
        store.save(&project).unwrap();
        let missing_backend = Command::new(env!("CARGO_BIN_EXE_fastman-cli"))
            .env("FASTMAN_HOME", &home)
            .env("PATH", dir.path())
            .args(["send", &project.id, &req_id])
            .output()
            .unwrap();
        assert!(!missing_backend.status.success());
        let error = String::from_utf8_lossy(&missing_backend.stderr);
        assert!(error.contains("api_key"), "{error}");
        assert!(
            error.contains("secret-tool (libsecret) is not installed"),
            "{error}"
        );
    }
}

mod chain;

use anyhow::{Context, Result, bail};
use fastman_core::{
    HttpEngine, OsSecretStore, ProjectStore, ProtocolLimits, SseOptions, SseSession,
    SseSessionEvent, WsEvent, WsOptions, WsSession, export, import, openapi, portable,
    protocols::redact_secrets,
    security::{sanitize_terminal_body, sanitize_terminal_line, summarize_sensitive_findings},
};
use std::path::Path;
use std::time::Duration;

enum WsOutbound {
    Text(String),
    Binary(Vec<u8>),
}

struct StreamArgs {
    project_id: String,
    request_id: String,
    env_selector: Option<String>,
    sends: Vec<WsOutbound>,
    wait_for: Option<String>,
    event_type: Option<String>,
    max_events: usize,
    timeout_ms: u64,
    subprotocols: Vec<String>,
    reconnect: bool,
    max_attempts: u32,
    backoff_ms: u64,
}

fn load_request(
    store: &ProjectStore,
    opts: &StreamArgs,
    websocket: bool,
) -> Result<(fastman_core::ApiRequest, fastman_core::ResolvedVariables)> {
    let project = store.load(&opts.project_id)?;
    load_request_from_project(&project, opts, websocket)
}

fn load_request_from_project(
    project: &fastman_core::Project,
    opts: &StreamArgs,
    websocket: bool,
) -> Result<(fastman_core::ApiRequest, fastman_core::ResolvedVariables)> {
    let request = project
        .find_request(&opts.request_id)
        .context("Request not found")?
        .clone();
    let expected = if websocket {
        fastman_core::RequestProtocol::WebSocket
    } else {
        fastman_core::RequestProtocol::ServerSentEvents
    };
    if request.protocol != expected {
        bail!(
            "Request {} is not a {} request",
            sanitize_terminal_line(&request.name),
            expected.label()
        );
    }
    let selected_env_id = if let Some(selector) = opts.env_selector.as_deref() {
        let env = project
            .find_environment_by_name_or_id(selector)
            .with_context(|| {
                format!(
                    "Environment not found: {}",
                    sanitize_terminal_line(selector)
                )
            })?;
        Some(env.id.as_str())
    } else {
        project.active_environment.as_deref()
    };
    let resolved = project.resolve_variables(selected_env_id, &OsSecretStore::default());
    Ok((request, resolved))
}

fn parse_stream_args(args: Vec<String>, websocket: bool) -> Result<StreamArgs> {
    let mut opts = StreamArgs {
        project_id: String::new(),
        request_id: String::new(),
        env_selector: None,
        sends: Vec::new(),
        wait_for: None,
        event_type: None,
        max_events: 100,
        timeout_ms: 10_000,
        subprotocols: Vec::new(),
        reconnect: false,
        max_attempts: 3,
        backoff_ms: 500,
    };
    let mut positional: Vec<String> = Vec::new();
    let mut iter = args.into_iter().peekable();
    while let Some(arg) = iter.next() {
        let (flag, inline_value) = match arg.split_once('=') {
            Some((name, value)) if name.starts_with("--") => {
                (name.to_owned(), Some(value.to_owned()))
            }
            _ => (arg.clone(), None),
        };
        let take_value = |iter: &mut std::iter::Peekable<std::vec::IntoIter<String>>,
                          inline: &Option<String>,
                          name: &str|
         -> Result<String> {
            if let Some(value) = inline {
                if value.is_empty() {
                    bail!("{name} value cannot be empty");
                }
                return Ok(value.clone());
            }
            let value = iter.next().context(format!("Missing value after {name}"))?;
            if value.trim().is_empty() {
                bail!("{name} value cannot be empty");
            }
            Ok(value)
        };
        match flag.as_str() {
            "--env" => opts.env_selector = Some(take_value(&mut iter, &inline_value, "--env")?),
            "--send" if websocket => opts.sends.push(WsOutbound::Text(take_value(
                &mut iter,
                &inline_value,
                "--send",
            )?)),
            "--send-hex" if websocket => {
                let raw = take_value(&mut iter, &inline_value, "--send-hex")?;
                opts.sends.push(WsOutbound::Binary(decode_hex(&raw)?));
            }
            "--wait-for" => {
                opts.wait_for = Some(take_value(&mut iter, &inline_value, "--wait-for")?)
            }
            "--event" if !websocket => {
                opts.event_type = Some(take_value(&mut iter, &inline_value, "--event")?)
            }
            "--subprotocol" if websocket => {
                let value = take_value(&mut iter, &inline_value, "--subprotocol")?;
                opts.subprotocols.extend(
                    value
                        .split(',')
                        .map(|part| part.trim().to_owned())
                        .filter(|part| !part.is_empty()),
                );
            }
            "--max-events" => {
                let value = take_value(&mut iter, &inline_value, "--max-events")?;
                opts.max_events = value.trim().parse().context("Invalid --max-events")?;
                if !(1..=10_000).contains(&opts.max_events) {
                    bail!("--max-events must be between 1 and 10000");
                }
            }
            "--timeout-ms" => {
                let value = take_value(&mut iter, &inline_value, "--timeout-ms")?;
                opts.timeout_ms = value.trim().parse().context("Invalid --timeout-ms")?;
                if !(100..=300_000).contains(&opts.timeout_ms) {
                    bail!("--timeout-ms must be between 100 and 300000");
                }
            }
            "--reconnect" if !websocket => {
                if inline_value.is_some() {
                    bail!("--reconnect does not take a value");
                }
                opts.reconnect = true;
            }
            "--max-attempts" if !websocket => {
                let value = take_value(&mut iter, &inline_value, "--max-attempts")?;
                opts.max_attempts = value.trim().parse().context("Invalid --max-attempts")?;
                if opts.max_attempts > 32 {
                    bail!("--max-attempts must be at most 32");
                }
            }
            "--backoff-ms" if !websocket => {
                let value = take_value(&mut iter, &inline_value, "--backoff-ms")?;
                opts.backoff_ms = value.trim().parse().context("Invalid --backoff-ms")?;
                if !(1..=60_000).contains(&opts.backoff_ms) {
                    bail!("--backoff-ms must be between 1 and 60000");
                }
            }
            s if s.starts_with('-') => bail!("Unknown option: {s}"),
            _ => positional.push(arg),
        }
    }
    if positional.len() != 2 {
        bail!("Expected <project-id> <request-id>");
    }
    opts.project_id = positional.remove(0);
    opts.request_id = positional.remove(0);
    Ok(opts)
}

fn decode_hex(text: &str) -> Result<Vec<u8>> {
    let text = text.trim();
    if !text.len().is_multiple_of(2) || text.len() > 2 * 1024 * 1024 {
        bail!("--send-hex must be even-length hex of at most 1 MiB");
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let bytes = text.as_bytes();
    let val = |b: u8| -> Result<u8> {
        match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            b'A'..=b'F' => Ok(b - b'A' + 10),
            _ => bail!("Invalid hex digit in --send-hex"),
        }
    };
    for pair in bytes.chunks(2) {
        out.push((val(pair[0])? << 4) | val(pair[1])?);
    }
    Ok(out)
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn contains_secret_bytes(bytes: &[u8], secrets: &[&str]) -> bool {
    secrets.iter().any(|secret| {
        !secret.is_empty()
            && bytes
                .windows(secret.len())
                .any(|window| window == secret.as_bytes())
    })
}

fn usage() {
    eprintln!(
        "Fastman CLI v{}\n\n  fastman-cli list\n  fastman-cli import-collection [--strip-secrets | --allow-plaintext-secrets] <export.json>\n  fastman-cli import-openapi [--apply] <spec.json|spec.yaml>\n  fastman-cli export-collection <project-id> [collection-id]\n  fastman-cli export-portable <project-id> [--output <new-file>]\n  fastman-cli import-portable <file.fastman.json>\n  fastman-cli send [--raw | --output <new-file>] [--env <name-or-id>] <project-id> <request-id>\n  fastman-cli ws [--env <name-or-id>] [--send <text>]... [--send-hex <hex>]... [--wait-for <text>] [--max-events <n>] [--timeout-ms <n>] [--subprotocol <a,b>]... <project-id> <request-id>\n  fastman-cli sse [--env <name-or-id>] [--event <type>] [--wait-for <text>] [--max-events <n>] [--timeout-ms <n>] [--reconnect [--max-attempts <n>] [--backoff-ms <n>]] <project-id> <request-id>\n  fastman-cli chain list --project <id> [--workspace <id>] [--json]\n  fastman-cli chain validate --project <id> --chain <id> --origin <origin> [--workspace <id>] [--trust-origin <origin>]... [--env <name-or-id>] [--json]\n  fastman-cli chain run --project <id> --chain <id> --origin <origin> [--workspace <id>] [--trust-origin <origin>]... [--env <name-or-id>] [--timeout-ms <0..300000>] [--fail-on-http-error] [--report <new-file>] [--json]\n  fastman-cli --version\n  fastman-cli --help\n\nimport-openapi previews by default; --apply saves a new project.\nexport-collection writes Postman v2.1 JSON to stdout.\nexport-portable writes deterministic Git-friendly Fastman JSON to stdout, or to a new file with --output (refuses existing files).\nimport-portable validates and saves a new project; it never overwrites an existing project ID.\n--output streams a successful response to a new file (unredacted, up to 512 MiB after decoding).\n\n--fail-on-http-error: fail on HTTP 4xx/5xx unless explicitly asserted.\nChain exit codes: 0 passed, 2 configuration/policy, 3 transport/timeout/cancellation, 4 assertion/HTTP status policy, 5 capture/missing dependency.\nProject data: FASTMAN_HOME or the OS local data directory /fastman",
        env!("CARGO_PKG_VERSION")
    );
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let Some(command) = args.next() else {
        usage();
        return Ok(());
    };
    if matches!(command.as_str(), "--version" | "-V") {
        println!("fastman-cli {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if matches!(command.as_str(), "--help" | "-h") {
        usage();
        return Ok(());
    }
    if command == "chain" {
        let args: Vec<_> = args.collect();
        let json_output = args.iter().any(|arg| arg == "--json");
        let code = match chain::run(args.into_iter()).await {
            Ok(code) => code,
            Err(error) => {
                if json_output {
                    println!(
                        "{}",
                        serde_json::json!({
                            "schema_version": 1, "exit_code": 2, "outcome": "failed",
                            "error": error.to_string(), "steps": [],
                        })
                    );
                } else {
                    eprintln!("Chain configuration: {error}");
                }
                2
            }
        };
        std::process::exit(code);
    }
    let store = ProjectStore::system_default()?;
    match command.as_str() {
        "list" => {
            let (projects, warnings) = store.list_resilient()?;
            for warning in warnings {
                eprintln!("Warning: {}", sanitize_terminal_line(&warning));
            }
            for project in projects {
                println!("{}\t{}", project.id, sanitize_terminal_line(&project.name));
            }
        }
        "import-collection" => {
            let mut strip_secrets = false;
            let mut allow_plaintext = false;
            let mut path: Option<String> = None;
            for arg in args {
                match arg.as_str() {
                    "--strip-secrets" => strip_secrets = true,
                    "--allow-plaintext-secrets" => allow_plaintext = true,
                    s if s.starts_with('-') => bail!("Unknown option for import-collection: {s}"),
                    _ if path.is_none() => path = Some(arg),
                    extra => bail!("Unexpected argument for import-collection: {extra}"),
                }
            }
            if strip_secrets && allow_plaintext {
                bail!("--strip-secrets and --allow-plaintext-secrets cannot be combined");
            }
            let path = path.context("Missing collection JSON filename")?;
            let json = import::read_import_file(Path::new(&path))?;
            let mut report = import::postman(&json)?;
            if !report.sensitive_fields.is_empty() {
                if strip_secrets {
                    let removed = report.sanitize_credentials();
                    eprintln!(
                        "Notice: moved {} recognized auth field(s) to session-only memory (not saved) and stripped {} sensitive field(s) before saving.",
                        removed.moved_to_session_auth, removed.stripped_fields
                    );
                } else {
                    let summary_text = sanitize_terminal_line(&summarize_sensitive_findings(
                        &report.sensitive_fields,
                    ));
                    let count = report.sensitive_fields.len();
                    if !allow_plaintext {
                        bail!(
                            "Refusing to persist {count} sensitive field(s) in plaintext ({summary_text}). Re-run with --strip-secrets or --allow-plaintext-secrets."
                        );
                    }
                    eprintln!(
                        "Warning: persisting {count} sensitive field(s) in plaintext project.json: {summary_text}"
                    );
                }
            }
            store.save_new(&report.project)?;
            println!(
                "Imported {} request(s) into {} ({})",
                report.requests_imported,
                sanitize_terminal_line(&report.project.name),
                report.project.id
            );
            for warning in report.warnings {
                eprintln!("Warning: {}", sanitize_terminal_line(&warning));
            }
        }
        "import-openapi" => {
            let mut apply = false;
            let mut path = None;
            for arg in args {
                match arg.as_str() {
                    "--apply" => apply = true,
                    option if option.starts_with('-') => {
                        bail!("Unknown option for import-openapi: {option}")
                    }
                    _ if path.is_none() => path = Some(arg),
                    extra => bail!("Unexpected argument for import-openapi: {extra}"),
                }
            }
            let path = path.context("Missing OpenAPI filename")?;
            let input = import::read_import_file(Path::new(&path))?;
            let report = openapi::import(&input)?;
            for warning in &report.warnings {
                eprintln!("Warning: {}", sanitize_terminal_line(warning));
            }
            if apply {
                store.save_new(&report.project)?;
                println!(
                    "Imported {} request(s) into {} ({})",
                    report.requests_imported,
                    sanitize_terminal_line(&report.project.name),
                    report.project.id
                );
            } else {
                println!(
                    "Preview: {} request(s) for {} ({})",
                    report.requests_imported,
                    sanitize_terminal_line(&report.project.name),
                    report.project.id
                );
                for request in &report.project.collections[0].requests {
                    println!(
                        "{}\t{}\t{}",
                        request.method,
                        sanitize_terminal_line(&request.name),
                        sanitize_terminal_line(&request.url)
                    );
                }
            }
        }
        "export-collection" => {
            let id = args.next().context("Missing project ID")?;
            let collection = args.next();
            if let Some(extra) = args.next() {
                bail!("Unexpected argument for export-collection: {extra}");
            }
            let project = store.load(&id)?;
            let collection = match (collection.as_deref(), project.collections.as_slice()) {
                (Some(id), _) => id,
                (None, [only]) => &only.id,
                (None, _) => bail!(
                    "Specify a collection ID ({} available): {}",
                    project.collections.len(),
                    project
                        .collections
                        .iter()
                        .map(|collection| format!(
                            "{} ({})",
                            sanitize_terminal_line(&collection.id),
                            sanitize_terminal_line(&collection.name)
                        ))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            };
            let report = export::postman(&project, collection)?;
            for warning in report.warnings {
                eprintln!("Warning: {}", sanitize_terminal_line(&warning));
            }
            println!("{}", report.json);
        }
        "export-portable" => {
            let id = args.next().context("Missing project ID")?;
            let mut output_path = None;
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--output" => {
                        if output_path.is_some() {
                            bail!("--output cannot be specified more than once");
                        }
                        let value = args
                            .next()
                            .filter(|value| !value.starts_with("--") && !value.trim().is_empty())
                            .context("Missing path after --output")?;
                        output_path = Some(value);
                    }
                    s if s.starts_with("--output=") => {
                        if output_path.is_some() {
                            bail!("--output cannot be specified more than once");
                        }
                        let value = &s["--output=".len()..];
                        if value.trim().is_empty() {
                            bail!("--output path cannot be empty");
                        }
                        output_path = Some(value.to_owned());
                    }
                    other => bail!("Unexpected argument for export-portable: {other}"),
                }
            }
            let project = store.load(&id)?;
            let report = portable::export(&project)?;
            for warning in report.warnings {
                eprintln!("Warning: {}", sanitize_terminal_line(&warning));
            }
            match output_path {
                Some(path) => {
                    portable::write_new_atomic(Path::new(&path), &report.json)?;
                    println!(
                        "Exported {} ({}) to {}",
                        sanitize_terminal_line(&project.name),
                        project.id,
                        sanitize_terminal_line(&path)
                    );
                }
                None => print!("{}", report.json),
            }
        }
        "import-portable" => {
            let path = args
                .next()
                .context("Missing portable collection filename")?;
            if let Some(extra) = args.next() {
                bail!("Unexpected argument for import-portable: {extra}");
            }
            let input = import::read_import_file(Path::new(&path))?;
            let project = portable::import(&input)?;
            if store.load(&project.id).is_ok() {
                bail!(
                    "Project {} ({}) already exists; refusing to overwrite",
                    project.id,
                    sanitize_terminal_line(&project.name)
                );
            }
            store.save_new(&project)?;
            println!(
                "Imported {} ({})",
                sanitize_terminal_line(&project.name),
                project.id
            );
        }
        "ws" | "sse" => {
            let websocket = command == "ws";
            let opts = parse_stream_args(args.collect(), websocket)?;
            let (request, resolved) = load_request(&store, &opts, websocket)?;
            if !request.verify_tls {
                eprintln!("Warning: TLS certificate verification is disabled for this request.");
            }
            let secrets_owned: Vec<String> = resolved
                .secret_values()
                .into_iter()
                .map(str::to_owned)
                .collect();
            let secrets: Vec<&str> = secrets_owned.iter().map(String::as_str).collect();
            let deadline = tokio::time::Instant::now() + Duration::from_millis(opts.timeout_ms);
            let mut matched = false;
            let mut printed = 0usize;
            if websocket {
                let mut session = WsSession::connect(
                    &request,
                    &resolved,
                    WsOptions {
                        subprotocols: opts.subprotocols.clone(),
                        limits: ProtocolLimits::default(),
                    },
                )
                .await?;
                println!(
                    "{}",
                    serde_json::json!({
                        "type": "connected",
                        "subprotocol": session.negotiated_subprotocol().map(sanitize_terminal_line),
                    })
                );
                for message in &opts.sends {
                    match message {
                        WsOutbound::Text(text) => session.send_text(text.clone())?,
                        WsOutbound::Binary(bytes) => session.send_binary(bytes.clone())?,
                    }
                }
                'ws_loop: loop {
                    if printed >= opts.max_events {
                        break;
                    }
                    let event = tokio::select! {
                        biased;
                        signal = tokio::signal::ctrl_c() => {
                            signal.context("Could not listen for Ctrl-C")?;
                            session.close().await;
                            bail!("Interrupted");
                        }
                        got = tokio::time::timeout_at(deadline, session.recv()) => {
                            match got {
                                Err(_) => {
                                    if opts.wait_for.is_some() && !matched {
                                        session.close().await;
                                        bail!("Timed out waiting for matching message");
                                    }
                                    break 'ws_loop;
                                }
                                Ok(None) => break 'ws_loop,
                                Ok(Some(event)) => event,
                            }
                        }
                    };
                    match &event {
                        WsEvent::Text(text) => {
                            if opts.wait_for.as_deref().is_some_and(|n| text.contains(n)) {
                                matched = true;
                            }
                            println!(
                                "{}",
                                serde_json::json!({
                                    "type": "text",
                                    "data": sanitize_terminal_line(&redact_secrets(text, &secrets)),
                                })
                            );
                            printed += 1;
                        }
                        WsEvent::Binary(bytes) => {
                            let shown = if contains_secret_bytes(bytes, &secrets) {
                                b"<REDACTED>".to_vec()
                            } else {
                                bytes.clone()
                            };
                            println!(
                                "{}",
                                serde_json::json!({ "type": "binary", "data_hex": encode_hex(&shown) })
                            );
                            printed += 1;
                        }
                        WsEvent::Ping(bytes) => {
                            let shown = if contains_secret_bytes(bytes, &secrets) {
                                b"<REDACTED>".to_vec()
                            } else {
                                bytes.clone()
                            };
                            println!(
                                "{}",
                                serde_json::json!({ "type": "ping", "data_hex": encode_hex(&shown) })
                            );
                            printed += 1;
                        }
                        WsEvent::Pong(bytes) => {
                            let shown = if contains_secret_bytes(bytes, &secrets) {
                                b"<REDACTED>".to_vec()
                            } else {
                                bytes.clone()
                            };
                            println!(
                                "{}",
                                serde_json::json!({ "type": "pong", "data_hex": encode_hex(&shown) })
                            );
                            printed += 1;
                        }
                        WsEvent::Closed { code, reason } => {
                            println!(
                                "{}",
                                serde_json::json!({
                                    "type": "closed", "code": code,
                                    "reason": sanitize_terminal_line(&redact_secrets(reason, &secrets)),
                                })
                            );
                            break;
                        }
                        WsEvent::Overflowed => {
                            session.close().await;
                            bail!("Incoming message queue overflowed; session terminated");
                        }
                        WsEvent::Failed(msg) => {
                            session.close().await;
                            bail!("{}", sanitize_terminal_line(&redact_secrets(msg, &secrets)));
                        }
                    }
                    if matched {
                        break;
                    }
                }
                session.close().await;
            } else {
                let mut session = SseSession::connect(
                    request,
                    resolved,
                    SseOptions {
                        reconnect: opts.reconnect,
                        max_attempts: opts.max_attempts,
                        backoff: Duration::from_millis(opts.backoff_ms),
                        limits: ProtocolLimits::default(),
                    },
                )
                .await?;
                'sse_loop: loop {
                    if printed >= opts.max_events {
                        break;
                    }
                    let event = tokio::select! {
                        biased;
                        signal = tokio::signal::ctrl_c() => {
                            signal.context("Could not listen for Ctrl-C")?;
                            session.close().await;
                            bail!("Interrupted");
                        }
                        got = tokio::time::timeout_at(deadline, session.recv()) => {
                            match got {
                                Err(_) => {
                                    if opts.wait_for.is_some() && !matched {
                                        session.close().await;
                                        bail!("Timed out waiting for matching event");
                                    }
                                    break 'sse_loop;
                                }
                                Ok(None) => break 'sse_loop,
                                Ok(Some(event)) => event,
                            }
                        }
                    };
                    match event {
                        SseSessionEvent::Event(found) => {
                            let type_ok =
                                opts.event_type.as_deref().is_none_or(|t| found.event == t);
                            if !type_ok {
                                continue;
                            }
                            if opts
                                .wait_for
                                .as_deref()
                                .is_some_and(|n| found.data.contains(n))
                            {
                                matched = true;
                            }
                            println!(
                                "{}",
                                serde_json::json!({
                                    "type": "event",
                                    "event": sanitize_terminal_line(&redact_secrets(&found.event, &secrets)),
                                    "data": sanitize_terminal_line(&redact_secrets(&found.data, &secrets)),
                                    "id": found.id.as_deref().map(|id| sanitize_terminal_line(&redact_secrets(id, &secrets))),
                                })
                            );
                            printed += 1;
                        }
                        SseSessionEvent::Reconnecting { attempt, delay_ms } => {
                            println!(
                                "{}",
                                serde_json::json!({
                                    "type": "reconnecting", "attempt": attempt, "delay_ms": delay_ms,
                                })
                            );
                        }
                        SseSessionEvent::Closed => {
                            println!("{}", serde_json::json!({ "type": "closed" }));
                            break;
                        }
                        SseSessionEvent::Overflowed => {
                            session.close().await;
                            bail!("Incoming event queue overflowed; session terminated");
                        }
                        SseSessionEvent::Failed(msg) => {
                            session.close().await;
                            bail!(
                                "{}",
                                sanitize_terminal_line(&redact_secrets(&msg, &secrets))
                            );
                        }
                    }
                    if matched {
                        break;
                    }
                }
                session.close().await;
            }
            if opts.wait_for.is_some() && !matched {
                bail!("Session ended before a matching message arrived");
            }
        }
        "send" => {
            let mut raw_output = false;
            let mut output_path = None;
            let mut env_selector: Option<String> = None;
            let mut positional = Vec::new();
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--raw" => raw_output = true,
                    "--output" => {
                        if output_path.is_some() {
                            bail!("--output cannot be specified more than once");
                        }
                        let value = args
                            .next()
                            .filter(|value| !value.starts_with("--") && !value.trim().is_empty())
                            .context("Missing path after --output")?;
                        output_path = Some(value);
                    }
                    s if s.starts_with("--output=") => {
                        if output_path.is_some() {
                            bail!("--output cannot be specified more than once");
                        }
                        let value = &s["--output=".len()..];
                        if value.trim().is_empty() {
                            bail!("--output path cannot be empty");
                        }
                        output_path = Some(value.to_owned());
                    }
                    "--env" => {
                        let value = args
                            .next()
                            .context("Missing environment name or ID after --env")?;
                        if value.trim().is_empty() {
                            bail!("--env value cannot be empty");
                        }
                        env_selector = Some(value);
                    }
                    s if s.starts_with("--env=") => {
                        let value = &s["--env=".len()..];
                        if value.trim().is_empty() {
                            bail!("--env value cannot be empty");
                        }
                        env_selector = Some(value.to_owned());
                    }
                    s if s.starts_with('-') => bail!("Unknown option for send: {s}"),
                    _ => positional.push(arg),
                }
            }
            if raw_output && output_path.is_some() {
                bail!("--raw and --output cannot be combined");
            }
            let mut pos_iter = positional.into_iter();
            let id = pos_iter.next().context("Missing project ID")?;
            let request_id = pos_iter.next().context("Missing request ID")?;
            if let Some(extra) = pos_iter.next() {
                bail!("Unexpected argument for send: {extra}");
            }
            let project = store.load(&id)?;
            let request = project
                .find_request(&request_id)
                .context("Request not found")?;
            if !request.protocol.is_http() {
                bail!(
                    "Request {} is a {} request; use the ws or sse command",
                    sanitize_terminal_line(&request.name),
                    request.protocol.label()
                );
            }
            let selected_env_id = if let Some(selector) = env_selector.as_deref() {
                let env = project
                    .find_environment_by_name_or_id(selector)
                    .with_context(|| {
                        format!(
                            "Environment not found: {}",
                            sanitize_terminal_line(selector)
                        )
                    })?;
                Some(env.id.as_str())
            } else {
                project.active_environment.as_deref()
            };
            if !request.verify_tls {
                eprintln!("Warning: TLS certificate verification is disabled for this request.");
            }
            let secret_store = OsSecretStore::default();
            let resolved = project.resolve_variables(selected_env_id, &secret_store);
            let engine = HttpEngine::new()?;
            if let Some(path) = output_path.as_deref() {
                let bytes = tokio::select! {
                    biased;
                    signal = tokio::signal::ctrl_c() => {
                        signal.context("Could not listen for Ctrl-C")?;
                        bail!("Download cancelled");
                    }
                    result = engine.download(request, &resolved, Path::new(path)) => result?,
                };
                println!("Saved {bytes} decoded bytes");
                return Ok(());
            }
            let result = if raw_output {
                engine.send_with_secrets(request, &resolved).await?
            } else {
                engine.send_for_display(request, &resolved).await?
            };
            let preview = result.body_preview(fastman_core::http::MAX_TEXT_PREVIEW_BYTES);
            let body_out = if raw_output {
                preview.text
            } else {
                sanitize_terminal_body(&preview.text).into()
            };
            println!(
                "HTTP {} {} · {} ms (headers {} ms · body read {} ms) · {}{}{}\n{}",
                result.status,
                sanitize_terminal_line(&result.reason),
                result.elapsed_ms,
                result.ttfb_ms,
                result.body_read_ms,
                result.size_summary(),
                if result.transfer_limited {
                    " (transfer limit reached)"
                } else if result.truncated {
                    " (capture truncated)"
                } else {
                    ""
                },
                if preview.truncated {
                    " (preview truncated)"
                } else {
                    ""
                },
                body_out
            );
        }
        _ => {
            usage();
            bail!("Unknown command: {}", sanitize_terminal_line(&command));
        }
    }
    Ok(())
}

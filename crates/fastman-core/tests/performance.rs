//! Opt-in localhost measurements, not timing-sensitive CI assertions.
//! Run: `cargo test --locked -p fastman-core --release --test performance -- --ignored --nocapture --test-threads=1`.

use fastman_core::{
    ApiRequest, CHAIN_SCHEMA_VERSION, ChainRunOptions, ChainStep, HttpEngine, MemorySecretStore,
    Project, RequestChain, run_chain_with_report,
};
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    time::sleep,
};

fn percentile(samples: &mut [Duration], percentile: usize) -> Duration {
    samples.sort_unstable();
    samples[(samples.len() * percentile).div_ceil(100) - 1]
}

fn report(label: &str, samples: &mut [Duration]) {
    println!(
        "{label}: p50 {:?}, p95 {:?}, p99 {:?} (n={})",
        percentile(samples, 50),
        percentile(samples, 95),
        percentile(samples, 99),
        samples.len()
    );
}

/// Localhost fixture: `/slow` delays 2 s, `/bin/<n>` returns 0xFF bytes,
/// `/<<n>>` returns <n> 'x' bytes. Keep-alive, one task per connection.
async fn spawn_fixture() -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let connections = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&connections);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            stream.set_nodelay(true).unwrap();
            counter.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(async move {
                let (reader, mut writer) = stream.into_split();
                let mut reader = BufReader::new(reader);
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        break;
                    }
                    let path = line.split_whitespace().nth(1).unwrap_or("/");
                    let (size, byte, delay) = if path == "/slow" {
                        (4, b'x', Some(Duration::from_secs(2)))
                    } else if let Some(size) = path.strip_prefix("/bin/") {
                        (size.parse().unwrap(), 0xFF, None)
                    } else {
                        (
                            path.trim_start_matches('/')
                                .split('?')
                                .next()
                                .unwrap()
                                .parse()
                                .unwrap(),
                            b'x',
                            None,
                        )
                    };
                    loop {
                        line.clear();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                            return;
                        }
                        if line == "\r\n" {
                            break;
                        }
                    }
                    if let Some(delay) = delay {
                        sleep(delay).await;
                    }
                    let header = format!("HTTP/1.1 200 OK\r\nContent-Length: {size}\r\n\r\n");
                    if writer.write_all(header.as_bytes()).await.is_err()
                        || writer.write_all(&vec![byte; size]).await.is_err()
                    {
                        break;
                    }
                }
            });
        }
    });
    (format!("{address}"), connections)
}

/// Minimal standalone client on the same fixture: raw TCP + HTTP/1.1
/// keep-alive, no pooling, TLS, redirects, or response decoding.
/// Measures transport+parse overhead below HttpEngine, not a product client.
async fn raw_client_latency(address: &str) {
    const WARMUP: usize = 20;
    const SAMPLES: usize = 100;
    let stream = TcpStream::connect(address).await.unwrap();
    stream.set_nodelay(true).unwrap();
    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader);
    for size in [0, 1024, 100 * 1024, 2 * 1024 * 1024 - 1] {
        let mut samples = Vec::with_capacity(SAMPLES);
        for iteration in 0..WARMUP + SAMPLES {
            let started = Instant::now();
            writer
                .write_all(format!("GET /{size} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").as_bytes())
                .await
                .unwrap();
            let mut header = Vec::new();
            let mut byte = [0u8; 1];
            while !header.ends_with(b"\r\n\r\n") {
                reader.read_exact(&mut byte).await.unwrap();
                header.push(byte[0]);
            }
            let mut body = vec![0u8; size];
            reader.read_exact(&mut body).await.unwrap();
            if iteration >= WARMUP {
                samples.push(started.elapsed());
            }
        }
        report(&format!("raw TcpStream {size:>8} bytes"), &mut samples);
    }
}

fn chain_options(origin: &str) -> ChainRunOptions<'_> {
    ChainRunOptions {
        primary_origin: origin,
        trusted_origins: &[],
        timeout: Duration::from_secs(60),
        fail_on_http_error: false,
    }
}

fn chain_project(url: &str, steps: usize) -> Project {
    let mut project = Project::new("Performance chain");
    let request = ApiRequest::new("GET", "perf step", url);
    let request_id = request.id.clone();
    project.collections[0].requests.push(request);
    project.chains.push(RequestChain {
        id: "perf-chain".into(),
        name: "Performance".into(),
        version: CHAIN_SCHEMA_VERSION,
        steps: (0..steps)
            .map(|_| ChainStep::new(request_id.clone()))
            .collect(),
    });
    project
}

fn rss_kib() -> Option<u64> {
    std::fs::read_to_string("/proc/self/status")
        .ok()?
        .lines()
        .find_map(|line| {
            let rest = line.strip_prefix("VmRSS:")?;
            rest.split_whitespace().next()?.parse().ok()
        })
}

#[tokio::test]
#[ignore = "run explicitly in release mode to measure localhost HTTP performance"]
async fn localhost_request_latency() {
    const WARMUP: usize = 20;
    const SAMPLES: usize = 100;
    let (address, connections) = spawn_fixture().await;
    let engine = HttpEngine::new().unwrap();
    let variables = BTreeMap::new();
    println!("localhost HTTP: {WARMUP} warmup, {SAMPLES} samples per payload");
    for size in [0, 1024, 100 * 1024, 2 * 1024 * 1024 - 1] {
        let request = ApiRequest::new("GET", "performance", format!("http://{address}/{size}"));
        let before_connections = connections.load(Ordering::Relaxed);
        let mut samples = Vec::with_capacity(SAMPLES);
        for iteration in 0..WARMUP + SAMPLES {
            let started = Instant::now();
            let response = engine.send(&request, &variables).await.unwrap();
            let elapsed = started.elapsed();
            assert_eq!(response.status, 200);
            assert_eq!(response.decoded_bytes_observed, size);
            assert!(!response.truncated);
            if iteration >= WARMUP {
                samples.push(elapsed);
            }
        }
        println!(
            "{size:>8} bytes: new connections: {}",
            connections.load(Ordering::Relaxed) - before_connections
        );
        report(&format!("HttpEngine {size:>8} bytes"), &mut samples);
    }
    raw_client_latency(&address).await;

    // Binary body: capture counting must not depend on UTF-8 validity.
    for size in [1024, 1024 * 1024] {
        let request = ApiRequest::new(
            "GET",
            "performance binary",
            format!("http://{address}/bin/{size}"),
        );
        let mut samples = Vec::new();
        for iteration in 0..WARMUP + SAMPLES {
            let started = Instant::now();
            let response = engine.send(&request, &variables).await.unwrap();
            assert_eq!(response.status, 200);
            assert_eq!(response.decoded_bytes_observed, size);
            if iteration >= WARMUP {
                samples.push(started.elapsed());
            }
        }
        report(&format!("HttpEngine {size:>8} binary bytes"), &mut samples);
    }

    // Slow body: elapsed is dominated by the fixed 2 s server delay.
    let request = ApiRequest::new("GET", "performance slow", format!("http://{address}/slow"));
    let mut samples = Vec::new();
    for _ in 0..5 {
        let started = Instant::now();
        let response = engine.send(&request, &variables).await.unwrap();
        assert_eq!(response.status, 200);
        samples.push(started.elapsed());
    }
    report("HttpEngine slow (2 s server delay)", &mut samples);
}

#[tokio::test]
#[ignore = "run explicitly in release mode to measure chain and cancellation latency"]
async fn chain_and_cancellation_latency() {
    let (address, _) = spawn_fixture().await;
    let origin = format!("http://{address}");
    let store = MemorySecretStore::new();

    for steps in [10usize, 100] {
        let project = chain_project(&format!("{origin}/0"), steps);
        for _ in 0..3 {
            let reports = run_chain_with_report(
                &project,
                "perf-chain",
                None,
                &store,
                chain_options(&origin),
                std::future::pending(),
            )
            .await
            .unwrap();
            assert_eq!(reports.len(), steps);
            assert!(reports.iter().all(|r| r.failure.is_none()));
        }
        let reps = if steps == 100 { 10 } else { 20 };
        let mut samples = Vec::new();
        for _ in 0..reps {
            let started = Instant::now();
            let reports = run_chain_with_report(
                &project,
                "perf-chain",
                None,
                &store,
                chain_options(&origin),
                std::future::pending(),
            )
            .await
            .unwrap();
            assert_eq!(reports.len(), steps);
            assert!(reports.iter().all(|r| r.failure.is_none()));
            samples.push(started.elapsed());
        }
        report(&format!("chain {steps} steps"), &mut samples);
    }

    // Cancellation during the 2 s slow response; cancel fires at 50 ms.
    let project = chain_project(&format!("{origin}/slow"), 1);
    let mut samples = Vec::new();
    for _ in 0..20 {
        let started = Instant::now();
        let reports = run_chain_with_report(
            &project,
            "perf-chain",
            None,
            &store,
            chain_options(&origin),
            sleep(Duration::from_millis(50)),
        )
        .await
        .unwrap();
        assert_eq!(
            reports[0].failure,
            Some(fastman_core::ChainFailure::Cancelled)
        );
        samples.push(started.elapsed());
    }
    report("chain cancel at 50 ms (slow response)", &mut samples);

    // Repeated-run memory: test-process RSS delta only, not a leak proof.
    let project = chain_project(&format!("{origin}/1024"), 10);
    println!(
        "RSS before repeated runs: {rss_before:?} KiB",
        rss_before = rss_kib()
    );
    for _ in 0..20 {
        let reports = run_chain_with_report(
            &project,
            "perf-chain",
            None,
            &store,
            chain_options(&origin),
            std::future::pending(),
        )
        .await
        .unwrap();
        assert!(reports.iter().all(|r| r.failure.is_none()));
    }
    println!(
        "RSS after 20x10-step runs: {rss_after:?} KiB",
        rss_after = rss_kib()
    );
}

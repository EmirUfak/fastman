use fastman_core::{ApiRequest, Auth, ProjectStore};
use std::{
    io::{Read as _, Write as _},
    net::TcpListener,
    process::Command,
};

#[test]
fn send_previews_binary_safely_and_output_exports_exact_bytes() {
    const SECRET: &str = "binary-canary";
    const BODY: &[u8] = b"\xff\x1bbinary-canary\x00";
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let home = tempfile::tempdir().unwrap();
    let store = ProjectStore::at(home.path());
    let mut project = store.create("Response fixture").unwrap();
    let mut request = ApiRequest::new(
        "GET",
        "Binary",
        format!("http://{}", listener.local_addr().unwrap()),
    );
    request.auth = Auth::Bearer {
        token: "{{token}}".into(),
    };
    project.variables.insert("token".into(), SECRET.into());
    let request_id = request.id.clone();
    project.collections[0].requests.push(request);
    store.save(&project).unwrap();
    let fixture = std::thread::spawn(move || {
        for _ in 0..4 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                stream.read_exact(&mut byte).unwrap();
                request.extend(byte);
            }
            assert!(String::from_utf8(request).unwrap().contains(SECRET));
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                BODY.len()
            )
            .unwrap();
            stream.write_all(BODY).unwrap();
        }
    });
    let send = |options: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_fastman-cli"))
            .env("FASTMAN_HOME", home.path())
            .arg("send")
            .args(options)
            .args([&project.id, &request_id])
            .output()
            .unwrap()
    };
    let safe = send(&[]);
    assert!(safe.status.success(), "{:?}", safe.stderr);
    let safe = String::from_utf8(safe.stdout).unwrap();
    assert!(safe.contains("decoded bytes observed"));
    assert!(safe.contains("<REDACTED>"));
    assert!(!safe.contains(SECRET));
    assert!(!safe.contains("ff 1b"));

    let raw = send(&["--raw"]);
    assert!(raw.status.success(), "{:?}", raw.stderr);
    assert!(String::from_utf8(raw.stdout).unwrap().contains("ff 1b 62"));

    let path = home.path().join("response.bin");
    let flags = ["--output", path.to_str().unwrap()];
    let saved = send(&flags);
    assert!(saved.status.success(), "{:?}", saved.stderr);
    assert_eq!(std::fs::read(&path).unwrap(), BODY);
    assert!(!send(&flags).status.success());
    assert_eq!(std::fs::read(&path).unwrap(), BODY);

    // `--output=<path>` works; repeated or flag-like `--output` values are rejected.
    let eq_path = home.path().join("response-eq.bin");
    let eq_flag = format!("--output={}", eq_path.to_str().unwrap());
    let saved_eq = send(&[&eq_flag]);
    assert!(saved_eq.status.success(), "{:?}", saved_eq.stderr);
    assert_eq!(std::fs::read(&eq_path).unwrap(), BODY);
    assert!(!send(&["--output", "--raw"]).status.success());
    assert!(!send(&[&eq_flag, &eq_flag]).status.success());
    fixture.join().unwrap();
}

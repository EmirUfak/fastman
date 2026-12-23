use fastman_core::{ApiRequest, Auth, ProjectStore, SecretRef, import};
use std::{fs, net::TcpListener, process::Command};

#[test]
fn openapi_preview_apply_export_and_postman_reimport() {
    let home = tempfile::tempdir().unwrap();
    let fixtures = tempfile::tempdir().unwrap();
    let path = fixtures.path().join("openapi.yaml");
    let input = include_str!("../../../crates/fastman-core/tests/fixtures/inventory.openapi.yaml");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let input = input.replace(
        "https://unreachable.example.test",
        &format!("http://{}", listener.local_addr().unwrap()),
    );
    fs::write(&path, input).unwrap();
    let command = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_fastman-cli"))
            .env("FASTMAN_HOME", home.path())
            .args(args)
            .output()
            .unwrap()
    };
    let path = path.to_str().unwrap();
    let output = command(&["import-openapi", path]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let preview = String::from_utf8(output.stdout).unwrap();
    assert!(preview.contains("Preview: 2 request(s)"));
    assert!(preview.contains("updateItem"));
    assert!(!preview.contains("-canary"));
    assert!(String::from_utf8_lossy(&output.stderr).contains("External example not fetched"));
    assert_eq!(fs::read_dir(home.path()).unwrap().count(), 0);

    let output = command(&["import-openapi", "--apply", path]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let store = ProjectStore::at(home.path());
    let project = store.list().unwrap().pop().unwrap();
    assert!(preview.contains(&project.id));
    assert!(matches!(
        project.collections[0].requests[0].auth,
        Auth::ApiKeyHeader { .. }
    ));
    let output = command(&["export-collection", &project.id]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let exported = String::from_utf8(output.stdout).unwrap();
    assert!(!exported.contains("-canary"));
    assert_eq!(import::postman(&exported).unwrap().requests_imported, 2);
    let collection_path = fixtures.path().join("collection.json");
    fs::write(&collection_path, exported).unwrap();
    let output = command(&["import-collection", collection_path.to_str().unwrap()]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let mut edited = store.load(&project.id).unwrap();
    edited.name = "Locally edited".into();
    store.save(&edited).unwrap();
    let again = command(&["import-openapi", "--apply", path]);
    assert!(!again.status.success());
    assert!(String::from_utf8_lossy(&again.stderr).contains("already exists"));
    assert_eq!(store.load(&project.id).unwrap().name, "Locally edited");
    assert_eq!(store.list().unwrap().len(), 2);
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn rejected_openapi_import_does_not_create_a_workspace() {
    let home = tempfile::tempdir().unwrap();
    let fixtures = tempfile::tempdir().unwrap();
    let path = fixtures.path().join("rejected.json");
    let invalid = [
        r#"{"openapi":"3.1.0","paths":{"/bad":{"$ref":"https://example.test/ref.json"}}}"#.into(),
        " ".repeat(import::MAX_IMPORT_BYTES + 1),
        r#"{"openapi":"3.1.0","paths":"#.into(),
    ];
    for input in invalid {
        fs::write(&path, input).unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_fastman-cli"))
            .env("FASTMAN_HOME", home.path())
            .args(["import-openapi", "--apply"])
            .arg(&path)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert_eq!(fs::read_dir(home.path()).unwrap().count(), 0);
    }
}

#[test]
fn portable_export_import_round_trip_is_deterministic_and_secret_free() {
    const SENTINEL: &str = "SENTINEL-SECRET-VALUE-1234567890";
    let home = tempfile::tempdir().unwrap();
    let home2 = tempfile::tempdir().unwrap();
    let fixtures = tempfile::tempdir().unwrap();

    let store = ProjectStore::at(home.path());
    let mut project = store.create("Portable API").unwrap();
    project.variables.insert("api_key".into(), SENTINEL.into());
    project.secret_variables.insert(
        "token".into(),
        SecretRef::Env {
            var: "API_TOKEN".into(),
        },
    );
    let mut request = ApiRequest::new("GET", "List", "https://example.test/users");
    request.auth = Auth::Bearer {
        token: "{{token}}".into(),
    };
    project.collections[0].requests.push(request);
    store.save(&project).unwrap();

    let run = |home: &std::path::Path, args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_fastman-cli"))
            .env("FASTMAN_HOME", home)
            .args(args)
            .output()
            .unwrap()
    };
    let output_path = fixtures.path().join("api.fastman.json");
    let output_str = output_path.to_str().unwrap();

    let output = run(
        home.path(),
        &["export-portable", &project.id, "--output", output_str],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let content = fs::read_to_string(&output_path).unwrap();
    assert!(!content.contains(SENTINEL));
    assert!(content.contains("fastman-portable-collection"));
    assert!(content.contains("Portable API"));

    let again = run(
        home.path(),
        &["export-portable", &project.id, "--output", output_str],
    );
    assert!(!again.status.success());
    assert_eq!(fs::read_to_string(&output_path).unwrap(), content);

    let collision = run(home.path(), &["import-portable", output_str]);
    assert!(!collision.status.success());
    assert!(
        String::from_utf8_lossy(&collision.stderr).contains("already exists"),
        "{}",
        String::from_utf8_lossy(&collision.stderr)
    );

    let imported = run(home2.path(), &["import-portable", output_str]);
    assert!(
        imported.status.success(),
        "{}",
        String::from_utf8_lossy(&imported.stderr)
    );
    let store2 = ProjectStore::at(home2.path());
    let projects = store2.list().unwrap();
    assert_eq!(projects.len(), 1);
    assert_eq!(projects[0].id, project.id);

    let stdout = run(home2.path(), &["export-portable", &project.id]);
    assert!(stdout.status.success());
    assert_eq!(String::from_utf8(stdout.stdout).unwrap(), content);
}

use fastman_core::{Auth, ProjectStore, import};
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

//! Deterministic, Git-friendly portable project export/import.
//!
//! The portable form is the stored project definition with machine-local and
//! credential state removed: no active environment, no upload timestamps, no
//! literal credentials, and no plaintext values for credential variables.
//! Serde maps are BTree-ordered and vectors keep definition order, so repeat
//! exports are byte-identical and a one-field edit is a one-line diff.

use crate::export::PostmanExport;
use crate::format_support::{
    find_sensitive_variables, protect_variables, stable_id, strip_auth_key_literals,
    variable_is_sensitive,
};
use crate::import::MAX_IMPORT_BYTES;
use crate::model::{ApiRequest, Auth, Folder, HttpBody, MultipartValue, Project, SecretRef};
use crate::secrets::validate_env_var_name;
use crate::security::{
    is_pure_template_secret_value, is_sensitive_header_name, is_sensitive_param_name,
    percent_decode, sanitize_request_credentials, split_url_parts, strip_url_userinfo,
    walk_sensitive_json_values,
};
use crate::storage::validate_project;
use crate::upload::{valid_file_name, valid_part_label};
use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::Path;

pub const PORTABLE_FORMAT: &str = "fastman-portable-collection";
pub const PORTABLE_SCHEMA_VERSION: u64 = 1;

pub type PortableExport = PostmanExport;

#[derive(Serialize)]
struct PortableFile<'a> {
    format: &'static str,
    schema_version: u64,
    project: &'a Project,
}

/// Export a whole project (collections, chains, environments) as deterministic
/// JSON safe to commit. Literal credentials become template references backed
/// by secret variables; sensitive variable values are omitted.
pub fn export(project: &Project) -> Result<PortableExport> {
    let mut project = project.clone();
    project.active_environment = None;

    let mut literals = BTreeSet::new();
    each_request_ref(&project, &mut |request| {
        literals.extend(credential_literals(request));
    });

    let mut secret_names = Vec::new();
    let mut warnings = Vec::new();
    each_request_mut(&mut project, &mut |request| {
        let (redacted, mut names) = sanitize_request_for_export(request);
        secret_names.append(&mut names);
        if redacted {
            warnings.push(format!(
                "Literal credential fields omitted for {}",
                request.name
            ));
        }
    });
    for name in secret_names {
        project
            .secret_variables
            .entry(name.clone())
            .or_insert_with(|| SecretRef::Env { var: name.clone() });
        project.variables.remove(&name);
    }

    let mut names = BTreeSet::new();
    let removed = protect_variables(&mut project, &mut names);
    let mut omitted = removed > 0;
    let scrubbed = scrub_scope(
        &mut project.variables,
        &mut project.secret_variables,
        &mut |name, value| names.contains(name) || value_matches_literal(value, &literals),
        "project",
    );
    omitted |= scrubbed > 0;
    for env in &mut project.environments {
        let env_id = env.id.clone();
        let count = scrub_scope(
            &mut env.variables,
            &mut env.secret_variables,
            &mut |name, value| {
                names.contains(name)
                    || variable_is_sensitive(name, value)
                    || value_matches_literal(value, &literals)
            },
            &env_id,
        );
        omitted |= count > 0;
    }
    if omitted {
        warnings.push("Credential variable values omitted".into());
    }

    let mut json = serde_json::to_string_pretty(&PortableFile {
        format: PORTABLE_FORMAT,
        schema_version: PORTABLE_SCHEMA_VERSION,
        project: &project,
    })?;
    json.push('\n');
    if json.len() > MAX_IMPORT_BYTES {
        bail!("Portable export exceeds maximum size ({MAX_IMPORT_BYTES} bytes)");
    }
    Ok(PortableExport { json, warnings })
}

/// Parse and validate a portable export without changing any workspace.
/// Rejects unknown/future formats, invalid stored definitions, path-like
/// upload names, and plaintext credential fields or variables.
pub fn import(input: &str) -> Result<Project> {
    if input.len() > MAX_IMPORT_BYTES {
        bail!("Portable collection exceeds maximum size ({MAX_IMPORT_BYTES} bytes)");
    }
    let mut value: Value = serde_json::from_str(input).context("Parse portable collection")?;
    let object = value
        .as_object_mut()
        .context("Portable collection must be a JSON object")?;
    if object.get("format").and_then(Value::as_str) != Some(PORTABLE_FORMAT) {
        bail!("Not a Fastman portable collection");
    }
    match object.get("schema_version").and_then(Value::as_u64) {
        Some(PORTABLE_SCHEMA_VERSION) => {}
        Some(version) => bail!("Unsupported portable schema version {version}"),
        None => bail!("Portable collection is missing its schema version"),
    }
    let project_value = object
        .remove("project")
        .context("Portable collection is missing its project")?;
    let mut project: Project =
        serde_json::from_value(project_value).context("Invalid portable project definition")?;
    project.active_environment = None;
    each_request_mut(&mut project, &mut strip_upload_metadata);
    validate_project(&project)?;

    let mut names = BTreeSet::new();
    find_sensitive_variables(&project, &mut names);
    if let Some(name) = project.variables.keys().find(|name| names.contains(*name)) {
        bail!("Portable collection contains plaintext credential variable '{name}'");
    }
    for env in &project.environments {
        if let Some((name, _)) = env
            .variables
            .iter()
            .find(|(name, value)| names.contains(*name) || variable_is_sensitive(name, value))
        {
            bail!(
                "Portable collection contains plaintext credential variable '{name}' in environment '{}'",
                env.name
            );
        }
    }
    validate_requests(&project)?;
    Ok(project)
}

fn validate_requests(project: &Project) -> Result<()> {
    let mut error: Option<anyhow::Error> = None;
    each_request_ref(project, &mut |request| {
        if error.is_some() {
            return;
        }
        if request_has_literal_credentials(request) {
            error = Some(anyhow::anyhow!(
                "Portable collection contains literal credential fields in request '{}'",
                request.name
            ));
            return;
        }
        if let Err(err) = validate_upload_metadata(&request.body, &request.name) {
            error = Some(err);
        }
    });
    match error {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

fn validate_upload_metadata(body: &HttpBody, request_name: &str) -> Result<()> {
    match body {
        HttpBody::File(file) => {
            if !valid_file_name(&file.name) {
                bail!(
                    "Upload file name '{}' in request '{request_name}' must be a single filename",
                    file.name
                );
            }
        }
        HttpBody::Multipart(parts) => {
            for part in parts {
                if !valid_part_label(&part.name) {
                    bail!("Invalid multipart field name in request '{request_name}'");
                }
                if let MultipartValue::File { file, filename, .. } = &part.value {
                    if !valid_file_name(&file.name) {
                        bail!(
                            "Upload file name '{}' in request '{request_name}' must be a single filename",
                            file.name
                        );
                    }
                    if let Some(name) = filename
                        && !valid_part_label(name)
                    {
                        bail!("Invalid multipart filename in request '{request_name}'");
                    }
                }
            }
        }
        _ => {}
    }
    Ok(())
}

/// Write contents to a new file atomically. Refuses to replace an existing
/// path (including a symlink); a file created concurrently is never clobbered.
pub fn write_new_atomic(path: &Path, contents: &str) -> Result<()> {
    match path.symlink_metadata() {
        Ok(_) => bail!("{} already exists; refusing to overwrite", path.display()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| format!("Inspect {}", path.display()));
        }
    }
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut temp = tempfile::Builder::new()
        .prefix(".fastman-portable-")
        .tempfile_in(parent)
        .with_context(|| format!("Create temporary file in {}", parent.display()))?;
    temp.write_all(contents.as_bytes())
        .context("Write portable export")?;
    temp.as_file().sync_all().context("Sync portable export")?;
    temp.into_temp_path()
        .persist_noclobber(path)
        .map_err(|error| error.error)
        .with_context(|| format!("Publish {}", path.display()))?;
    Ok(())
}

fn sanitize_request_for_export(request: &mut ApiRequest) -> (bool, Vec<String>) {
    strip_upload_metadata(request);
    let mut redacted = strip_auth_key_literals(request);
    let summary = sanitize_request_credentials(request);
    redacted |= summary.stripped_fields + summary.moved_to_session_auth > 0;
    request.path_params.retain(|row| {
        let keep = !is_sensitive_param_name(&row.key)
            || row.value.trim().is_empty()
            || is_pure_template_secret_value(&row.value);
        redacted |= !keep;
        keep
    });
    let mut secret_names = Vec::new();
    let mut reference = |value: &mut String, prefix: &str, names: &mut Vec<String>| {
        let (replacement, name) = auth_reference(&request.id, value, prefix);
        *value = replacement;
        if let Some(name) = name {
            redacted = true;
            names.push(name);
        }
    };
    match &mut request.auth {
        Auth::None => {}
        Auth::Bearer { token } => reference(token, "FASTMAN_BEARER_TOKEN", &mut secret_names),
        Auth::Basic { username, password } => {
            reference(username, "FASTMAN_BASIC_USERNAME", &mut secret_names);
            reference(password, "FASTMAN_BASIC_PASSWORD", &mut secret_names);
        }
        Auth::ApiKeyHeader { value, .. } | Auth::ApiKeyQuery { value, .. } => {
            reference(value, "FASTMAN_API_KEY", &mut secret_names)
        }
    }
    (redacted, secret_names)
}

fn auth_reference(request_id: &str, value: &str, prefix: &str) -> (String, Option<String>) {
    if value.is_empty() || is_pure_template_secret_value(value) {
        return (value.to_owned(), None);
    }
    let name = format!("{prefix}_{}", stable_id(request_id.as_bytes()).simple());
    (format!("{{{{{name}}}}}"), Some(name))
}

fn strip_upload_metadata(request: &mut ApiRequest) {
    match &mut request.body {
        HttpBody::File(file) => file.modified_ms = None,
        HttpBody::Multipart(parts) => {
            for part in parts {
                if let MultipartValue::File { file, .. } = &mut part.value {
                    file.modified_ms = None;
                }
            }
        }
        _ => {}
    }
}

fn is_literal_credential(value: &str) -> bool {
    !value.trim().is_empty() && !is_pure_template_secret_value(value)
}

fn custom_api_key_header(auth: &Auth, key: &str) -> bool {
    matches!(auth, Auth::ApiKeyHeader { name, .. } if key.eq_ignore_ascii_case(name))
}

fn custom_api_key_query(auth: &Auth, key: &str) -> bool {
    matches!(auth, Auth::ApiKeyQuery { name, .. } if key == name)
}

/// Literal (non-template) secret strings carried by a request, used for
/// scrubbing matching plaintext variables on export. Excludes Basic auth
/// usernames so common logins like "admin" do not scrub unrelated URLs.
fn credential_literals(request: &ApiRequest) -> BTreeSet<String> {
    let mut literals = BTreeSet::new();
    let mut push = |value: &str| {
        if is_literal_credential(value) {
            literals.insert(value.to_owned());
        }
    };
    match &request.auth {
        Auth::None => {}
        Auth::Basic { password, .. } => push(password),
        Auth::Bearer { token } => push(token),
        Auth::ApiKeyHeader { value, .. } | Auth::ApiKeyQuery { value, .. } => push(value),
    }
    for header in &request.headers {
        if is_sensitive_header_name(&header.key)
            || custom_api_key_header(&request.auth, &header.key)
        {
            push(&header.value);
        }
    }
    for row in request.params.iter().chain(&request.path_params) {
        if is_sensitive_param_name(&row.key) || custom_api_key_query(&request.auth, &row.key) {
            push(&row.value);
        }
    }
    if let Some((_, _, password)) = strip_url_userinfo(&request.url) {
        push(&password);
    }
    if let Some((_, query, _)) = split_url_parts(&request.url) {
        for part in query.split('&') {
            if let Some((key, value)) = part.split_once('=') {
                let decoded_key = percent_decode(key);
                if is_sensitive_param_name(&decoded_key)
                    || custom_api_key_query(&request.auth, &decoded_key)
                {
                    push(&percent_decode(value));
                }
            }
        }
    }
    match &request.body {
        HttpBody::FormUrlEncoded(rows) => {
            for row in rows {
                if is_sensitive_param_name(&row.key) {
                    push(&row.value);
                }
            }
        }
        HttpBody::Multipart(parts) => {
            for part in parts {
                if is_sensitive_param_name(&part.name)
                    && let MultipartValue::Text { text } = &part.value
                {
                    push(text);
                }
            }
        }
        HttpBody::Json(raw) | HttpBody::Text(raw) => {
            if let Ok(mut parsed) = serde_json::from_str::<Value>(raw) {
                walk_sensitive_json_values(&mut parsed, None, 0, &mut |_, value| {
                    if let Some(text) = value.as_str()
                        && is_literal_credential(text)
                    {
                        literals.insert(text.to_owned());
                    }
                });
            }
        }
        _ => {}
    }
    literals
}

/// Returns true if a request contains any literal (non-template) credential
/// field, including Basic auth usernames, custom API key copies, URL userinfo,
/// or non-string JSON credential literals (numbers/booleans).
fn request_has_literal_credentials(request: &ApiRequest) -> bool {
    if !credential_literals(request).is_empty() {
        return true;
    }
    if let Auth::Basic { username, .. } = &request.auth
        && is_literal_credential(username)
    {
        return true;
    }
    if let Some((_, user, _)) = strip_url_userinfo(&request.url)
        && is_literal_credential(&user)
    {
        return true;
    }
    if let HttpBody::Json(raw) | HttpBody::Text(raw) = &request.body
        && let Ok(mut parsed) = serde_json::from_str::<Value>(raw)
    {
        let mut found = false;
        walk_sensitive_json_values(&mut parsed, None, 0, &mut |_, value| match value {
            Value::String(text) if is_literal_credential(text) => found = true,
            Value::Number(_) | Value::Bool(_) => found = true,
            _ => {}
        });
        if found {
            return true;
        }
    }
    false
}

fn value_matches_literal(value: &str, literals: &BTreeSet<String>) -> bool {
    literals
        .iter()
        .any(|literal| value == literal || (literal.len() >= 4 && value.contains(literal.as_str())))
}

fn secret_ref_for(name: &str, stable_key: &str) -> SecretRef {
    if validate_env_var_name(name) {
        SecretRef::Env {
            var: name.to_owned(),
        }
    } else {
        SecretRef::Env {
            var: format!(
                "FASTMAN_SECRET_{}",
                stable_id(stable_key.as_bytes()).simple()
            ),
        }
    }
}

fn scrub_scope(
    variables: &mut BTreeMap<String, String>,
    secrets: &mut BTreeMap<String, SecretRef>,
    should_scrub: &mut dyn FnMut(&str, &str) -> bool,
    stable_prefix: &str,
) -> usize {
    let names: Vec<String> = variables
        .iter()
        .filter(|(name, value)| should_scrub(name, value))
        .map(|(name, _)| name.clone())
        .collect();
    for name in &names {
        variables.remove(name);
        secrets
            .entry(name.clone())
            .or_insert_with(|| secret_ref_for(name, &format!("{stable_prefix}:{name}")));
    }
    names.len()
}

fn each_request_ref(project: &Project, f: &mut impl FnMut(&ApiRequest)) {
    fn folder_ref(folder: &Folder, f: &mut impl FnMut(&ApiRequest)) {
        for request in &folder.requests {
            f(request);
        }
        for sub in &folder.folders {
            folder_ref(sub, f);
        }
    }
    for collection in &project.collections {
        for request in &collection.requests {
            f(request);
        }
        for folder in &collection.folders {
            folder_ref(folder, f);
        }
    }
}

fn each_request_mut(project: &mut Project, f: &mut impl FnMut(&mut ApiRequest)) {
    fn folder_mut(folder: &mut Folder, f: &mut impl FnMut(&mut ApiRequest)) {
        for request in &mut folder.requests {
            f(request);
        }
        for sub in &mut folder.folders {
            folder_mut(sub, f);
        }
    }
    for collection in &mut project.collections {
        for request in &mut collection.requests {
            f(request);
        }
        for folder in &mut collection.folders {
            folder_mut(folder, f);
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        AssertionRule, CaptureRule, CaptureSource, ChainStep, KeyValue, MultipartPart,
        MultipartValue, RequestChain, UploadFile,
    };
    use std::fs;

    const SENTINEL: &str = "SENTINEL-SECRET-VALUE-1234567890";

    fn sample_project() -> Project {
        let mut project = Project::new("Sample API");
        project
            .variables
            .insert("base".into(), "https://example.test".into());
        project.variables.insert("region".into(), "eu".into());
        project.secret_variables.insert(
            "token".into(),
            SecretRef::Env {
                var: "API_TOKEN".into(),
            },
        );
        let env_id = project.add_environment("prod");
        project.environments[0]
            .variables
            .insert("region".into(), "us".into());
        project.set_active_environment(Some(env_id));

        let mut list = ApiRequest::new("GET", "List users", "{{base}}/users");
        list.params = vec![KeyValue::new("q", "hello")];
        list.timeout_ms = 1234;
        list.verify_tls = false;
        list.auth = Auth::Bearer {
            token: "{{token}}".into(),
        };
        list.body = HttpBody::File(UploadFile {
            name: "upload.bin".into(),
            length: 42,
            modified_ms: Some(12345),
        });

        let mut create = ApiRequest::new("POST", "Create user", "{{base}}/users");
        create.headers = vec![KeyValue::new("Accept", "application/json")];
        create.body = HttpBody::Multipart(vec![MultipartPart {
            name: "note".into(),
            content_type: None,
            value: MultipartValue::File {
                file: UploadFile {
                    name: "avatar.png".into(),
                    length: 7,
                    modified_ms: Some(999),
                },
                filename: None,
            },
        }]);

        let mut folder = Folder::new("Users");
        folder.requests.push(create);
        project.collections[0].requests.push(list.clone());
        project.collections[0].folders.push(folder);

        let mut step = ChainStep::new(list.id.clone());
        step.assertions = vec![AssertionRule::Status { expected: 200 }];
        step.captures = vec![CaptureRule {
            name: "user_id".into(),
            source: CaptureSource::JsonField {
                pointer: "/id".into(),
            },
            required: true,
            sensitive: true,
        }];
        let mut chain = RequestChain::new("Onboard");
        chain.steps = vec![step];
        project.chains.push(chain);
        project
    }

    #[test]
    fn export_is_byte_identical_round_trips_and_strips_local_state() {
        let project = sample_project();
        let first = export(&project).unwrap();
        let second = export(&project).unwrap();
        assert_eq!(first.json, second.json);
        assert!(first.json.ends_with('\n'));

        let imported = import(&first.json).unwrap();
        assert_eq!(export(&imported).unwrap().json, first.json);
        assert_eq!(imported.active_environment, None);
        assert_eq!(imported.collections[0].folders[0].requests.len(), 1);
        assert_eq!(imported.chains.len(), 1);
        assert_eq!(imported.chains[0].steps[0].captures.len(), 1);
        assert_eq!(imported.environments.len(), 1);
        match &imported.collections[0].requests[0].body {
            HttpBody::File(file) => assert_eq!(file.modified_ms, None),
            other => panic!("expected file body, got {other:?}"),
        }
    }

    #[test]
    fn one_edit_produces_one_line_diff() {
        let first = export(&sample_project()).unwrap().json;
        let mut edited = import(&first).unwrap();
        edited.collections[0].requests[0].name = "List all users".into();
        let second = export(&edited).unwrap().json;
        let diffs = first
            .lines()
            .zip(second.lines())
            .filter(|(a, b)| a != b)
            .count();
        assert_eq!(first.lines().count(), second.lines().count());
        assert!((1..=4).contains(&diffs), "expected tiny diff, got {diffs}");
    }

    #[test]
    fn export_omits_literal_credentials_everywhere() {
        let mut project = sample_project();
        project.variables.insert("api_key".into(), SENTINEL.into());
        project.variables.insert("note".into(), SENTINEL.into());
        project.environments[0]
            .variables
            .insert("api_key".into(), SENTINEL.into());

        let list = &mut project.collections[0].requests[0];
        list.url = format!("https://user:{SENTINEL}@example.test/users?api_key={SENTINEL}#frag");
        list.auth = Auth::Bearer {
            token: SENTINEL.into(),
        };
        list.headers = vec![
            KeyValue::new("X-Api-Key", SENTINEL),
            KeyValue::new("Accept", "application/json"),
        ];
        list.params = vec![
            KeyValue::new("api_key", SENTINEL),
            KeyValue::new("q", "hello"),
        ];
        list.body = HttpBody::Json(format!(
            "{{\"password\":\"{SENTINEL}\",\"note\":\"hello\",\"count\":3}}"
        ));
        let create = &mut project.collections[0].folders[0].requests[0];
        create.body = HttpBody::FormUrlEncoded(vec![
            KeyValue::new("password", SENTINEL),
            KeyValue::new("user", "ada"),
        ]);

        let exported = export(&project).unwrap();
        assert!(!exported.json.contains(SENTINEL), "{}", exported.json);
        assert!(exported.json.contains("hello"));
        assert!(
            exported
                .warnings
                .iter()
                .any(|warning| warning.contains("Literal credential"))
        );

        let imported = import(&exported.json).unwrap();
        assert!(imported.secret_variables.contains_key("api_key"));
        assert!(!imported.variables.contains_key("api_key"));
        assert!(!imported.variables.contains_key("note"));
        assert!(
            imported.environments[0]
                .secret_variables
                .contains_key("api_key")
        );
        match &imported.collections[0].requests[0].auth {
            Auth::Bearer { token } => {
                assert!(token.starts_with("{{FASTMAN_BEARER_TOKEN_"), "{token}")
            }
            other => panic!("expected bearer auth, got {other:?}"),
        }
        assert_eq!(export(&imported).unwrap().json, exported.json);
    }

    fn exported_value() -> Value {
        serde_json::from_str(&export(&sample_project()).unwrap().json).unwrap()
    }

    fn import_value(value: &Value) -> Result<Project> {
        import(&serde_json::to_string(value).unwrap())
    }

    #[test]
    fn import_rejects_future_unknown_traversal_duplicate_and_plaintext() {
        let mut future = exported_value();
        future["schema_version"] = serde_json::json!(99);
        assert!(import_value(&future).is_err());

        let mut unknown = exported_value();
        unknown["format"] = serde_json::json!("something-else");
        assert!(import_value(&unknown).is_err());

        let mut literal_auth = exported_value();
        literal_auth["project"]["collections"][0]["requests"][0]["auth"] =
            serde_json::json!({"kind": "bearer", "token": SENTINEL});
        let error = import_value(&literal_auth).unwrap_err();
        assert!(!format!("{error:#}").contains(SENTINEL));

        let mut traversal = exported_value();
        traversal["project"]["collections"][0]["requests"][0]["body"]["value"]["name"] =
            serde_json::json!("../evil.bin");
        assert!(import_value(&traversal).is_err());

        let mut duplicate = exported_value();
        let id = duplicate["project"]["collections"][0]["requests"][0]["id"].clone();
        duplicate["project"]["collections"][0]["folders"][0]["requests"][0]["id"] = id;
        assert!(import_value(&duplicate).is_err());

        let mut plaintext = exported_value();
        plaintext["project"]["variables"]["api_key"] = serde_json::json!(SENTINEL);
        assert!(import_value(&plaintext).is_err());

        // Non-string JSON credential literal is rejected.
        let mut numeric_pw = exported_value();
        numeric_pw["project"]["collections"][0]["requests"][0]["body"] =
            serde_json::json!({"kind": "json", "value": "{\"password\": 12345}"});
        assert!(import_value(&numeric_pw).is_err());

        // Custom API key header duplicate literal is rejected.
        let mut custom_key = exported_value();
        custom_key["project"]["collections"][0]["requests"][0]["auth"] =
            serde_json::json!({"kind": "api_key_header", "name": "X-Custom-Key", "value": "{{k}}"});
        custom_key["project"]["collections"][0]["requests"][0]["headers"] =
            serde_json::json!([{"key": "X-Custom-Key", "value": "literal-key", "enabled": true}]);
        assert!(import_value(&custom_key).is_err());

        // Uppercase project UUID is rejected so store.load() never disagrees with directory casing.
        let mut upper_id = exported_value();
        let id = upper_id["project"]["id"].as_str().unwrap().to_uppercase();
        upper_id["project"]["id"] = serde_json::json!(id);
        assert!(import_value(&upper_id).is_err());

        // Cross-scope secret override is rejected.
        let mut cross_scope = exported_value();
        cross_scope["project"]["secret_variables"]["custom_ref"] =
            serde_json::json!({"kind": "env", "var": "CUSTOM_REF"});
        cross_scope["project"]["environments"][0]["variables"]["custom_ref"] =
            serde_json::json!("plaintext-leak");
        assert!(import_value(&cross_scope).is_err());
    }

    #[test]
    fn export_whitespace_sensitive_fields_roundtrip_and_basic_user_keeps_urls() {
        let mut project = sample_project();
        project
            .variables
            .insert("base_url".into(), "https://admin.example.com".into());
        let req = &mut project.collections[0].requests[0];
        req.auth = Auth::Basic {
            username: "admin".into(),
            password: "real-secret-password".into(),
        };
        req.headers.push(KeyValue::new("Authorization", "   "));
        let exported = export(&project).unwrap();
        let imported = import(&exported.json).unwrap();
        assert_eq!(
            imported.variables.get("base_url").map(String::as_str),
            Some("https://admin.example.com")
        );
    }

    #[test]
    fn write_new_atomic_refuses_existing_symlink_and_missing_parent() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("api.fastman.json");
        write_new_atomic(&path, "one\n").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "one\n");
        assert!(write_new_atomic(&path, "two\n").is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "one\n");

        #[cfg(unix)]
        {
            let target = dir.path().join("target.txt");
            fs::write(&target, "keep").unwrap();
            let link = dir.path().join("link.fastman.json");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            assert!(write_new_atomic(&link, "evil\n").is_err());
            assert_eq!(fs::read_to_string(&target).unwrap(), "keep");
        }

        let missing = dir.path().join("nope").join("x.json");
        assert!(write_new_atomic(&missing, "x").is_err());
    }
}

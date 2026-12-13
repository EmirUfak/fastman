//! Bounded collection import and credential review.

use crate::format_support::{
    credential_names, protect_variables, secret_reference, strip_auth_key_literals,
};
use crate::model::{
    ApiRequest, Auth, Collection, Folder, HttpBody, KeyValue, MAX_FOLDER_DEPTH, MultipartPart,
    MultipartValue, Project,
};
use crate::security::{
    SanitizeSummary, SensitiveFieldFinding, collect_sensitive_request_findings,
    has_non_port_scheme, is_pure_template_secret_value, is_valid_header_name, is_valid_http_method,
    percent_decode, sanitize_request_credentials, split_url_parts, validate_template_or_http_url,
};
use crate::storage::read_bounded;
use anyhow::{Context, Result, bail};
use serde_json::Value;
use std::{collections::BTreeSet, path::Path};

pub const MAX_IMPORT_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_IMPORTED_ITEMS: usize = 10_000;

#[derive(Debug)]
pub struct ImportReport {
    pub project: Project,
    pub warnings: Vec<String>,
    pub requests_imported: usize,
    pub sensitive_fields: Vec<SensitiveFieldFinding>,
}

impl ImportReport {
    /// Moves recognized credentials (`Authorization: Bearer`/`Basic`, API key headers/query)
    /// into session-only [`crate::model::Auth`] and strips any remaining sensitive headers
    /// and query credentials so they are not persisted in plaintext `project.json`.
    pub fn sanitize_credentials(&mut self) -> SanitizeSummary {
        fn sanitize_items(
            requests: &mut [ApiRequest],
            folders: &mut [Folder],
            total: &mut SanitizeSummary,
        ) {
            for req in requests {
                let s = sanitize_request_credentials(req);
                total.moved_to_session_auth += s.moved_to_session_auth;
                total.stripped_fields += s.stripped_fields;
            }
            for sub in folders {
                sanitize_items(&mut sub.requests, &mut sub.folders, total);
            }
        }

        let mut total = SanitizeSummary::default();
        for coll in &mut self.project.collections {
            sanitize_items(&mut coll.requests, &mut coll.folders, &mut total);
        }
        self.sensitive_fields.clear();
        total
    }
}

/// Read an import file with a strict upper size bound before allocation.
pub fn read_import_file(path: &Path) -> Result<String> {
    let buf = read_bounded(path, MAX_IMPORT_BYTES)?;
    String::from_utf8(buf).with_context(|| format!("Decode {} as UTF-8", path.display()))
}

struct PostmanImporter {
    warnings: Vec<String>,
    sensitive_fields: Vec<SensitiveFieldFinding>,
    credential_names: BTreeSet<String>,
    requests: usize,
    items: usize,
}

impl PostmanImporter {
    fn bump_item(&mut self) -> Result<()> {
        self.items += 1;
        if self.items > MAX_IMPORTED_ITEMS {
            bail!("Collection exceeds maximum item limit ({MAX_IMPORTED_ITEMS})");
        }
        Ok(())
    }
}

pub fn postman(input: &str) -> Result<ImportReport> {
    if input.len() > MAX_IMPORT_BYTES {
        bail!("Collection exceeds maximum size ({MAX_IMPORT_BYTES} bytes)");
    }
    let root: Value = serde_json::from_str(input).context("Parse collection JSON")?;
    let version = root
        .pointer("/info/schema")
        .and_then(Value::as_str)
        .unwrap_or("");
    if !version
        .rsplit_once("collection/")
        .is_some_and(|(_, suffix)| matches!(suffix.split('/').next(), Some("v2.0.0" | "v2.1.0")))
    {
        bail!("Expected Postman Collection v2.0 or v2.1 JSON");
    }
    if !root.get("item").is_some_and(Value::is_array) {
        bail!("Expected a Postman collection item array");
    }
    let name = root
        .pointer("/info/name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Imported API");
    let mut project = Project::new(name);
    let mut collection = Collection::new(name);
    let mut warnings = Vec::new();
    let mut importer = PostmanImporter {
        warnings: Vec::new(),
        sensitive_fields: Vec::new(),
        credential_names: BTreeSet::new(),
        requests: 0,
        items: 0,
    };
    for var in array(root.get("variable")) {
        let Some(key) = var
            .get("key")
            .or_else(|| var.get("id"))
            .and_then(Value::as_str)
            .filter(|key| !key.trim().is_empty())
        else {
            warnings.push("Unnamed collection variable omitted".into());
            continue;
        };
        if var["disabled"].as_bool() == Some(true) {
            warnings.push("Disabled collection variable omitted".into());
        } else if var["type"].as_str() == Some("secret")
            || var["x-fastman-secret"].as_bool() == Some(true)
        {
            if project.variables.contains_key(key)
                || var
                    .get("value")
                    .is_some_and(|v| !v.is_null() && v.as_str() != Some(""))
            {
                warnings.push("Secret collection variable value omitted".into());
            }
            secret_reference(&mut project, key);
        } else if let Some(value) = scalar(&var["value"]) {
            if !project.secret_variables.contains_key(key)
                && project.variables.insert(key.into(), value).is_some()
            {
                warnings.push("Duplicate collection variable: kept the last definition".into());
            }
        } else if var["value"].is_null() && !project.secret_variables.contains_key(key) {
            project.variables.entry(key.into()).or_default();
        } else {
            warnings.push("Non-scalar collection variable omitted".into());
        }
    }
    importer.import_items(
        &root,
        1,
        None,
        &mut collection.folders,
        &mut collection.requests,
    )?;
    project.collections = vec![collection];
    if protect_variables(&mut project, &mut importer.credential_names) > 0 {
        warnings.push(
            "Credential variable values omitted; configure secret references in Fastman".into(),
        );
    }
    warnings.extend(importer.warnings);
    Ok(ImportReport {
        project,
        warnings,
        requests_imported: importer.requests,
        sensitive_fields: importer.sensitive_fields,
    })
}

pub(crate) fn scalar(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Number(_) | Value::Bool(_) => Some(value.to_string()),
        _ => None,
    }
}

pub(crate) fn array(value: Option<&Value>) -> &[Value] {
    value.and_then(Value::as_array).map_or(&[], Vec::as_slice)
}

fn pairs(input: &[Value]) -> Vec<KeyValue> {
    input
        .iter()
        .filter_map(|row| {
            let key = row.get("key")?.as_str()?;
            if key.is_empty() {
                return None;
            }
            let mut pair = KeyValue::new(key, scalar(&row["value"]).unwrap_or_default());
            pair.enabled = row["disabled"].as_bool() != Some(true);
            Some(pair)
        })
        .collect()
}

fn name_of<'a>(item: &'a Value, default: &'a str) -> &'a str {
    item["name"]
        .as_str()
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .unwrap_or(default)
}

impl PostmanImporter {
    fn import_items<'a>(
        &mut self,
        parent: &'a Value,
        depth: usize,
        inherited: Option<&'a Value>,
        folders: &mut Vec<Folder>,
        requests: &mut Vec<ApiRequest>,
    ) -> Result<()> {
        if parent.get("event").is_some() {
            let warning = if depth == 1 {
                "Collection scripts not imported".into()
            } else {
                format!(
                    "Scripts not imported for folder {}",
                    name_of(parent, "Folder")
                )
            };
            self.warnings.push(warning);
        }
        if depth > 1 && parent.get("variable").is_some() {
            self.warnings
                .push("Folder-scoped variables not imported".into());
        }
        let auth = parent.get("auth").filter(|a| !a.is_null()).or(inherited);
        if parent
            .get("auth")
            .is_some_and(|a| !a.is_null() && !a["type"].is_string())
        {
            self.warnings.push(format!(
                "Unsupported auth for {}",
                name_of(parent, "collection")
            ));
        }
        let items = parent["item"]
            .as_array()
            .context("Expected a Postman item array")?;
        for item in items {
            self.bump_item()?;
            if item.get("item").is_some() {
                if depth > MAX_FOLDER_DEPTH {
                    bail!("Collection exceeds maximum folder nesting depth ({MAX_FOLDER_DEPTH})");
                }
                let mut folder = Folder::new(name_of(item, "Folder"));
                self.import_items(
                    item,
                    depth + 1,
                    auth,
                    &mut folder.folders,
                    &mut folder.requests,
                )?;
                folders.push(folder);
            } else if let Some(req) = request(item, auth, self)? {
                collect_sensitive_request_findings(&req, &mut self.sensitive_fields);
                credential_names(&mut self.credential_names, &req);
                requests.push(req);
                self.requests += 1;
            }
        }
        Ok(())
    }
}

fn postman_auth(auth: Option<&Value>, request: &ApiRequest, warnings: &mut Vec<String>) -> Auth {
    let name = &request.name;
    let Some(auth) = auth else { return Auth::None };
    let kind = auth["type"].as_str().unwrap_or("");
    let args = &auth[kind];
    let field = |key: &str| {
        args.get(key)
            .or_else(|| {
                args.as_array()?
                    .iter()
                    .find(|row| row["key"].as_str() == Some(key))?
                    .get("value")
            })
            .and_then(Value::as_str)
    };
    let mut omitted = false;
    let mut reference = |key, placeholder| {
        if let Some(value) = field(key)
            && (is_pure_template_secret_value(value) || value.is_empty())
        {
            return value.to_owned();
        }
        omitted = true;
        format!("{{{{{placeholder}_{}}}}}", request.id.replace('-', ""))
    };
    let result = match kind {
        "noauth" => Auth::None,
        "basic" => Auth::Basic {
            username: reference("username", "FASTMAN_BASIC_USERNAME"),
            password: reference("password", "FASTMAN_BASIC_PASSWORD"),
        },
        "bearer" => Auth::Bearer {
            token: reference("token", "FASTMAN_BEARER_TOKEN"),
        },
        "apikey" if field("key").is_some_and(|s| !s.is_empty()) => {
            match field("in").unwrap_or("header") {
                "query" => Auth::ApiKeyQuery {
                    name: field("key").unwrap_or_default().into(),
                    value: reference("value", "FASTMAN_API_KEY"),
                },
                "header" | ""
                    if field("key")
                        .is_some_and(|key| is_valid_header_name(key) || key.contains("{{")) =>
                {
                    Auth::ApiKeyHeader {
                        name: field("key").unwrap_or_default().into(),
                        value: reference("value", "FASTMAN_API_KEY"),
                    }
                }
                _ => Auth::None,
            }
        }
        _ => Auth::None,
    };
    if kind != "noauth" && matches!(result, Auth::None) {
        warnings.push(format!("Unsupported auth for {name}"));
    }
    if omitted {
        warnings.push(format!(
            "Literal auth replaced with credential references for {name}"
        ));
    }
    result
}

fn structured_url(url: &Value) -> Option<String> {
    let joined = |value: &Value, separator: &str| match value {
        Value::String(s) => Some(s.clone()),
        Value::Array(parts) => Some(
            parts
                .iter()
                .map(|part| part.as_str().or_else(|| part["value"].as_str()))
                .collect::<Option<Vec<_>>>()?
                .join(separator),
        ),
        _ => None,
    };
    let mut raw = String::new();
    if let Some(protocol) = url["protocol"].as_str().filter(|s| !s.is_empty()) {
        raw.push_str(protocol);
        raw.push_str("://");
    }
    raw.push_str(&joined(&url["host"], ".")?);
    if let Some(port) = scalar(&url["port"]).filter(|port| !port.is_empty()) {
        raw.push(':');
        raw.push_str(&port);
    }
    if let Some(path) = joined(&url["path"], "/") {
        if !path.starts_with('/') {
            raw.push('/');
        }
        raw.push_str(&path);
    }
    if let Some(hash) = url["hash"].as_str().filter(|hash| !hash.is_empty()) {
        raw.push('#');
        raw.push_str(hash);
    }
    Some(raw)
}

fn import_query(
    url: &mut String,
    data: &Value,
    name: &str,
    warnings: &mut Vec<String>,
) -> Vec<KeyValue> {
    let Some(query_rows) = data["query"].as_array() else {
        return Vec::new();
    };
    let rows = pairs(query_rows);
    let Some((base, raw, fragment)) = split_url_parts(url) else {
        return rows;
    };
    let mut count = 0;
    // Postman persists the query twice. Retain the original encoding only when
    // its entries mirror the start of the structured (authoritative) query.
    let mirrored = raw.split('&').filter(|part| !part.is_empty()).all(|part| {
        let (key, value) = part.split_once('=').unwrap_or((part, ""));
        let matched = rows.get(count).is_some_and(|row| {
            row.enabled
                && (row.key == key || row.key == percent_decode(key))
                && (row.value == value || row.value == percent_decode(value))
        });
        count += 1;
        matched
    });
    if mirrored {
        return rows.into_iter().skip(count).collect();
    }
    let mut cleaned = base.to_owned();
    if let Some(fragment) = fragment {
        cleaned.push('#');
        cleaned.push_str(fragment);
    }
    *url = cleaned;
    warnings.push(format!(
        "Structured query differs from raw URL for {name}; used structured values"
    ));
    rows
}

fn request(
    item: &Value,
    inherited: Option<&Value>,
    importer: &mut PostmanImporter,
) -> Result<Option<ApiRequest>> {
    let warnings = &mut importer.warnings;
    let name = name_of(item, "Untitled Request");
    if item.get("event").is_some() {
        warnings.push(format!("Scripts not imported for {name}"));
    }
    if !array(item.get("response")).is_empty() {
        warnings.push(format!("Saved responses not imported for {name}"));
    }
    if item.get("protocolProfileBehavior").is_some()
        || item.pointer("/request/protocolProfileBehavior").is_some()
    {
        warnings.push(format!("Protocol settings not imported for {name}"));
    }
    let data = &item["request"];
    let raw_method = match data.get("method") {
        Some(Value::String(m)) => m.trim().to_ascii_uppercase(),
        Some(_) => bail!("Invalid HTTP method type in request '{name}'"),
        None => "GET".to_owned(),
    };
    if !is_valid_http_method(&raw_method) {
        bail!("Invalid HTTP method in request '{name}'");
    }
    let url_data = data.get("url").unwrap_or(data);
    let url = url_data
        .as_str()
        .or_else(|| url_data["raw"].as_str())
        .map(str::trim)
        .filter(|raw| !raw.is_empty());
    let Some(mut url) = url.map(str::to_owned).or_else(|| structured_url(url_data)) else {
        warnings.push(format!("Missing or unsupported request URL for {name}"));
        return Ok(None);
    };
    if !url.starts_with("{{")
        && (url.split_once("://").is_some_and(|(scheme, _)| {
            !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https")
        }) || (!url.contains("://") && has_non_port_scheme(&url)))
    {
        warnings.push(format!(
            "Unsupported URL protocol for {name}; request omitted"
        ));
        return Ok(None);
    }
    validate_template_or_http_url(&url)
        .with_context(|| format!("Invalid URL in imported request '{name}'"))?;
    let params = import_query(&mut url, url_data, name, warnings);
    let mut result = ApiRequest::new(raw_method, name, url);
    result.params = params;
    result.path_params = pairs(array(url_data.get("variable")));
    result.headers = if let Some(raw) = data["header"].as_str() {
        raw.lines()
            .filter_map(|line| {
                let (key, value) = line.split_once(':')?;
                Some(KeyValue::new(key.trim(), value.trim()))
            })
            .collect()
    } else {
        pairs(array(data.get("header")))
    };
    let header_count = result.headers.len();
    result
        .headers
        .retain(|header| is_valid_header_name(header.key.trim()) || header.key.contains("{{"));
    if header_count != result.headers.len() {
        warnings.push(format!("Invalid header name omitted for {name}"));
    }
    result.auth = postman_auth(
        data.get("auth").filter(|a| !a.is_null()).or(inherited),
        &result,
        warnings,
    );
    if strip_auth_key_literals(&mut result) {
        warnings.push(format!("Literal API-key fields omitted for {name}"));
    }
    if let Some(body) = data
        .get("body")
        .filter(|body| body["disabled"].as_bool() != Some(true))
    {
        match body.get("mode").and_then(Value::as_str) {
            Some("raw") => {
                let content = body
                    .get("raw")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let language = body
                    .pointer("/options/raw/language")
                    .and_then(Value::as_str);
                result.body = if language == Some("json") {
                    HttpBody::Json(content)
                } else {
                    HttpBody::Text(content)
                };
            }
            Some("urlencoded") => {
                result.body = HttpBody::FormUrlEncoded(pairs(array(body.get("urlencoded"))));
            }
            Some("formdata") => {
                let entries = array(body.get("formdata"));
                let parts: Vec<_> = entries
                    .iter()
                    .filter_map(|part| {
                        if part["disabled"].as_bool() == Some(true)
                            || part.get("src").is_some()
                            || !matches!(part["type"].as_str(), None | Some("text"))
                        {
                            return None;
                        }
                        Some(MultipartPart {
                            name: part["key"].as_str()?.to_owned(),
                            content_type: part["contentType"].as_str().map(str::to_owned),
                            value: MultipartValue::Text {
                                text: scalar(&part["value"]).unwrap_or_default(),
                            },
                        })
                    })
                    .collect();
                if parts.len() != entries.len() {
                    warnings.push(format!(
                        "Multipart parts omitted for {name}: disabled, file-backed, or unsupported"
                    ));
                }
                if !parts.is_empty() {
                    result.headers.retain(|header| {
                        !header.key.eq_ignore_ascii_case("content-type")
                            || !header
                                .value
                                .to_ascii_lowercase()
                                .starts_with("multipart/form-data")
                    });
                    result.body = HttpBody::Multipart(parts);
                }
            }
            Some("file") => warnings.push(format!("File body not imported for {name}")),
            _ => warnings.push(format!("Unsupported body type in {name}")),
        }
    }
    if data.pointer("/body/disabled").and_then(Value::as_bool) == Some(true) {
        warnings.push(format!("Disabled body omitted for {name}"));
    }
    Ok(Some(result))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Auth;

    #[test]
    fn import_nested_collection() {
        let sample = r#"{
            "info":{"name":"Sample","schema":"https://example.com/schema/collection/v2.1.0/collection.json"},
            "item":[{"name":"Users","item":[{"name":"List","request":{
              "method":"GET","url":{"raw":"https://example.com/users"},
              "header":[{"key":"Accept","value":"application/json"}]
            }}]}]
        }"#;
        let result = postman(sample).unwrap();
        assert_eq!(result.requests_imported, 1);
        assert!(result.sensitive_fields.is_empty());
        assert_eq!(
            result.project.collections[0].folders[0].requests[0].name,
            "List"
        );
    }

    #[test]
    fn rejects_invalid_methods_schemes_and_deep_nesting() {
        let bad_method = r#"{
            "info":{"name":"Bad","schema":"https://example.com/schema/collection/v2.1.0/collection.json"},
            "item":[{"name":"Evil","request":{"method":"GET; rm -rf /","url":"https://example.com"}}]
        }"#;
        assert!(postman(bad_method).is_err());

        let bad_url = r#"{
            "info":{"name":"Bad","schema":"https://example.com/schema/collection/v2.1.0/collection.json"},
            "item":[{"name":"File","request":{"method":"GET","url":"file:///etc/passwd"}}]
        }"#;
        assert_eq!(postman(bad_url).unwrap().warnings.len(), 1);

        let mut deep =
            r#"{"name":"Leaf","request":{"method":"GET","url":"https://example.com"}}"#.to_string();
        for _ in 0..=MAX_FOLDER_DEPTH {
            deep = format!(r#"{{"name":"F","item":[{deep}]}}"#);
        }
        let deep_json = format!(
            r#"{{"info":{{"name":"Deep","schema":"https://example.com/schema/collection/v2.1.0/collection.json"}},"item":[{deep}]}}"#
        );
        assert!(postman(&deep_json).is_err());
    }

    #[test]
    fn detects_and_sanitizes_sensitive_headers_including_non_bearer_auth() {
        let sample = r#"{
            "info":{"name":"  ","schema":"https://example.com/schema/collection/v2.1.0/collection.json"},
            "item":[
                {"name":"BearerReq","request":{
                    "method":"GET",
                    "url":{"raw":"https://example.com/a?api_key=q_secret"},
                    "header":[{"key":"Authorization","value":"Bearer tok_123"},{"key":"Accept","value":"application/json"}]
                }},
                {"name":"CustomAuthReq","request":{
                    "method":"POST",
                    "url":{"raw":"https://example.com/b"},
                    "header":[{"key":"Authorization","value":"Token custom_999"},{"key":"Cookie","value":"sid=abc"}]
                }}
            ]
        }"#;
        let mut report = postman(sample).unwrap();
        assert_eq!(report.project.name, "Imported API");
        assert_eq!(report.sensitive_fields.len(), 4);

        let summary = report.sanitize_credentials();
        assert_eq!(summary.moved_to_session_auth, 1);
        assert_eq!(summary.stripped_fields, 3);
        assert!(report.sensitive_fields.is_empty());

        let reqs = &report.project.collections[0].requests;
        assert_eq!(
            reqs[0].auth,
            Auth::Bearer {
                token: "tok_123".into()
            }
        );
        assert_eq!(reqs[0].url, "https://example.com/a");
        assert_eq!(
            reqs[0].headers,
            vec![KeyValue::new("Accept", "application/json")]
        );
        assert_eq!(reqs[1].auth, Auth::None);
        assert!(reqs[1].headers.is_empty());
    }
}

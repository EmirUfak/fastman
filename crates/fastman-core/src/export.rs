//! Portable Postman Collection v2.1 export.

use crate::format_support::{
    credential_names, find_sensitive_variables, redact_json_values, strip_auth_key_literals,
    template_names,
};
use crate::import::MAX_IMPORT_BYTES;
use crate::model::{ApiRequest, Auth, Folder, HttpBody, KeyValue, MultipartValue, Project};
use crate::security::{
    is_pure_template_secret_value, is_sensitive_param_name, sanitize_request_credentials,
    split_url_query, validate_template_or_http_url,
};
use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::collections::BTreeSet;

pub struct PostmanExport {
    pub json: String,
    pub warnings: Vec<String>,
}

/// Exports one collection and its project-level variable definitions, without resolving templates.
pub fn postman(project: &Project, collection_id: &str) -> Result<PostmanExport> {
    let collection = project
        .find_collection(collection_id)
        .context("Collection not found")?;
    let mut warnings = Vec::new();
    if !project.chains.is_empty() {
        warnings.push(
            "Request chains not exported; Postman collections do not represent Fastman workflows"
                .into(),
        );
    }
    if !project.environments.is_empty() {
        warnings.push("Environment overrides not exported".into());
    }
    let mut secrets: BTreeSet<_> = project.secret_variables.keys().cloned().collect();
    let items = export_items(
        &collection.folders,
        &collection.requests,
        &mut warnings,
        &mut secrets,
    );
    find_sensitive_variables(project, &mut secrets);
    if !secrets.is_empty() {
        warnings.push("Credential variable values omitted".into());
    }
    let mut variables = Vec::new();
    for name in project
        .variables
        .keys()
        .chain(&secrets)
        .collect::<BTreeSet<_>>()
    {
        if secrets.contains(name) {
            variables.push(
                json!({"key": name, "type": "string", "value": "", "x-fastman-secret": true}),
            );
        } else {
            variables
                .push(json!({"key": name, "type": "string", "value": project.variables[name]}));
        }
    }
    let json = serde_json::to_string_pretty(&json!({
        "info": {
            "name": collection.name,
            "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"
        },
        "variable": variables,
        "item": items,
    }))?;
    if json.len() > MAX_IMPORT_BYTES {
        bail!("Postman export exceeds maximum size ({MAX_IMPORT_BYTES} bytes)");
    }
    Ok(PostmanExport { json, warnings })
}

fn export_items(
    folders: &[Folder],
    requests: &[ApiRequest],
    warnings: &mut Vec<String>,
    secrets: &mut BTreeSet<String>,
) -> Vec<Value> {
    let mut items = Vec::new();
    for folder in folders {
        items.push(json!({
            "name": folder.name,
            "item": export_items(&folder.folders, &folder.requests, warnings, secrets)
        }));
    }
    for request in requests {
        credential_names(secrets, request);
        if let Some(item) = export_request(request.clone(), warnings, secrets) {
            items.push(item);
        }
    }
    items
}

fn pairs(rows: &[KeyValue]) -> Vec<Value> {
    rows.iter()
        .map(|row| {
            json!({
                "key": row.key, "value": row.value, "disabled": !row.enabled
            })
        })
        .collect()
}

fn export_url(request: &ApiRequest) -> Value {
    let raw = &request.url;
    let (base, fragment) = raw.split_once('#').unwrap_or((raw, ""));
    let base = base.split_once('?').map_or(base, |(base, _)| base);
    let (protocol, rest) = base.split_once("://").unwrap_or(("", base));
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    let mut url = json!({"raw": raw});
    if !protocol.is_empty() {
        url["protocol"] = json!(protocol);
    }
    // Keep template and IPv6 hosts as single Postman host segments.
    let (userinfo, host_port) = authority.rsplit_once('@').unwrap_or(("", authority));
    if let Some((user, password)) = userinfo.split_once(':') {
        url["auth"] = json!({"user": user, "password": password});
    } else if !userinfo.is_empty() {
        url["auth"] = json!({"user": userinfo});
    }
    let (host, port) = host_port
        .rsplit_once(':')
        .filter(|(host, _)| !host.starts_with('[') || host.ends_with(']'))
        .unwrap_or((host_port, ""));
    url["host"] = json!([host]);
    if !port.is_empty() {
        url["port"] = json!(port);
    }
    if rest.contains('/') {
        url["path"] = json!(path.split('/').collect::<Vec<_>>());
    }
    if !fragment.is_empty() {
        url["hash"] = json!(fragment);
    }
    let mut query = split_url_query(raw).map_or_else(Vec::new, |(_, rows)| rows);
    query.extend(request.params.iter().cloned());
    if !query.is_empty() {
        url["query"] = json!(pairs(&query));
    }
    if !request.path_params.is_empty() {
        url["variable"] = json!(pairs(&request.path_params));
    }
    url
}

fn export_request(
    mut request: ApiRequest,
    warnings: &mut Vec<String>,
    secrets: &mut BTreeSet<String>,
) -> Option<Value> {
    if !request.protocol.is_http() {
        warnings.push(format!(
            "{} request {} omitted; Postman collections cannot represent streaming sessions",
            request.protocol.label(),
            request.name
        ));
        return None;
    }
    if validate_template_or_http_url(&request.url).is_err() {
        warnings.push(format!(
            "Unsupported or invalid URL for {}; request omitted",
            request.name
        ));
        return None;
    }
    if request.timeout_ms != 30_000 || !request.verify_tls {
        warnings.push(format!(
            "Custom timeout or TLS settings not exported for {}",
            request.name
        ));
    }
    let auth = export_auth(&request, warnings, secrets);
    let custom_redacted = strip_auth_key_literals(&mut request);
    let summary = sanitize_request_credentials(&mut request);
    let mut redacted =
        custom_redacted || summary.stripped_fields + summary.moved_to_session_auth > 0;
    request.path_params.retain(|row| {
        let keep = !is_sensitive_param_name(&row.key)
            || row.value.is_empty()
            || is_pure_template_secret_value(&row.value);
        redacted |= !keep;
        keep
    });
    let body = export_body(&request, warnings, &mut redacted);
    if redacted {
        warnings.push(format!(
            "Literal credential fields omitted for {}",
            request.name
        ));
    }
    let mut data = json!({
        "method": request.method,
        "url": export_url(&request),
        "header": pairs(&request.headers)
    });
    if let Some(auth) = auth {
        data["auth"] = auth;
    }
    if let Some(body) = body {
        data["body"] = body;
    }
    Some(json!({"name": request.name, "request": data}))
}

fn export_auth(
    request: &ApiRequest,
    warnings: &mut Vec<String>,
    secrets: &mut BTreeSet<String>,
) -> Option<Value> {
    let auth = &request.auth;
    let name = &request.name;
    let mut omitted = false;
    let mut reference = |value: &str, replacement: &str| {
        let value = if value.is_empty() || is_pure_template_secret_value(value) {
            value.to_owned()
        } else {
            omitted = true;
            format!(
                "{{{{{replacement}_{}}}}}",
                crate::format_support::stable_id(request.id.as_bytes()).simple()
            )
        };
        template_names(&value, secrets);
        value
    };
    let row = |key: &str, value: String| json!({"key": key, "value": value, "type": "string"});
    let (kind, fields) = match auth {
        Auth::None => return None,
        Auth::Bearer { token } => (
            "bearer",
            vec![row("token", reference(token, "FASTMAN_BEARER_TOKEN"))],
        ),
        Auth::Basic { username, password } => (
            "basic",
            vec![
                row("username", reference(username, "FASTMAN_BASIC_USERNAME")),
                row("password", reference(password, "FASTMAN_BASIC_PASSWORD")),
            ],
        ),
        Auth::ApiKeyHeader { name, value } | Auth::ApiKeyQuery { name, value } => (
            "apikey",
            vec![
                row("key", name.clone()),
                row("value", reference(value, "FASTMAN_API_KEY")),
                row(
                    "in",
                    if matches!(auth, Auth::ApiKeyQuery { .. }) {
                        "query"
                    } else {
                        "header"
                    }
                    .into(),
                ),
            ],
        ),
    };
    if omitted {
        warnings.push(format!(
            "Literal auth replaced with credential references for {name}"
        ));
    }
    Some(json!({"type": kind, (kind): fields}))
}

fn export_body(
    request: &ApiRequest,
    warnings: &mut Vec<String>,
    redacted: &mut bool,
) -> Option<Value> {
    let body = match &request.body {
        HttpBody::None => return None,
        HttpBody::Text(raw) | HttpBody::Json(raw) => {
            let mut raw = raw.clone();
            if let Ok(mut parsed) = serde_json::from_str(&raw)
                && redact_json_values(&mut parsed, false)
            {
                raw = parsed.to_string();
                *redacted = true;
            }
            if matches!(request.body, HttpBody::Json(_)) {
                json!({"mode": "raw", "raw": raw, "options": {"raw": {"language": "json"}}})
            } else {
                json!({"mode": "raw", "raw": raw})
            }
        }
        HttpBody::FormUrlEncoded(rows) => json!({"mode": "urlencoded", "urlencoded": pairs(rows)}),
        HttpBody::Multipart(parts) => {
            let mut text = Vec::new();
            for part in parts {
                let MultipartValue::Text { text: value } = &part.value else {
                    continue;
                };
                let mut item = json!({"key": part.name, "type": "text", "value": value});
                if let Some(content_type) = &part.content_type {
                    item["contentType"] = json!(content_type);
                }
                text.push(item);
            }
            if parts
                .iter()
                .any(|part| matches!(part.value, MultipartValue::File { .. }))
            {
                warnings.push(format!(
                    "File-backed multipart parts omitted for {}",
                    request.name
                ));
                if text.is_empty() {
                    return None;
                }
            }
            json!({"mode": "formdata", "formdata": text})
        }
        HttpBody::Bytes(_) | HttpBody::File(_) => {
            warnings.push(format!(
                "Binary or file-backed body omitted for {}",
                request.name
            ));
            return None;
        }
    };
    Some(body)
}

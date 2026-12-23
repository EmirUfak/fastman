use crate::model::{ApiRequest, Auth, Folder, HttpBody, MultipartValue, Project, SecretRef};
use crate::security::{
    MAX_JSON_WALK_DEPTH, is_sensitive_header_name, is_sensitive_param_name, is_sensitive_var_name,
    percent_decode, rebuild_url_query, sha256, split_url_parts, strip_url_userinfo,
    walk_sensitive_json_values,
};
use crate::template::expand;
use serde_json::Value;
use std::collections::BTreeSet;

pub(crate) fn stable_id(key: &[u8]) -> uuid::Uuid {
    let digest = sha256(key);
    let mut bytes: [u8; 16] = digest[..16].try_into().expect("16 bytes");
    // RFC 9562 UUIDv8 with an application-defined SHA-256 payload.
    bytes[6] = (bytes[6] & 0x0f) | 0x80;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    uuid::Uuid::from_bytes(bytes)
}

pub(crate) fn secret_reference(project: &mut Project, name: &str) -> String {
    project.variables.remove(name);
    project
        .secret_variables
        .entry(name.to_owned())
        .or_insert_with(|| {
            let var = if crate::secrets::validate_env_var_name(name) {
                name.to_owned()
            } else {
                format!("FASTMAN_SECRET_{}", stable_id(name.as_bytes()).simple())
            };
            SecretRef::Env { var }
        });
    format!("{{{{{name}}}}}")
}

pub(crate) fn template_names(value: &str, names: &mut BTreeSet<String>) {
    let _: Result<_, ()> = expand(
        value,
        |name, _| {
            if let Some(name) = name.filter(|s| !s.is_empty()) {
                names.insert(name.to_owned());
            }
            Ok("")
        },
        || (),
    );
}

pub(crate) fn credential_names(names: &mut BTreeSet<String>, request: &ApiRequest) {
    let mut collect = |value: &str| template_names(value, names);
    match &request.auth {
        Auth::None => {}
        Auth::Basic { username, password } => {
            collect(username);
            collect(password);
        }
        Auth::Bearer { token } => collect(token),
        Auth::ApiKeyHeader { value, .. } | Auth::ApiKeyQuery { value, .. } => collect(value),
    }
    let custom_header = |key: &str| matches!(&request.auth, Auth::ApiKeyHeader { name, .. } if key.eq_ignore_ascii_case(name));
    let custom_query =
        |key: &str| matches!(&request.auth, Auth::ApiKeyQuery { name, .. } if key == name);
    for header in &request.headers {
        if is_sensitive_header_name(&header.key) || custom_header(&header.key) {
            collect(&header.value);
        }
    }
    for param in request.params.iter().chain(&request.path_params) {
        if is_sensitive_param_name(&param.key) || custom_query(&param.key) {
            collect(&param.value);
        }
    }
    if let Some((_, username, password)) = strip_url_userinfo(&request.url) {
        collect(&username);
        collect(&password);
    }
    if let Some((_, query, _)) = split_url_parts(&request.url) {
        for part in query.split('&') {
            if let Some((key, value)) = part.split_once('=')
                && (is_sensitive_param_name(&percent_decode(key))
                    || custom_query(&percent_decode(key)))
            {
                collect(&percent_decode(value));
            }
        }
    }
    match &request.body {
        HttpBody::FormUrlEncoded(rows) => {
            for row in rows {
                if is_sensitive_param_name(&row.key) {
                    collect(&row.value);
                }
            }
        }
        HttpBody::Multipart(parts) => {
            for part in parts {
                if is_sensitive_param_name(&part.name)
                    && let MultipartValue::Text { text } = &part.value
                {
                    collect(text);
                }
            }
        }
        HttpBody::Json(raw) | HttpBody::Text(raw) => {
            if let Ok(value) = serde_json::from_str(raw) {
                json_credential_names(&value, false, 0, &mut collect);
            }
        }
        _ => {}
    }
}

fn json_credential_names(
    value: &Value,
    sensitive: bool,
    depth: usize,
    collect: &mut impl FnMut(&str),
) {
    if depth > MAX_JSON_WALK_DEPTH {
        return;
    }
    match value {
        Value::Object(map) => {
            for (key, value) in map {
                json_credential_names(
                    value,
                    sensitive || is_sensitive_param_name(key),
                    depth + 1,
                    collect,
                );
            }
        }
        Value::Array(values) => {
            for value in values {
                json_credential_names(value, sensitive, depth + 1, collect);
            }
        }
        Value::String(value) if sensitive => collect(value),
        _ => {}
    }
}

fn collect_folder_credential_names(
    folders: &[Folder],
    requests: &[ApiRequest],
    names: &mut BTreeSet<String>,
) {
    for folder in folders {
        collect_folder_credential_names(&folder.folders, &folder.requests, names);
    }
    for request in requests {
        credential_names(names, request);
    }
}

pub(crate) fn variable_is_sensitive(name: &str, value: &str) -> bool {
    is_sensitive_var_name(name)
        || strip_url_userinfo(value).is_some()
        || (value.contains("://")
            && split_url_parts(value).is_some_and(|(_, query, _)| {
                query
                    .split('&')
                    .filter_map(|part| part.split_once('='))
                    .any(|(name, _)| is_sensitive_param_name(&percent_decode(name)))
            }))
}

pub(crate) fn find_sensitive_variables(project: &Project, names: &mut BTreeSet<String>) {
    names.extend(project.secret_variables.keys().cloned());
    for env in &project.environments {
        names.extend(env.secret_variables.keys().cloned());
    }
    for collection in &project.collections {
        collect_folder_credential_names(&collection.folders, &collection.requests, names);
    }
    names.extend(
        project
            .variables
            .iter()
            .filter(|(name, value)| variable_is_sensitive(name, value))
            .map(|(name, _)| name.clone()),
    );
    let mut pending: Vec<_> = names.iter().cloned().collect();
    while let Some(name) = pending.pop() {
        if let Some(value) = project.variables.get(&name) {
            let mut aliases = BTreeSet::new();
            template_names(value, &mut aliases);
            for alias in aliases {
                if names.insert(alias.clone()) {
                    pending.push(alias);
                }
            }
        }
    }
}

pub(crate) fn protect_variables(project: &mut Project, names: &mut BTreeSet<String>) -> usize {
    find_sensitive_variables(project, names);
    let removed = names
        .iter()
        .filter(|name| project.variables.contains_key(*name))
        .count();
    for name in names.iter() {
        secret_reference(project, name);
    }
    removed
}

/// Redact literals under credential keys, including nested values and non-string examples.
pub(crate) fn redact_json_values(value: &mut Value, sensitive: bool) -> bool {
    let mut changed = false;
    walk_sensitive_json_values(
        value,
        sensitive.then_some("credential"),
        0,
        &mut |_, leaf| {
            *leaf = Value::Null;
            changed = true;
        },
    );
    changed
}

/// Redact literal duplicates of explicitly declared API-key fields, even under custom names.
pub(crate) fn strip_api_key_literals(
    request: &mut ApiRequest,
    header: impl Fn(&str) -> bool,
    query: impl Fn(&str) -> bool,
) -> bool {
    use crate::security::is_pure_template_secret_value as is_template;
    let mut changed = false;
    let literal = |value: &str| !value.is_empty() && !is_template(value);
    request.headers.retain(|row| {
        let strip = header(&row.key) && literal(&row.value);
        changed |= strip;
        !strip
    });
    request.params.retain(|row| {
        let strip = query(&row.key) && literal(&row.value);
        changed |= strip;
        !strip
    });
    if let Some((base, raw, fragment)) = split_url_parts(&request.url) {
        let kept: Vec<_> = raw
            .split('&')
            .filter(|part| {
                let Some((key, value)) = part.split_once('=') else {
                    return true;
                };
                !(query(&percent_decode(key)) && literal(&percent_decode(value)))
            })
            .collect();
        if kept.len() != raw.split('&').count() {
            request.url = rebuild_url_query(base, &kept, fragment);
            changed = true;
        }
    }
    changed
}

pub(crate) fn strip_auth_key_literals(request: &mut ApiRequest) -> bool {
    match &request.auth {
        Auth::ApiKeyHeader { name, .. } => {
            let name = name.clone();
            strip_api_key_literals(request, |key| key.eq_ignore_ascii_case(&name), |_| false)
        }
        Auth::ApiKeyQuery { name, .. } => {
            let name = name.clone();
            strip_api_key_literals(request, |_| false, |key| key == name)
        }
        _ => false,
    }
}

//! OpenAPI 3.0/3.1 import. Resolves only in-document JSON Pointers.

use crate::format_support::{
    credential_names, protect_variables, redact_json_values, secret_reference, stable_id,
    strip_api_key_literals, variable_is_sensitive,
};
use crate::import::{ImportReport, MAX_IMPORT_BYTES, MAX_IMPORTED_ITEMS, array, scalar};
use crate::model::{
    ApiRequest, Auth, Collection, HttpBody, KeyValue, MultipartPart, MultipartValue, Project,
};
use crate::security::{
    is_sensitive_header_name, is_sensitive_param_name, is_valid_header_name,
    sanitize_request_credentials, validate_template_or_http_url,
};
use crate::storage::MAX_PROJECT_BYTES;
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashSet};

const MAX_DEPTH: usize = 64;
const MAX_REF_DEPTH: usize = 32;
const MAX_NODES: usize = 250_000;
const METHODS: [&str; 8] = [
    "delete", "get", "head", "options", "patch", "post", "put", "trace",
];

pub fn import(input: &str) -> Result<ImportReport> {
    ensure!(
        input.len() <= MAX_IMPORT_BYTES,
        "OpenAPI document exceeds maximum size ({MAX_IMPORT_BYTES} bytes)"
    );
    let input = input.trim_start_matches('\u{feff}');
    let source: Value = if input
        .trim_start()
        .strip_prefix('{')
        .is_some_and(|rest| rest.trim_start().starts_with('"'))
    {
        serde_json::from_str(input).map_err(|_| anyhow::anyhow!("Invalid OpenAPI JSON"))?
    } else {
        parse_yaml(input)?
    };
    let version = source["openapi"].as_str().unwrap_or("");
    let mut parts = version.split('.');
    ensure!(
        parts.next() == Some("3")
            && matches!(parts.next(), Some("0" | "1"))
            && parts
                .next()
                .is_some_and(|patch| !patch.is_empty() && patch.bytes().all(|b| b.is_ascii_digit()))
            && parts.next().is_none(),
        "Expected OpenAPI 3.0 or 3.1"
    );
    let mut resolver = Resolver {
        source: &source,
        active: HashSet::new(),
        nodes: MAX_NODES,
        bytes: MAX_IMPORT_BYTES,
        ignored_siblings: false,
    };
    let root = resolver.expand_document(&source)?;
    let paths = match root.get("paths") {
        Some(Value::Object(paths)) => Some(paths),
        None => None,
        Some(_) => bail!("Expected OpenAPI paths to be an object"),
    };
    let name = source
        .pointer("/info/title")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .unwrap_or("Imported OpenAPI");
    let mut project = Project::new(name);
    project.id.clear();
    let mut collection = Collection::new(name);
    collection.id = stable_id(format!("openapi collection:{name}").as_bytes()).to_string();
    let mut warnings = BTreeSet::new();
    if resolver.ignored_siblings {
        warnings.insert("Siblings of $ref were ignored".into());
    }
    if source.get("webhooks").is_some() {
        warnings.insert("Webhooks not imported".into());
    }
    if source
        .as_object()
        .is_some_and(|obj| obj.keys().any(|key| key.starts_with("x-")))
    {
        warnings.insert("OpenAPI extensions not imported".into());
    }
    let schemes = &root["components"]["securitySchemes"];
    let mut sensitive_headers = BTreeSet::new();
    let mut sensitive_query = BTreeSet::new();
    for scheme in schemes
        .as_object()
        .into_iter()
        .flat_map(Map::values)
        .filter(|s| s["type"] == "apiKey")
    {
        if let Some(name) = scheme["name"].as_str() {
            match scheme["in"].as_str() {
                Some("header") => {
                    sensitive_headers.insert(name.to_ascii_lowercase());
                }
                Some("query") => {
                    sensitive_query.insert(name);
                }
                _ => {}
            }
        }
    }
    let mut bytes_remaining = MAX_PROJECT_BYTES;
    let mut credential_vars = BTreeSet::new();
    let mut root_server: Option<(String, Vec<&'static str>)> = None;
    let mut root_auth: Option<(Auth, Vec<&'static str>)> = None;
    for (path, path_item) in paths.into_iter().flatten().collect::<BTreeMap<_, _>>() {
        if path.starts_with("x-") {
            continue;
        }
        ensure!(
            path.starts_with('/')
                && !path.starts_with("//")
                && !path.contains(['?', '#', '\\'])
                && !path.chars().any(char::is_control)
                && path_item.is_object(),
            "Invalid OpenAPI path item"
        );
        let mut path_server: Option<(String, Vec<&'static str>)> = None;
        for method in METHODS {
            let Some(operation) = path_item.get(method) else {
                continue;
            };
            ensure!(operation.is_object(), "Expected OpenAPI operation object");
            ensure!(
                collection.requests.len() < MAX_IMPORTED_ITEMS,
                "OpenAPI exceeds operation limit ({MAX_IMPORTED_ITEMS})"
            );
            let label = format!("{} {path}", method.to_ascii_uppercase());
            let mut notices = Vec::new();
            let (server, server_notices) = if let Some(servers) = operation.get("servers") {
                let mut warnings = Vec::new();
                let server = server_url(array(Some(servers)), &mut project, &mut warnings)?;
                (server, warnings)
            } else if let Some(servers) = path_item.get("servers") {
                let cached = match &mut path_server {
                    Some(cached) => cached,
                    None => {
                        let mut warnings = Vec::new();
                        let server = server_url(array(Some(servers)), &mut project, &mut warnings)?;
                        path_server.insert((server, warnings))
                    }
                };
                cached.clone()
            } else {
                let cached = match &mut root_server {
                    Some(cached) => cached,
                    None => {
                        let mut warnings = Vec::new();
                        let server =
                            server_url(array(root.get("servers")), &mut project, &mut warnings)?;
                        root_server.insert((server, warnings))
                    }
                };
                cached.clone()
            };
            notices.extend(server_notices);
            let name = operation["operationId"]
                .as_str()
                .filter(|name| !name.trim().is_empty())
                .map_or_else(|| label.clone(), str::to_owned);
            let mut request = ApiRequest::new(method.to_ascii_uppercase(), name, String::new());
            request.id = stable_id(format!("openapi operation:{label}").as_bytes()).to_string();
            import_parameters(
                &mut request,
                &server,
                path,
                path_item,
                operation,
                &mut project,
                &mut notices,
            );
            import_body(&mut request, operation, &mut notices);
            let (auth, auth_notices) = if let Some(security) = operation.get("security") {
                let mut notices = Vec::new();
                let auth = import_auth(Some(security), schemes, &mut project, &mut notices);
                (auth, notices)
            } else {
                let cached = root_auth.get_or_insert_with(|| {
                    let mut notices = Vec::new();
                    let auth =
                        import_auth(root.get("security"), schemes, &mut project, &mut notices);
                    (auth, notices)
                });
                cached.clone()
            };
            request.auth = auth;
            notices.extend(auth_notices);
            if strip_api_key_literals(
                &mut request,
                |key| sensitive_headers.contains(&key.to_ascii_lowercase()),
                |key| sensitive_query.contains(key),
            ) {
                notices.push("Credential API-key example omitted");
            }
            credential_names(&mut credential_vars, &request);
            let summary = sanitize_request_credentials(&mut request);
            if summary.stripped_fields + summary.moved_to_session_auth > 0 {
                request.auth = if request.auth.persistable() {
                    request.auth
                } else {
                    Auth::None
                };
                notices.push("Literal credential fields omitted");
            }
            if operation.get("callbacks").is_some() {
                notices.push("Callbacks not imported");
            }
            if operation
                .as_object()
                .is_some_and(|obj| obj.keys().any(|key| key.starts_with("x-")))
            {
                notices.push("Operation extensions not imported");
            }
            let size = serde_json::to_vec(&request)?.len();
            bytes_remaining = bytes_remaining
                .checked_sub(size)
                .context("Generated OpenAPI project too large")?;
            notices.sort_unstable();
            notices.dedup();
            let warning_label: String = label.chars().take(160).collect();
            warnings.extend(
                notices
                    .into_iter()
                    .map(|notice| format!("{warning_label}: {notice}")),
            );
            collection.requests.push(request);
        }
    }
    if protect_variables(&mut project, &mut credential_vars) > 0 {
        warnings.insert("Credential variable defaults omitted".into());
    }
    let requests_imported = collection.requests.len();
    if requests_imported == 0 {
        warnings.insert("No HTTP operations imported".into());
    }
    project.collections = vec![collection];
    project.id = stable_id(&serde_json::to_vec(&project)?).to_string();
    ensure!(
        serde_json::to_vec_pretty(&project)?.len() <= MAX_PROJECT_BYTES,
        "Generated OpenAPI project too large"
    );
    Ok(ImportReport {
        project,
        warnings: warnings.into_iter().collect(),
        requests_imported,
        sensitive_fields: Vec::new(),
    })
}

fn parse_yaml(input: &str) -> Result<Value> {
    let mut options = serde_saphyr::Options::default();
    options.emit_comments = false;
    options.strict_booleans = true;
    options.reject_unsupported_tags = true;
    let budget = options.budget.get_or_insert_with(Default::default);
    budget.max_aliases = 0;
    budget.max_anchors = 0;
    budget.max_depth = MAX_DEPTH;
    budget.max_events = MAX_NODES;
    // YAML errors can contain source text, including example credentials.
    serde_saphyr::from_str_with_options(input, options).map_err(|_| {
        anyhow::anyhow!("Invalid OpenAPI JSON or YAML (or YAML parser limits exceeded)")
    })
}

struct Resolver<'a> {
    source: &'a Value,
    active: HashSet<String>,
    nodes: usize,
    bytes: usize,
    ignored_siblings: bool,
}

impl<'a> Resolver<'a> {
    fn charge(&mut self, bytes: usize) -> Result<()> {
        self.bytes = self
            .bytes
            .checked_sub(bytes)
            .context("Expanded OpenAPI exceeds size limit")?;
        Ok(())
    }

    fn check_limits(&mut self, depth: usize, refs: usize) -> Result<()> {
        ensure!(
            depth <= MAX_DEPTH && refs <= MAX_REF_DEPTH,
            "OpenAPI reference or document nesting exceeds limit"
        );
        self.nodes = self
            .nodes
            .checked_sub(1)
            .context("Expanded OpenAPI exceeds node limit")?;
        self.charge(1)
    }

    /// Expand only the document sections Fastman imports so unimported sections
    /// such as `responses`, `webhooks`, `callbacks`, and unused `components`
    /// schemas (including recursive response models) do not fail import.
    fn expand_document(&mut self, source: &'a Value) -> Result<Value> {
        let Some(doc) = source.as_object() else {
            bail!("Expected OpenAPI document to be an object");
        };
        Self::reject_dynamic_refs(doc)?;
        let mut root = Map::new();
        if let Some(servers) = doc.get("servers") {
            root.insert("servers".into(), self.expand(servers, 1, 0, true)?);
        }
        if let Some(security) = doc.get("security") {
            root.insert("security".into(), self.expand(security, 1, 0, true)?);
        }
        if let Some(schemes) = source.pointer("/components/securitySchemes") {
            let mut components = Map::new();
            components.insert("securitySchemes".into(), self.expand(schemes, 2, 0, true)?);
            root.insert("components".into(), Value::Object(components));
        }
        if let Some(paths) = doc.get("paths") {
            let Some(paths_obj) = paths.as_object() else {
                root.insert("paths".into(), paths.clone());
                return Ok(Value::Object(root));
            };
            Self::reject_dynamic_refs(paths_obj)?;
            let mut expanded_paths = Map::new();
            for (path, item) in paths_obj {
                if path.starts_with("x-") {
                    continue;
                }
                self.charge(path.len())?;
                expanded_paths.insert(path.clone(), self.expand_path_item(item, 2, 0)?);
            }
            root.insert("paths".into(), Value::Object(expanded_paths));
        }
        Ok(Value::Object(root))
    }

    fn reject_dynamic_refs(map: &Map<String, Value>) -> Result<()> {
        ensure!(
            !["$dynamicRef", "$recursiveRef", "$id"]
                .iter()
                .any(|key| map.contains_key(*key)),
            "OpenAPI dynamic references and reference rebasing are unsupported"
        );
        Ok(())
    }

    fn resolve_ref_target(
        &mut self,
        map: &'a Map<String, Value>,
        depth: usize,
        refs: usize,
    ) -> Result<(String, &'a Value)> {
        self.ignored_siblings |= map.len() > 1;
        for (key, value) in map {
            if key != "$ref" {
                self.expand(value, depth + 1, refs, true)?;
            }
        }
        let reference = map["$ref"]
            .as_str()
            .context("OpenAPI $ref must be a string")?;
        self.charge(reference.len())?;
        let pointer = local_pointer(reference)?;
        let target = self
            .source
            .pointer(&pointer)
            .context("Unresolved OpenAPI local reference")?;
        ensure!(
            self.active.insert(pointer.clone()),
            "Cyclic OpenAPI reference"
        );
        Ok((pointer, target))
    }

    fn expand_path_item(&mut self, value: &'a Value, depth: usize, refs: usize) -> Result<Value> {
        self.check_limits(depth, refs)?;
        let Some(map) = value.as_object() else {
            return Ok(value.clone());
        };
        Self::reject_dynamic_refs(map)?;
        if map.contains_key("$ref") {
            let (pointer, target) = self.resolve_ref_target(map, depth, refs)?;
            let expanded = self.expand_path_item(target, depth, refs + 1);
            self.active.remove(&pointer);
            return expanded;
        }
        let mut result = Map::new();
        for key in ["servers", "parameters"] {
            if let Some(child) = map.get(key) {
                self.charge(key.len())?;
                result.insert(key.into(), self.expand(child, depth + 1, refs, true)?);
            }
        }
        for method in METHODS {
            if let Some(op) = map.get(method) {
                self.charge(method.len())?;
                result.insert(method.into(), self.expand_operation(op, depth + 1, refs)?);
            }
        }
        Ok(Value::Object(result))
    }

    fn expand_operation(&mut self, value: &'a Value, depth: usize, refs: usize) -> Result<Value> {
        self.check_limits(depth, refs)?;
        let Some(map) = value.as_object() else {
            return Ok(value.clone());
        };
        Self::reject_dynamic_refs(map)?;
        if map.contains_key("$ref") {
            let (pointer, target) = self.resolve_ref_target(map, depth, refs)?;
            let expanded = self.expand_operation(target, depth, refs + 1);
            self.active.remove(&pointer);
            return expanded;
        }
        let mut result = Map::new();
        for key in [
            "operationId",
            "servers",
            "parameters",
            "requestBody",
            "security",
        ] {
            if let Some(child) = map.get(key) {
                self.charge(key.len())?;
                result.insert(key.into(), self.expand(child, depth + 1, refs, true)?);
            }
        }
        if map.contains_key("callbacks") {
            result.insert("callbacks".into(), Value::Bool(true));
        }
        if map.keys().any(|key| key.starts_with("x-")) {
            result.insert("x-fastman-extension".into(), Value::Bool(true));
        }
        Ok(Value::Object(result))
    }

    fn expand(
        &mut self,
        value: &'a Value,
        depth: usize,
        refs: usize,
        allow_ref: bool,
    ) -> Result<Value> {
        self.check_limits(depth, refs)?;
        match value {
            Value::Object(map) => {
                if allow_ref {
                    Self::reject_dynamic_refs(map)?;
                    if map.contains_key("$ref") {
                        let (pointer, target) = self.resolve_ref_target(map, depth, refs)?;
                        let expanded = self.expand(target, depth, refs + 1, true);
                        self.active.remove(&pointer);
                        return expanded;
                    }
                }
                let mut result = Map::new();
                for (key, value) in map {
                    self.charge(key.len())?;
                    let child = if key == "properties"
                        && let Some(props) = value.as_object()
                    {
                        self.check_limits(depth + 1, refs)?;
                        let mut expanded_props = Map::new();
                        for (prop_name, prop_schema) in props {
                            self.charge(prop_name.len())?;
                            expanded_props.insert(
                                prop_name.clone(),
                                self.expand(prop_schema, depth + 2, refs, true)?,
                            );
                        }
                        Value::Object(expanded_props)
                    } else {
                        let child_allow_ref = allow_ref && key != "example";
                        self.expand(value, depth + 1, refs, child_allow_ref)?
                    };
                    result.insert(key.clone(), child);
                }
                Ok(Value::Object(result))
            }
            Value::Array(items) => items
                .iter()
                .map(|item| self.expand(item, depth + 1, refs, allow_ref))
                .collect(),
            Value::String(s) => {
                self.charge(s.len())?;
                Ok(value.clone())
            }
            _ => Ok(value.clone()),
        }
    }
}

fn local_pointer(reference: &str) -> Result<String> {
    let raw = reference
        .strip_prefix("#/")
        .context("External or non-pointer OpenAPI reference rejected")?;
    let mut decoded = Vec::with_capacity(raw.len());
    let mut bytes = raw.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let digit = |byte: Option<u8>| byte.and_then(|b| char::from(b).to_digit(16));
            let high =
                digit(bytes.next()).context("Invalid percent escape in OpenAPI reference")?;
            let low = digit(bytes.next()).context("Invalid percent escape in OpenAPI reference")?;
            decoded.push((high * 16 + low) as u8);
        } else {
            decoded.push(byte);
        }
    }
    let decoded = String::from_utf8(decoded).context("Invalid UTF-8 in OpenAPI reference")?;
    for token in decoded.split('/') {
        ensure!(
            !matches!(token, "." | "..")
                && !token.contains('\\')
                && !token.contains('%')
                && !token.chars().any(char::is_control),
            "Traversal or unsafe escape in OpenAPI reference"
        );
    }
    let pointer = format!("/{decoded}");
    ensure!(
        crate::captures::valid_json_pointer(&pointer),
        "Invalid JSON Pointer escape in OpenAPI reference"
    );
    Ok(pointer)
}

fn server_url(
    servers: &[Value],
    project: &mut Project,
    notices: &mut Vec<&'static str>,
) -> Result<String> {
    if servers.len() > 1 {
        notices.push("Additional servers not imported");
    }
    let server = servers.first().unwrap_or(&Value::Null);
    let raw = match server.get("url") {
        Some(Value::String(url)) => url.as_str(),
        None if server.is_null() => "/",
        _ => bail!("Expected a string OpenAPI server URL"),
    };
    let sanitized = raw.split(['?', '#']).next().unwrap_or(raw);
    if sanitized != raw {
        notices.push("Server query or fragment omitted");
    }
    let (scheme, _) = sanitized.split_once("://").unwrap_or(("", ""));
    let mut url = if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https") {
        sanitized.to_owned()
    } else {
        let relative = if scheme.is_empty()
            && !sanitized.starts_with("//")
            && !crate::security::has_non_port_scheme(sanitized)
            && !sanitized.contains('\\')
        {
            sanitized.trim_start_matches('/')
        } else {
            notices.push("Unsupported server protocol; using a base URL placeholder");
            ""
        };
        project.variables.entry("baseUrl".into()).or_default();
        if relative.is_empty() {
            "{{baseUrl}}".into()
        } else {
            format!("{{{{baseUrl}}}}/{relative}")
        }
    };
    if let Some((clean, _, _)) = crate::security::strip_url_userinfo(&url) {
        url = clean;
        notices.push("Server userinfo omitted");
    }
    if let Some(variables) = server["variables"].as_object() {
        let mut expanded = String::new();
        let mut rest = url.as_str();
        while let Some(open) = rest.find('{') {
            expanded.push_str(&rest[..open]);
            let tail = &rest[open + 1..];
            let Some(end) = tail.find('}') else {
                expanded.push_str(&rest[open..]);
                rest = "";
                break;
            };
            let key = &tail[..end];
            if let Some(var) = variables.get(key) {
                let default = scalar(&var["default"]).unwrap_or_default();
                let sensitive = variable_is_sensitive(key, &default);
                let identity = if sensitive { key } else { &default };
                let id = stable_id(format!("server:{key}:{identity}").as_bytes()).simple();
                let name = format!("server_{}_{id}", safe_var(key));
                if sensitive {
                    expanded.push_str(&secret_reference(project, &name));
                    notices.push("Credential server variable default omitted");
                } else {
                    project.variables.entry(name.clone()).or_insert(default);
                    expanded.push_str(&format!("{{{{{name}}}}}"));
                }
            } else {
                expanded.push_str(&rest[open..open + end + 2]);
            }
            ensure!(
                expanded.len() <= MAX_IMPORT_BYTES,
                "Expanded server URL exceeds size limit"
            );
            rest = &tail[end + 1..];
        }
        expanded.push_str(rest);
        url = expanded;
    }
    validate_template_or_http_url(&url).context("Invalid OpenAPI server URL")?;
    Ok(url.trim_end_matches('/').to_owned())
}

fn safe_var(name: &str) -> String {
    name.chars()
        .take(48)
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect()
}

fn schema_type(schema: &Value) -> Option<&str> {
    schema["type"].as_str().or_else(|| {
        schema["type"].as_array().and_then(|types| {
            types
                .iter()
                .filter_map(Value::as_str)
                .find(|kind| *kind != "null")
                .or_else(|| types.iter().filter_map(Value::as_str).next())
        })
    })
}

fn import_parameters(
    request: &mut ApiRequest,
    server: &str,
    path: &str,
    path_item: &Value,
    operation: &Value,
    project: &mut Project,
    notices: &mut Vec<&'static str>,
) {
    let mut parameters = BTreeMap::new();
    for parameter in array(path_item.get("parameters"))
        .iter()
        .chain(array(operation.get("parameters")))
    {
        let (Some(name), Some(location)) = (parameter["name"].as_str(), parameter["in"].as_str())
        else {
            notices.push("Invalid parameter omitted");
            continue;
        };
        if name.is_empty() {
            notices.push("Unnamed parameter omitted");
            continue;
        }
        let key = if location == "header" {
            name.to_ascii_lowercase()
        } else {
            name.into()
        };
        parameters.insert((location, key), (name, parameter));
    }
    let mut template_params = BTreeMap::new();
    for ((location, _), (name, parameter)) in parameters {
        let style = parameter["style"]
            .as_str()
            .unwrap_or(if location == "query" {
                "form"
            } else {
                "simple"
            });
        if !matches!(
            (location, style),
            ("query", "form") | ("header" | "path", "simple")
        ) || parameter.get("content").is_some()
            || parameter["allowReserved"].as_bool() == Some(true)
        {
            notices.push("Unsupported parameter location or serialization omitted");
            continue;
        }
        let schema = &parameter["schema"];
        let example = example(parameter, Some(schema), notices);
        let value = example.and_then(scalar);
        if example.is_some_and(|value| value.is_array() || value.is_object())
            || matches!(schema_type(schema), Some("array" | "object"))
        {
            notices.push("Non-scalar parameter omitted");
            continue;
        }
        let sensitive = if location == "header" {
            is_sensitive_header_name(name)
        } else {
            is_sensitive_param_name(name)
        };
        let required = location == "path" || parameter["required"].as_bool() == Some(true);
        let mut row = KeyValue::new(
            name,
            if sensitive {
                let var = format!(
                    "FASTMAN_PARAM_{}",
                    stable_id(format!("{location}:{name}").as_bytes()).simple()
                );
                if value.is_some() {
                    notices.push("Credential parameter example omitted");
                }
                secret_reference(project, &var)
            } else if let Some(value) = value {
                value
            } else if required {
                let var = format!(
                    "param_{}_{}",
                    safe_var(name),
                    stable_id(format!("{location}:{name}").as_bytes()).simple()
                );
                project.variables.entry(var.clone()).or_default();
                format!("{{{{{var}}}}}")
            } else {
                String::new()
            },
        );
        row.enabled = required || !row.value.is_empty();
        match location {
            "header" if is_valid_header_name(name) => request.headers.push(row),
            "query" => request.params.push(row),
            "path" => {
                template_params.insert(name, row);
            }
            _ => notices.push("Invalid parameter name omitted"),
        }
    }
    request.url.clear();
    request.url.push_str(server);
    for segment in path.split('/').skip(1) {
        request.url.push('/');
        if let Some(name) = segment
            .strip_prefix('{')
            .and_then(|part| part.strip_suffix('}'))
        {
            let token = format!(":{name}");
            if crate::template::extract_path_param_names(&format!("/{token}")).len() == 1
                && let Some(row) = template_params.remove(name)
            {
                request.url.push_str(&token);
                request.path_params.push(row);
                continue;
            }
        }
        if segment.contains(['{', '}']) {
            notices.push("Unmapped path expression; fill the path template manually");
        }
        request.url.push_str(segment);
    }
}

fn example<'a>(
    node: &'a Value,
    schema: Option<&'a Value>,
    notices: &mut Vec<&'static str>,
) -> Option<&'a Value> {
    if let Some(value) = node.get("example") {
        return Some(value);
    }
    if let Some(examples) = node["examples"].as_object() {
        if examples
            .values()
            .any(|example| example.get("externalValue").is_some())
        {
            notices.push("External example not fetched");
        }
        if let Some(value) = examples
            .iter()
            .collect::<BTreeMap<_, _>>()
            .values()
            .find_map(|example| example.get("value"))
        {
            return Some(value);
        }
    }
    let schema = schema?;
    schema
        .get("example")
        .or_else(|| array(schema.get("examples")).first())
        .or_else(|| schema.get("default"))
        .or_else(|| schema.get("const"))
        .or_else(|| array(schema.get("enum")).first())
}

fn schema_example(schema: &Value, notices: &mut Vec<&'static str>) -> Value {
    if schema["format"] == "binary"
        || schema["format"] == "byte"
        || schema.get("contentEncoding").is_some()
    {
        notices.push("Binary body or field omitted");
        return Value::Null;
    }
    if let Some(value) = example(&Value::Null, Some(schema), notices) {
        return value.clone();
    }
    if ["allOf", "oneOf", "anyOf", "not", "if"]
        .iter()
        .any(|key| schema.get(key).is_some())
    {
        notices.push("Complex body schema needs a manual example");
    }
    if let Some(properties) = schema["properties"].as_object() {
        return Value::Object(
            properties
                .iter()
                .filter(|(_, field)| field["readOnly"] != true)
                .map(|(name, field)| (name.clone(), schema_example(field, notices)))
                .collect(),
        );
    }
    match schema_type(schema) {
        Some("object") => Value::Object(Map::new()),
        Some("array") => Value::Array(Vec::new()),
        Some("string") => Value::String(String::new()),
        Some("boolean") => Value::Bool(false),
        Some("integer" | "number") => Value::from(0),
        Some("null") => Value::Null,
        _ => {
            notices.push("Complex body schema needs a manual example");
            Value::Null
        }
    }
}

fn media_essence(media: &str) -> String {
    media
        .split(';')
        .next()
        .unwrap_or(media)
        .trim()
        .to_ascii_lowercase()
}

fn import_body(request: &mut ApiRequest, operation: &Value, notices: &mut Vec<&'static str>) {
    let Some(body) = operation.get("requestBody") else {
        return;
    };
    let Some(content) = body["content"].as_object() else {
        notices.push("Request body without supported content omitted");
        return;
    };
    let media = content.iter().collect::<BTreeMap<_, _>>();
    let is_json = |media: &str| {
        let essence = media_essence(media);
        essence == "application/json" || essence.ends_with("+json")
    };
    let choice = content
        .get_key_value("application/json")
        .or_else(|| {
            media
                .iter()
                .find(|(key, _)| media_essence(key) == "application/json")
                .map(|(key, value)| (*key, *value))
        })
        .or_else(|| {
            media
                .iter()
                .find(|(key, _)| is_json(key))
                .map(|(key, value)| (*key, *value))
        })
        .or_else(|| {
            media
                .iter()
                .find(|(key, _)| {
                    let essence = media_essence(key);
                    matches!(
                        essence.as_str(),
                        "application/x-www-form-urlencoded" | "multipart/form-data"
                    ) || essence.starts_with("text/")
                })
                .map(|(key, value)| (*key, *value))
        });
    let Some((kind, media_type)) = choice else {
        notices.push("Unsupported or binary request body omitted");
        return;
    };
    let essence = media_essence(kind);
    if content.len() > 1 {
        notices.push("Additional request body media types omitted");
    }
    let schema = &media_type["schema"];
    if matches!(schema["format"].as_str(), Some("binary" | "byte"))
        || schema.get("contentEncoding").is_some()
    {
        notices.push("Binary request body omitted");
        return;
    }
    let mut value = example(media_type, Some(schema), notices)
        .cloned()
        .unwrap_or_else(|| schema_example(schema, notices));
    value.sort_all_objects();
    if redact_json_values(&mut value, false) {
        notices.push("Credential body example values omitted");
    }
    request.body = if is_json(kind) {
        HttpBody::Json(value.to_string())
    } else if essence.starts_with("text/") {
        HttpBody::Text(scalar(&value).unwrap_or_default())
    } else {
        let Some(fields) = value.as_object() else {
            notices.push("Non-object form body omitted");
            return;
        };
        let fields = fields.iter().collect::<BTreeMap<_, _>>();
        let fields = fields.into_iter().filter_map(|(name, value)| {
            let property = &schema["properties"][name];
            if matches!(property["format"].as_str(), Some("binary" | "byte"))
                || property.get("contentEncoding").is_some()
            {
                notices.push("Binary form field omitted");
                return None;
            }
            match scalar(value) {
                Some(value) => Some((name, value)),
                None => {
                    notices.push("Non-scalar form field omitted");
                    None
                }
            }
        });
        if essence == "multipart/form-data" {
            let parts: Vec<_> = fields
                .map(|(name, text)| MultipartPart {
                    name: name.clone(),
                    content_type: media_type["encoding"][name]["contentType"]
                        .as_str()
                        .map(str::to_owned),
                    value: MultipartValue::Text { text },
                })
                .collect();
            if parts.is_empty() {
                notices.push("Empty or binary-only multipart request body omitted");
                return;
            }
            HttpBody::Multipart(parts)
        } else {
            HttpBody::FormUrlEncoded(
                fields
                    .map(|(name, value)| KeyValue::new(name, value))
                    .collect(),
            )
        }
    };
    if essence != "multipart/form-data"
        && !request
            .headers
            .iter()
            .any(|row| row.key.eq_ignore_ascii_case("content-type"))
    {
        request.headers.push(KeyValue::new("Content-Type", kind));
    }
    if media_type.get("encoding").is_some() {
        notices.push("Advanced form encodings not imported");
    }
}

fn import_auth(
    security: Option<&Value>,
    schemes: &Value,
    project: &mut Project,
    notices: &mut Vec<&'static str>,
) -> Auth {
    let alternatives = array(security);
    if alternatives.len() > 1 {
        notices.push("Only the first supported security alternative imported");
    }
    for requirement in alternatives {
        let Some(requirement) = requirement.as_object() else {
            continue;
        };
        if requirement.is_empty() {
            return Auth::None;
        }
        let Some((name, _)) = requirement.iter().next().filter(|_| requirement.len() == 1) else {
            continue;
        };
        let scheme = &schemes[name];
        let mut reference = |part| {
            let name = format!(
                "FASTMAN_AUTH_{}_{part}_{}",
                safe_var(name),
                stable_id(name.as_bytes()).simple()
            );
            secret_reference(project, &name)
        };
        let kind = scheme["type"].as_str();
        let auth = match kind {
            Some("http")
                if scheme["scheme"]
                    .as_str()
                    .is_some_and(|s| s.eq_ignore_ascii_case("basic")) =>
            {
                Auth::Basic {
                    username: reference("USERNAME"),
                    password: reference("PASSWORD"),
                }
            }
            Some("http")
                if scheme["scheme"]
                    .as_str()
                    .is_some_and(|s| s.eq_ignore_ascii_case("bearer")) =>
            {
                Auth::Bearer {
                    token: reference("TOKEN"),
                }
            }
            Some("oauth2" | "openIdConnect") => {
                notices.push("OAuth/OpenID flow not imported; supply a bearer token");
                Auth::Bearer {
                    token: reference("TOKEN"),
                }
            }
            Some("apiKey") => {
                let Some(name) = scheme["name"].as_str().filter(|s| !s.is_empty()) else {
                    continue;
                };
                match scheme["in"].as_str() {
                    Some("header") if is_valid_header_name(name) => Auth::ApiKeyHeader {
                        name: name.into(),
                        value: reference("KEY"),
                    },
                    Some("query") => Auth::ApiKeyQuery {
                        name: name.into(),
                        value: reference("KEY"),
                    },
                    _ => continue,
                }
            }
            _ => continue,
        };
        return auth;
    }
    if !alternatives.is_empty() {
        notices.push("Unsupported or combined security requirements omitted");
    }
    Auth::None
}

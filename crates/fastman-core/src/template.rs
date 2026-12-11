use crate::model::{ApiRequest, Auth, HttpBody, KeyValue};
use crate::secrets::ResolvedVariables;
use crate::security::is_sensitive_var_name;
use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};

pub const MAX_INTERPOLATED_BYTES: usize = 4 * 1024 * 1024;
const MASKED_SECRET: &str = "••••";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TemplateInspection {
    pub preview: String,
    pub used_variables: Vec<String>,
    pub missing_variables: Vec<String>,
    pub unclosed: bool,
    pub truncated: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequestTemplateInspection {
    pub url_preview: String,
    pub url_has_templates: bool,
    pub url_resolved_count: usize,
    pub missing_variables: Vec<String>,
    pub unresolved_secrets: Vec<(String, String)>,
    pub unclosed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemplateSpan {
    pub range: std::ops::Range<usize>,
    pub name: String,
}

/// Find UTF-8 byte spans of `{{variable}}` placeholders in `input` that resolve in `variables`.
pub fn find_resolved_spans(input: &str, variables: &BTreeMap<String, String>) -> Vec<TemplateSpan> {
    let mut spans = Vec::new();
    let mut offset = 0;
    while let Some(rel_start) = input[offset..].find("{{") {
        let start = offset + rel_start;
        let Some((name, token, _)) = split_placeholder(&input[start..]) else {
            break;
        };
        let end = start + token.len();
        if variables.contains_key(name) {
            spans.push(TemplateSpan {
                range: start..end,
                name: name.to_owned(),
            });
        }
        offset = end;
    }
    spans
}

/// Split a string starting with `{{` into a trimmed name, token, and remainder.
fn split_placeholder(raw: &str) -> Option<(&str, &str, &str)> {
    let after_open = &raw[2..];
    let end = after_open.find("}}")?;
    let (token, rest) = raw.split_at(end + 4);
    Some((after_open[..end].trim(), token, rest))
}

/// Resolve each token once. `name` is absent for an unclosed token.
pub(crate) fn expand<'a, E>(
    input: &'a str,
    mut resolve: impl FnMut(Option<&'a str>, &'a str) -> Result<&'a str, E>,
    too_large: impl Fn() -> E,
) -> Result<Cow<'a, str>, E> {
    let Some(first_start) = input.find("{{") else {
        if input.len() > MAX_INTERPOLATED_BYTES {
            return Err(too_large());
        }
        return Ok(Cow::Borrowed(input));
    };
    let mut output = String::with_capacity(input.len().min(MAX_INTERPOLATED_BYTES));
    let mut push = |piece: &str| {
        if piece.len() > MAX_INTERPOLATED_BYTES - output.len() {
            return Err(too_large());
        }
        output.push_str(piece);
        Ok(())
    };
    push(&input[..first_start])?;
    let mut remainder = &input[first_start..];
    loop {
        let Some((name, token, rest)) = split_placeholder(remainder) else {
            push(resolve(None, remainder)?)?;
            return Ok(Cow::Owned(output));
        };
        push(resolve(Some(name), token)?)?;
        remainder = rest;
        let Some(next_start) = remainder.find("{{") else {
            push(remainder)?;
            return Ok(Cow::Owned(output));
        };
        push(&remainder[..next_start])?;
        remainder = &remainder[next_start..];
    }
}

fn push_unique(list: &mut Vec<String>, item: &str) {
    if !list.iter().any(|existing| existing == item) {
        list.push(item.to_owned());
    }
}

/// Inspect `{{variable}}` placeholders in a template string without failing on missing
/// or unclosed expressions. Optionally masks values of sensitive variable names.
pub fn inspect(
    input: &str,
    variables: &BTreeMap<String, String>,
    mask_sensitive: bool,
) -> TemplateInspection {
    let empty_secrets = HashSet::new();
    inspect_with_secrets(input, variables, &empty_secrets, mask_sensitive)
}

/// Inspect `{{variable}}` placeholders while always masking explicitly typed `secret_names`
/// in addition to heuristic sensitive names when `mask_sensitive` is enabled.
pub fn inspect_with_secrets(
    input: &str,
    variables: &BTreeMap<String, String>,
    secret_names: &HashSet<String>,
    mask_sensitive: bool,
) -> TemplateInspection {
    let mut used_variables = Vec::new();
    let mut missing_variables = Vec::new();
    let mut unclosed = false;

    let expanded = expand(
        input,
        |name, raw| {
            let Some(name) = name else {
                unclosed = true;
                return Ok::<_, ()>(raw);
            };
            if let Some(value) = variables.get(name) {
                push_unique(&mut used_variables, name);
                let is_secret = secret_names.contains(name) || is_sensitive_var_name(name);
                if mask_sensitive && is_secret && !value.is_empty() {
                    Ok(MASKED_SECRET)
                } else {
                    Ok(value.as_str())
                }
            } else {
                push_unique(&mut missing_variables, name);
                Ok(raw)
            }
        },
        || (),
    );

    match expanded {
        Ok(preview) => TemplateInspection {
            preview: preview.into_owned(),
            used_variables,
            missing_variables,
            unclosed,
            truncated: false,
        },
        Err(()) => TemplateInspection {
            preview: String::new(),
            used_variables,
            missing_variables,
            unclosed,
            truncated: true,
        },
    }
}

fn scan_field(
    input: &str,
    variables: &BTreeMap<String, String>,
    missing: &mut Vec<String>,
    unclosed: &mut bool,
) {
    if !input.contains("{{") {
        return;
    }
    let result = inspect(input, variables, false);
    for name in result.missing_variables {
        push_unique(missing, &name);
    }
    *unclosed |= result.unclosed;
}

fn scan_pairs(
    items: &[KeyValue],
    variables: &BTreeMap<String, String>,
    missing: &mut Vec<String>,
    unclosed: &mut bool,
) {
    for item in items {
        if !item.enabled || item.key.trim().is_empty() {
            continue;
        }
        scan_field(&item.key, variables, missing, unclosed);
        scan_field(&item.value, variables, missing, unclosed);
    }
}

/// Inspect all interpolated fields of an [`ApiRequest`] against `variables`.
pub fn inspect_request(
    request: &ApiRequest,
    variables: &BTreeMap<String, String>,
) -> RequestTemplateInspection {
    let empty_secrets = HashSet::new();
    let empty_unresolved = BTreeMap::new();
    inspect_request_parts(request, variables, &empty_secrets, &empty_unresolved)
}

/// Inspect all interpolated fields of an [`ApiRequest`] against resolved plain and secret
/// variables, masking secret values in the URL preview and reporting unresolved secrets.
pub fn inspect_request_with_secrets(
    request: &ApiRequest,
    resolved: &ResolvedVariables,
) -> RequestTemplateInspection {
    inspect_request_parts(
        request,
        &resolved.values,
        &resolved.secret_names,
        &resolved.unresolved_secrets,
    )
}

/// Byte span of a `:param` path variable segment inside a URL template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathParamSpan {
    pub name: String,
    pub range: std::ops::Range<usize>,
}

fn url_path_bounds(url: &str) -> Option<std::ops::Range<usize>> {
    let trimmed_end = url.find(['?', '#']).unwrap_or(url.len());
    let head = &url[..trimmed_end];
    let path_start = if let Some(scheme_pos) = head.find("://") {
        let after_scheme = scheme_pos + 3;
        head[after_scheme..].find('/').map(|i| after_scheme + i)?
    } else if head.starts_with('/') {
        0
    } else {
        head.find('/')?
    };
    Some(path_start..trimmed_end)
}

fn is_valid_path_param_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Find all `:name` path variable segments in the path portion of `url`.
/// Ignores host ports like `:8080`, schemes like `https://`, query strings, and fragments.
pub fn find_path_param_spans(url: &str) -> Vec<PathParamSpan> {
    let Some(path_range) = url_path_bounds(url) else {
        return Vec::new();
    };
    let mut spans = Vec::new();
    let path = &url[path_range.clone()];
    let mut seg_start = 0usize;
    for segment in path.split('/') {
        if let Some(name) = segment.strip_prefix(':')
            && is_valid_path_param_name(name)
        {
            let abs_start = path_range.start + seg_start;
            let abs_end = abs_start + segment.len();
            spans.push(PathParamSpan {
                name: name.to_owned(),
                range: abs_start..abs_end,
            });
        }
        seg_start += segment.len() + 1;
    }
    spans
}

/// Extract unique `:name` path variable names from `url` in order of appearance.
pub fn extract_path_param_names(url: &str) -> Vec<String> {
    let mut names = Vec::new();
    for span in find_path_param_spans(url) {
        push_unique(&mut names, &span.name);
    }
    names
}

fn encode_path_segment(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Replace `:name` path segments in `url` with matching enabled `path_params` values.
/// When `percent_encode` is true, unsafe segment characters (e.g. `/`, `?`, `#`, spaces) are encoded.
pub fn substitute_path_params(url: &str, path_params: &[KeyValue], percent_encode: bool) -> String {
    let spans = find_path_param_spans(url);
    if spans.is_empty() || path_params.is_empty() {
        return url.to_owned();
    }
    let mut out = String::with_capacity(url.len());
    let mut cursor = 0usize;
    for span in spans {
        out.push_str(&url[cursor..span.range.start]);
        if let Some(kv) = path_params
            .iter()
            .find(|kv| kv.enabled && kv.key.trim() == span.name && !kv.value.is_empty())
        {
            if percent_encode {
                out.push_str(&encode_path_segment(&kv.value));
            } else {
                out.push_str(&kv.value);
            }
        } else {
            out.push_str(&url[span.range.clone()]);
        }
        cursor = span.range.end;
    }
    out.push_str(&url[cursor..]);
    out
}

fn inspect_request_parts(
    request: &ApiRequest,
    variables: &BTreeMap<String, String>,
    secret_names: &HashSet<String>,
    unresolved_map: &BTreeMap<String, String>,
) -> RequestTemplateInspection {
    let has_path_params = !find_path_param_spans(&request.url).is_empty();
    let url_has_templates = request.url.contains("{{") || has_path_params;
    let url_result = inspect_with_secrets(&request.url, variables, secret_names, true);
    let url_resolved_count = url_result.used_variables.len();
    let mut missing_variables = url_result.missing_variables;
    let mut unclosed = url_result.unclosed;

    scan_pairs(
        &request.params,
        variables,
        &mut missing_variables,
        &mut unclosed,
    );
    scan_pairs(
        &request.path_params,
        variables,
        &mut missing_variables,
        &mut unclosed,
    );
    let resolved_path_params: Vec<KeyValue> = request
        .path_params
        .iter()
        .map(|kv| {
            let mut copy = kv.clone();
            if kv.enabled && !kv.value.is_empty() {
                copy.value = inspect_with_secrets(&kv.value, variables, secret_names, true).preview;
            }
            copy
        })
        .collect();
    let url_preview = substitute_path_params(&url_result.preview, &resolved_path_params, false);
    scan_pairs(
        &request.headers,
        variables,
        &mut missing_variables,
        &mut unclosed,
    );

    match &request.body {
        HttpBody::None | HttpBody::Bytes(_) | HttpBody::File(_) => {}
        HttpBody::Text(text) | HttpBody::Json(text) => {
            scan_field(text, variables, &mut missing_variables, &mut unclosed);
        }
        HttpBody::Multipart(parts) => {
            for part in parts {
                if let crate::MultipartValue::Text { text } = &part.value {
                    scan_field(text, variables, &mut missing_variables, &mut unclosed);
                }
            }
        }
        HttpBody::FormUrlEncoded(rows) => {
            scan_pairs(rows, variables, &mut missing_variables, &mut unclosed);
        }
    }

    match &request.auth {
        Auth::None => {}
        Auth::Basic { username, password } => {
            scan_field(username, variables, &mut missing_variables, &mut unclosed);
            scan_field(password, variables, &mut missing_variables, &mut unclosed);
        }
        Auth::Bearer { token } => {
            scan_field(token, variables, &mut missing_variables, &mut unclosed);
        }
        Auth::ApiKeyHeader { name, value } | Auth::ApiKeyQuery { name, value } => {
            scan_field(name, variables, &mut missing_variables, &mut unclosed);
            scan_field(value, variables, &mut missing_variables, &mut unclosed);
        }
    }

    let mut unresolved_secrets = Vec::new();
    for name in &missing_variables {
        if let Some(reason) = unresolved_map.get(name) {
            unresolved_secrets.push((name.clone(), reason.clone()));
        }
    }

    let url_preview = if url_result.truncated {
        "<preview exceeds 4 MiB limit>".to_owned()
    } else {
        url_preview
    };

    RequestTemplateInspection {
        url_preview,
        url_has_templates,
        url_resolved_count,
        missing_variables,
        unresolved_secrets,
        unclosed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_params_extract_and_substitute_without_matching_ports() {
        let url = "{{liveURL}}/tournaments/:slug/media/:day_id?sort=:ignored#frag";
        assert_eq!(extract_path_param_names(url), vec!["slug", "day_id"]);

        let port_url = "http://127.0.0.1:4010/items/:id";
        assert_eq!(extract_path_param_names(port_url), vec!["id"]);

        let params = vec![
            KeyValue::new("slug", "pgl-major-singapore-2026"),
            KeyValue::new("day_id", "day 1/final"),
        ];
        assert_eq!(
            substitute_path_params(url, &params, true),
            "{{liveURL}}/tournaments/pgl-major-singapore-2026/media/day%201%2Ffinal?sort=:ignored#frag"
        );
        assert_eq!(
            substitute_path_params(url, &params, false),
            "{{liveURL}}/tournaments/pgl-major-singapore-2026/media/day 1/final?sort=:ignored#frag"
        );
    }

    #[test]
    fn find_resolved_spans_matches_defined_placeholders_only() {
        let vars = BTreeMap::from([
            ("prod".into(), "api.example.com".into()),
            ("v".into(), "v2".into()),
        ]);
        let input = "https://{{ prod }}/café/{{missing}}/{{v}}/{{unclosed";
        let spans = find_resolved_spans(input, &vars);
        assert_eq!(spans.len(), 2);
        assert_eq!(&input[spans[0].range.clone()], "{{ prod }}");
        assert_eq!(spans[0].name, "prod");
        assert_eq!(&input[spans[1].range.clone()], "{{v}}");
        assert_eq!(spans[1].name, "v");
    }

    #[test]
    fn inspect_resolves_masks_sensitive_and_reports_missing() {
        let vars = BTreeMap::from([
            ("host".into(), "https://api.example.com".into()),
            ("api_key".into(), "super_secret_123".into()),
        ]);
        let res = inspect("{{host}}/items?key={{api_key}}&env={{env}}", &vars, true);
        assert_eq!(
            res.preview,
            "https://api.example.com/items?key=••••&env={{env}}"
        );
        assert_eq!(res.used_variables, vec!["host", "api_key"]);
        assert_eq!(res.missing_variables, vec!["env"]);
        assert!(!res.unclosed);
        assert!(!res.truncated);
    }

    #[test]
    fn inspect_request_collects_across_enabled_sections_only() {
        let mut req = ApiRequest::new("POST", "Create", "{{base}}/users");
        req.params.push(KeyValue::new("org", "{{missing_param}}"));
        req.params.push(KeyValue {
            enabled: false,
            key: "ignored".into(),
            value: "{{disabled_var}}".into(),
        });
        req.headers
            .push(KeyValue::new("X-Trace", "{{missing_hdr}}"));
        req.body = HttpBody::Json(r#"{"id":"{{missing_body}}"}"#.into());
        req.auth = Auth::Bearer {
            token: "{{missing_tok".into(),
        };

        let vars = BTreeMap::from([("base".into(), "https://api.example.com".into())]);
        let report = inspect_request(&req, &vars);
        assert!(report.url_has_templates);
        assert_eq!(report.url_preview, "https://api.example.com/users");
        assert_eq!(
            report.missing_variables,
            vec!["missing_param", "missing_hdr", "missing_body"]
        );
        assert!(report.unresolved_secrets.is_empty());
        assert!(report.unclosed);
    }

    #[test]
    fn inspect_request_with_secrets_masks_non_heuristic_names_and_reports_unresolved() {
        let mut req = ApiRequest::new(
            "GET",
            "CustomSecret",
            "{{base}}/v1/{{custom_val}}?extra={{missing_keychain}}",
        );
        req.headers.push(KeyValue::new("X-Other", "static"));

        let resolved = ResolvedVariables {
            values: BTreeMap::from([
                ("base".into(), "https://api.example.com".into()),
                ("custom_val".into(), "super_secret_custom".into()),
            ]),
            secret_names: HashSet::from([
                "custom_val".to_owned(),
                "missing_keychain".to_owned(),
                "unused_missing".to_owned(),
            ]),
            unresolved_secrets: BTreeMap::from([
                (
                    "missing_keychain".into(),
                    "missing from OS credential store".into(),
                ),
                (
                    "unused_missing".into(),
                    "missing from OS credential store".into(),
                ),
            ]),
        };

        let report = inspect_request_with_secrets(&req, &resolved);
        assert_eq!(
            report.url_preview,
            "https://api.example.com/v1/••••?extra={{missing_keychain}}"
        );
        assert_eq!(report.missing_variables, vec!["missing_keychain"]);
        assert_eq!(
            report.unresolved_secrets,
            vec![(
                "missing_keychain".to_owned(),
                "missing from OS credential store".to_owned(),
            )]
        );
    }
}

use crate::{AssertionFailure, CaptureSource, ChainStep, HttpResponse, evaluate_assertions};
use serde_json::Value;
use std::fmt;

pub(crate) const MAX_CAPTURES: usize = 64;
pub const MAX_CAPTURE_NAME_BYTES: usize = 128;
const MAX_CAPTURE_VALUE_BYTES: usize = 16 * 1024;
const MAX_CAPTURE_TOTAL_BYTES: usize = 256 * 1024;

/// RFC 6901 pointer syntax: empty selects the root; `~` must escape `0` or `1`.
pub fn valid_json_pointer(pointer: &str) -> bool {
    if pointer.is_empty() {
        return true;
    }
    let mut chars = pointer.chars();
    if chars.next() != Some('/') {
        return false;
    }
    loop {
        match chars.next() {
            None => return true,
            Some('~') => match chars.next() {
                Some('0' | '1') => {}
                _ => return false,
            },
            Some(_) => {}
        }
    }
}

/// Runtime-only value. Deliberately does not implement `Debug` or serialization.
pub struct CapturedValue {
    pub name: String,
    pub value: Value,
    pub sensitive: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaptureFailure {
    Assertion(AssertionFailure),
    TooManyRules,
    Extraction {
        rule_index: usize,
        reason: CaptureError,
    },
}

impl fmt::Display for CaptureFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Assertion(err) => err.fmt(f),
            Self::TooManyRules => write!(f, "capture rule count exceeds {MAX_CAPTURES}"),
            Self::Extraction { rule_index, reason } => {
                write!(f, "Response capture at index {rule_index} failed: {reason}")
            }
        }
    }
}

impl std::error::Error for CaptureFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Assertion(err) => err.source(),
            _ => None,
        }
    }
}

impl From<AssertionFailure> for CaptureFailure {
    fn from(err: AssertionFailure) -> Self {
        Self::Assertion(err)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaptureError {
    MissingValue,
    TruncatedBody,
    MalformedJson,
    TooLarge,
}

impl fmt::Display for CaptureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingValue => f.write_str("required value is missing"),
            Self::TruncatedBody => f.write_str("response body was truncated"),
            Self::MalformedJson => f.write_str("response body is not valid JSON"),
            Self::TooLarge => {
                f.write_str("capture name, value, or total captured bytes exceeds its size limit")
            }
        }
    }
}

impl std::error::Error for CaptureError {}

/// Stage captures for an executed step. Return nothing unless all assertions and
/// captures succeed. Optional rules skip missing values, not unreadable JSON.
pub fn capture_step_response(
    step: &ChainStep,
    response: &HttpResponse,
) -> Result<Vec<CapturedValue>, CaptureFailure> {
    evaluate_assertions(&step.assertions, response)?;
    extract_captures(step, response)
}

pub(crate) fn extract_captures(
    step: &ChainStep,
    response: &HttpResponse,
) -> Result<Vec<CapturedValue>, CaptureFailure> {
    if step.captures.len() > MAX_CAPTURES {
        return Err(CaptureFailure::TooManyRules);
    }
    let mut captured = Vec::new();
    let mut total_bytes: usize = 0;
    let mut json = None;
    for (rule_index, rule) in step.captures.iter().enumerate() {
        let failure = |reason| CaptureFailure::Extraction { rule_index, reason };
        let value = match &rule.source {
            CaptureSource::Status => Some(Value::from(response.status)),
            CaptureSource::Header { name } => response
                .headers
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
                .map(|(_, value)| Value::String(value.clone())),
            CaptureSource::JsonField { pointer } | CaptureSource::LinkedJsonField { pointer } => {
                if response.truncated {
                    return Err(failure(CaptureError::TruncatedBody));
                }
                if json.is_none() {
                    json = Some(
                        serde_json::from_slice::<Value>(&response.body)
                            .map_err(|_| failure(CaptureError::MalformedJson))?,
                    );
                }
                json.as_ref()
                    .and_then(|value| value.pointer(pointer))
                    .cloned()
            }
        };
        match value {
            Some(value) => {
                let value_bytes = value.to_string().len();
                if rule.name.len() > MAX_CAPTURE_NAME_BYTES
                    || value_bytes > MAX_CAPTURE_VALUE_BYTES
                    || total_bytes.saturating_add(value_bytes) > MAX_CAPTURE_TOTAL_BYTES
                {
                    return Err(failure(CaptureError::TooLarge));
                }
                total_bytes += value_bytes;
                captured.push(CapturedValue {
                    name: rule.name.clone(),
                    value,
                    sensitive: rule.sensitive,
                });
            }
            None if rule.required => return Err(failure(CaptureError::MissingValue)),
            None => {}
        }
    }
    Ok(captured)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AssertionError, AssertionRule, CaptureRule};
    use serde_json::json;

    #[test]
    fn json_pointer_syntax_is_checked() {
        for pointer in ["", "/", "/a", "/a/b", "/a~0b", "/a~1b", "/~01"] {
            assert!(valid_json_pointer(pointer), "{pointer}");
        }
        for pointer in ["a", "/a~", "/a~2", "/a~3b", "a/b"] {
            assert!(!valid_json_pointer(pointer), "{pointer}");
        }
    }

    fn login() -> (ChainStep, HttpResponse) {
        let step = serde_json::from_value(json!({
            "id": "login",
            "request_id": "request",
            "assertions": [{"kind": "status", "expected": 200}],
            "captures": [
                {"name": "token", "source": {"kind": "header", "name": "X-Token"}},
                {"name": "user_id", "source": {"kind": "json_field", "pointer": "/user/id"},
                 "sensitive": false},
                {"name": "status", "source": {"kind": "status"}},
                {"name": "nickname", "source": {"kind": "json_field", "pointer": "/nickname"},
                 "required": false}
            ]
        }))
        .unwrap();
        let body = r#"{"user":{"id":42}}"#.to_owned();
        let response = HttpResponse {
            status: 200,
            reason: "OK".into(),
            ttfb_ms: 5,
            body_read_ms: 20,
            elapsed_ms: 25,
            final_url: "https://example.com/login".into(),
            headers: vec![("x-token".into(), "fixture-token".into())],
            decoded_bytes_observed: body.len(),
            captured_bytes: body.len(),
            body: body.into_bytes(),
            truncated: false,
            transfer_limited: false,
            content_type: None,
            charset: None,
        };
        (step, response)
    }

    #[test]
    fn capture_total_budget_is_enforced_atomically() {
        let mut fields = serde_json::Map::new();
        let mut step = ChainStep::new("request");
        step.id = "login".into();
        for index in 0..32 {
            fields.insert(format!("k{index}"), json!("x".repeat(9000)));
            step.captures.push(CaptureRule {
                name: format!("v{index}"),
                source: CaptureSource::JsonField {
                    pointer: format!("/k{index}"),
                },
                required: true,
                sensitive: true,
            });
        }
        let body = serde_json::to_string(&Value::Object(fields)).unwrap();
        let (_, mut response) = login();
        response.body = body.into_bytes();
        assert!(matches!(
            capture_step_response(&step, &response),
            Err(CaptureFailure::Extraction {
                reason: CaptureError::TooLarge,
                ..
            })
        ));

        step.captures.truncate(28);
        assert_eq!(capture_step_response(&step, &response).unwrap().len(), 28);
    }

    #[test]
    fn captures_token_typed_user_id_and_status() {
        let (step, response) = login();
        let values = capture_step_response(&step, &response).unwrap();
        assert_eq!(values.len(), 3);
        assert_eq!(values[0].name, "token");
        assert_eq!(values[0].value, json!("fixture-token"));
        assert!(values[0].sensitive);
        assert_eq!(values[1].name, "user_id");
        assert_eq!(values[1].value, json!(42));
        assert!(!values[1].sensitive);
        assert_eq!(values[2].value, json!(200));
    }

    #[test]
    fn returns_no_partial_values_on_failure() {
        let (mut step, mut response) = login();
        response.body = "{}".as_bytes().to_vec();
        assert_eq!(
            capture_step_response(&step, &response).err(),
            Some(CaptureFailure::Extraction {
                rule_index: 1,
                reason: CaptureError::MissingValue,
            })
        );
        step.assertions = vec![AssertionRule::Status { expected: 201 }];
        assert_eq!(
            capture_step_response(&step, &response).err(),
            Some(CaptureFailure::Assertion(AssertionFailure {
                rule_index: 0,
                reason: AssertionError::StatusMismatch,
            }))
        );
    }

    #[test]
    fn optional_capture_still_requires_readable_json() {
        let (mut step, mut response) = login();
        step.captures.drain(..3);
        response.body = "{".as_bytes().to_vec();
        for (truncated, reason) in [
            (false, CaptureError::MalformedJson),
            (true, CaptureError::TruncatedBody),
        ] {
            response.truncated = truncated;
            assert_eq!(
                capture_step_response(&step, &response).err(),
                Some(CaptureFailure::Extraction {
                    rule_index: 0,
                    reason
                })
            );
        }
    }
}

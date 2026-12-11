use crate::{
    http::HttpResponse,
    model::{AssertionRule, JsonValueType, NumericComparison},
};
use serde_json::{Number, Value};
use std::cmp::Ordering;
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct AssertionFailure {
    pub rule_index: usize,
    pub reason: AssertionError,
}

impl fmt::Display for AssertionFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Response assertion at index {} failed: {}",
            self.rule_index, self.reason
        )
    }
}

impl std::error::Error for AssertionFailure {}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AssertionError {
    StatusMismatch,
    MissingHeader,
    HeaderMismatch,
    TruncatedBody,
    MalformedJson,
    MissingJsonField,
    JsonMismatch,
    LatencyExceeded,
    BodySizeExceeded,
}

impl fmt::Display for AssertionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StatusMismatch => f.write_str("status does not match"),
            Self::MissingHeader => f.write_str("header is missing"),
            Self::HeaderMismatch => f.write_str("header value does not match"),
            Self::TruncatedBody => f.write_str("response body was truncated"),
            Self::MalformedJson => f.write_str("response body is not valid JSON"),
            Self::MissingJsonField => f.write_str("JSON field is missing"),
            Self::JsonMismatch => f.write_str("JSON value or type does not match"),
            Self::BodySizeExceeded => f.write_str("response body exceeds size limit"),
            Self::LatencyExceeded => f.write_str("response latency exceeds limit"),
        }
    }
}

impl std::error::Error for AssertionError {}

/// Evaluate rules in order, stopping at the first failure. Errors contain no response data.
pub fn evaluate_assertions(
    rules: &[AssertionRule],
    response: &HttpResponse,
) -> Result<(), AssertionFailure> {
    assertion_failures(rules, response)
        .next()
        .map_or(Ok(()), Err)
}

pub(crate) fn assertion_failures<'a>(
    rules: &'a [AssertionRule],
    response: &'a HttpResponse,
) -> impl Iterator<Item = AssertionFailure> + 'a {
    let mut json = None;
    rules
        .iter()
        .enumerate()
        .filter_map(move |(rule_index, rule)| {
            let failure = |reason| AssertionFailure { rule_index, reason };
            let reason = match rule {
                AssertionRule::Status { expected } if response.status != *expected => {
                    AssertionError::StatusMismatch
                }
                AssertionRule::StatusRange { min, max }
                    if response.status < *min || response.status > *max =>
                {
                    AssertionError::StatusMismatch
                }
                AssertionRule::HeaderPresent { name }
                    if !response
                        .headers
                        .iter()
                        .any(|(key, _)| key.eq_ignore_ascii_case(name)) =>
                {
                    AssertionError::MissingHeader
                }
                AssertionRule::Header { name, expected } => {
                    let mut values = response
                        .headers
                        .iter()
                        .filter(|(key, _)| key.eq_ignore_ascii_case(name))
                        .map(|(_, value)| value);
                    match values.next() {
                        None => AssertionError::MissingHeader,
                        Some(first)
                            if first == expected || values.any(|value| value == expected) =>
                        {
                            return None;
                        }
                        Some(_) => AssertionError::HeaderMismatch,
                    }
                }
                AssertionRule::JsonField { pointer, .. }
                | AssertionRule::JsonFieldExists { pointer }
                | AssertionRule::JsonFieldType { pointer, .. }
                | AssertionRule::JsonNumber { pointer, .. }
                | AssertionRule::JsonStringContains { pointer, .. } => {
                    if response.truncated {
                        return Some(failure(AssertionError::TruncatedBody));
                    }
                    let Ok(json) =
                        json.get_or_insert_with(|| serde_json::from_str::<Value>(&response.body))
                    else {
                        return Some(failure(AssertionError::MalformedJson));
                    };
                    match json.pointer(pointer) {
                        None => AssertionError::MissingJsonField,
                        Some(actual) => {
                            let matches = match rule {
                                AssertionRule::JsonField { expected, .. } => actual == expected,
                                AssertionRule::JsonFieldExists { .. } => true,
                                AssertionRule::JsonFieldType { expected, .. } => {
                                    let actual_type = match actual {
                                        Value::Null => JsonValueType::Null,
                                        Value::Bool(_) => JsonValueType::Boolean,
                                        Value::Number(_) => JsonValueType::Number,
                                        Value::String(_) => JsonValueType::String,
                                        Value::Array(_) => JsonValueType::Array,
                                        Value::Object(_) => JsonValueType::Object,
                                    };
                                    actual_type == *expected
                                }
                                AssertionRule::JsonNumber {
                                    comparison,
                                    expected,
                                    ..
                                } => actual
                                    .as_number()
                                    .and_then(|number| compare_numbers(number, expected))
                                    .is_some_and(|order| match comparison {
                                        NumericComparison::Less => order.is_lt(),
                                        NumericComparison::LessOrEqual => order.is_le(),
                                        NumericComparison::Greater => order.is_gt(),
                                        NumericComparison::GreaterOrEqual => order.is_ge(),
                                    }),
                                AssertionRule::JsonStringContains { substring, .. } => {
                                    actual.as_str().is_some_and(|text| text.contains(substring))
                                }
                                _ => unreachable!("only JSON rules reach this branch"),
                            };
                            if matches {
                                return None;
                            }
                            AssertionError::JsonMismatch
                        }
                    }
                }
                AssertionRule::BodySize { max_bytes }
                    if (response.bytes_received as u64) > *max_bytes
                        || (response.truncated
                            && (response.bytes_received as u64) == *max_bytes) =>
                {
                    AssertionError::BodySizeExceeded
                }
                AssertionRule::BodySize { .. } if response.truncated => {
                    AssertionError::TruncatedBody
                }
                AssertionRule::Latency { max_ms } if response.elapsed_ms > u128::from(*max_ms) => {
                    AssertionError::LatencyExceeded
                }
                AssertionRule::Status { .. }
                | AssertionRule::StatusRange { .. }
                | AssertionRule::HeaderPresent { .. }
                | AssertionRule::BodySize { .. }
                | AssertionRule::Latency { .. } => return None,
            };
            Some(failure(reason))
        })
}

fn compare_numbers(left: &Number, right: &Number) -> Option<Ordering> {
    fn integer(number: &Number) -> Option<i128> {
        number
            .as_i64()
            .map(i128::from)
            .or_else(|| number.as_u64().map(i128::from))
    }

    fn integer_cmp_float(integer: i128, float: f64) -> Option<Ordering> {
        if !float.is_finite() {
            return None;
        }
        // JSON integers fit within i128, even when a float saturates this cast.
        Some(integer.cmp(&(float as i128)).then_with(|| {
            if float.fract() > 0.0 {
                Ordering::Less
            } else if float.fract() < 0.0 {
                Ordering::Greater
            } else {
                Ordering::Equal
            }
        }))
    }

    match (integer(left), integer(right)) {
        (Some(left), Some(right)) => Some(left.cmp(&right)),
        (Some(left), None) => integer_cmp_float(left, right.as_f64()?),
        (None, Some(right)) => integer_cmp_float(right, left.as_f64()?).map(Ordering::reverse),
        (None, None) => left.as_f64()?.partial_cmp(&right.as_f64()?),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn response() -> HttpResponse {
        HttpResponse {
            status: 200,
            reason: "OK".into(),
            ttfb_ms: 5,
            download_ms: 20,
            elapsed_ms: 25,
            final_url: "https://example.com".into(),
            headers: vec![
                ("X-Mode".into(), "test".into()),
                ("x-mode".into(), "live".into()),
            ],
            body: r#"{"items":[{"a/b":42}],"empty":null}"#.into(),
            bytes_received: 35,
            truncated: false,
        }
    }

    fn header(name: &str, expected: &str) -> AssertionRule {
        AssertionRule::Header {
            name: name.into(),
            expected: expected.into(),
        }
    }

    fn field(pointer: &str, expected: Value) -> AssertionRule {
        AssertionRule::JsonField {
            pointer: pointer.into(),
            expected,
        }
    }

    #[test]
    fn matches_response_metadata_and_typed_json() {
        assert_eq!(
            evaluate_assertions(
                &[
                    AssertionRule::Status { expected: 200 },
                    header("X-MODE", "live"),
                    field("/items/0/a~1b", json!(42)),
                    field("/empty", Value::Null),
                    AssertionRule::Latency { max_ms: 25 },
                ],
                &response(),
            ),
            Ok(())
        );
    }

    #[test]
    fn json_field_checks_distinguish_null_missing_and_wrong_type() {
        for (rule, expected) in [
            (
                AssertionRule::JsonFieldExists {
                    pointer: "/empty".into(),
                },
                Ok(()),
            ),
            (
                AssertionRule::JsonFieldExists {
                    pointer: "/missing".into(),
                },
                Err(AssertionError::MissingJsonField),
            ),
            (
                AssertionRule::JsonFieldType {
                    pointer: "/empty".into(),
                    expected: JsonValueType::Null,
                },
                Ok(()),
            ),
            (
                AssertionRule::JsonFieldType {
                    pointer: "/missing".into(),
                    expected: JsonValueType::Null,
                },
                Err(AssertionError::MissingJsonField),
            ),
            (
                AssertionRule::JsonFieldType {
                    pointer: "/items/0/a~1b".into(),
                    expected: JsonValueType::String,
                },
                Err(AssertionError::JsonMismatch),
            ),
            (
                AssertionRule::JsonFieldType {
                    pointer: "".into(),
                    expected: JsonValueType::Object,
                },
                Ok(()),
            ),
        ] {
            let encoded = serde_json::to_string(&rule).unwrap();
            assert_eq!(
                serde_json::from_str::<AssertionRule>(&encoded).unwrap(),
                rule
            );
            assert_eq!(
                evaluate_assertions(&[rule], &response()).map_err(|err| err.reason),
                expected
            );
        }
    }

    #[test]
    fn checks_numeric_order_without_coercion_or_integer_rounding() {
        let mut response = response();
        response.body = r#"{"count":9007199254740993,"text":"9007199254740993"}"#.into();
        for (comparison, expected, passes) in [
            (NumericComparison::Greater, "9007199254740992.0", true),
            (NumericComparison::GreaterOrEqual, "9007199254740993", true),
            (NumericComparison::Less, "9007199254740993", false),
            (NumericComparison::LessOrEqual, "9007199254740993", true),
        ] {
            let expected: Number = expected.parse().unwrap();
            let rule = |pointer: &str| AssertionRule::JsonNumber {
                pointer: pointer.into(),
                comparison,
                expected: expected.clone(),
            };
            assert_eq!(
                evaluate_assertions(&[rule("/count")], &response).is_ok(),
                passes
            );
            assert_eq!(
                evaluate_assertions(&[rule("/text")], &response)
                    .unwrap_err()
                    .reason,
                AssertionError::JsonMismatch
            );
        }
    }

    #[test]
    fn checks_string_containment_and_body_size_boundaries() {
        let mut response = response();
        response.body = r#"{"text":"café","count":123}"#.into();
        response.bytes_received = response.body.len();
        let contains = |pointer: &str, substring: &str| AssertionRule::JsonStringContains {
            pointer: pointer.into(),
            substring: substring.into(),
        };
        let limit = |max_bytes| AssertionRule::BodySize { max_bytes };
        let size = response.bytes_received as u64;
        assert!(evaluate_assertions(&[contains("/text", "fé"), limit(size)], &response).is_ok());
        for (rule, expected) in [
            (contains("/text", "FÉ"), AssertionError::JsonMismatch),
            (contains("/count", "123"), AssertionError::JsonMismatch),
            (limit(size - 1), AssertionError::BodySizeExceeded),
        ] {
            assert_eq!(
                evaluate_assertions(&[rule], &response).unwrap_err().reason,
                expected
            );
        }
        response.truncated = true;
        assert_eq!(
            evaluate_assertions(&[limit(size)], &response)
                .unwrap_err()
                .reason,
            AssertionError::BodySizeExceeded
        );
        assert_eq!(
            evaluate_assertions(&[limit(size + 1)], &response)
                .unwrap_err()
                .reason,
            AssertionError::TruncatedBody
        );
    }

    #[test]
    fn status_range_and_header_presence_are_deterministic() {
        let fixture = response();
        assert_eq!(
            evaluate_assertions(
                &[
                    AssertionRule::StatusRange { min: 200, max: 299 },
                    AssertionRule::HeaderPresent {
                        name: "X-MoDe".into(),
                    },
                ],
                &fixture,
            ),
            Ok(())
        );
        for (rule, reason) in [
            (
                AssertionRule::StatusRange { min: 300, max: 399 },
                AssertionError::StatusMismatch,
            ),
            (
                AssertionRule::StatusRange { min: 201, max: 299 },
                AssertionError::StatusMismatch,
            ),
            (
                AssertionRule::HeaderPresent {
                    name: "absent".into(),
                },
                AssertionError::MissingHeader,
            ),
        ] {
            let failure = evaluate_assertions(&[rule], &fixture).unwrap_err();
            assert_eq!(failure.rule_index, 0);
            assert_eq!(failure.reason, reason);
        }

        let mut boundary = response();
        boundary.status = 299;
        assert_eq!(
            evaluate_assertions(
                &[AssertionRule::StatusRange { min: 200, max: 299 }],
                &boundary,
            ),
            Ok(())
        );
    }

    #[test]
    fn reports_first_failure_without_echoing_response_data() {
        use AssertionError::*;
        for (rule, reason) in [
            (AssertionRule::Status { expected: 201 }, StatusMismatch),
            (header("absent", ""), MissingHeader),
            (header("x-mode", "LIVE"), HeaderMismatch),
            (field("/absent", Value::Null), MissingJsonField),
            (field("/items/0/a~1b", json!("42")), JsonMismatch),
            (field("/items/0/a~1b", json!(43)), JsonMismatch),
            (AssertionRule::Latency { max_ms: 24 }, LatencyExceeded),
        ] {
            let failure = evaluate_assertions(
                &[
                    AssertionRule::Status { expected: 200 },
                    rule,
                    AssertionRule::Status { expected: 204 },
                ],
                &response(),
            )
            .unwrap_err();
            assert_eq!(
                failure,
                AssertionFailure {
                    rule_index: 1,
                    reason
                }
            );
            assert!(!failure.to_string().contains("live"));
        }
    }

    #[test]
    fn rejects_malformed_and_truncated_json_only_for_json_rules() {
        let mut response = response();
        let rule = field("", json!({"items": [{"a/b": 42}], "empty": null}));
        assert_eq!(
            evaluate_assertions(std::slice::from_ref(&rule), &response),
            Ok(())
        );
        response.truncated = true;
        // Even a syntactically complete prefix must not satisfy a JSON rule.
        assert_eq!(
            evaluate_assertions(std::slice::from_ref(&rule), &response)
                .unwrap_err()
                .reason,
            AssertionError::TruncatedBody
        );
        response.truncated = false;
        response.body.pop();
        assert_eq!(
            evaluate_assertions(&[rule], &response).unwrap_err().reason,
            AssertionError::MalformedJson
        );
        response.truncated = true;
        assert_eq!(evaluate_assertions(&[], &response), Ok(()));
        assert_eq!(
            evaluate_assertions(&[AssertionRule::Status { expected: 200 }], &response),
            Ok(())
        );
    }
}

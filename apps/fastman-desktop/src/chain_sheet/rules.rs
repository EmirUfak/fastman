use fastman_core::{AssertionRule, CaptureRule, CaptureSource, NumericComparison};
use gpui_kit::component::ActiveTheme as _;
use gpui_kit::component::Sizable as _;
use gpui_kit::component::input::{Input, InputState};
use gpui_kit::*;

#[derive(Clone, Copy)]
pub(super) enum Kind {
    Status,
    StatusRange,
    Header,
    HeaderPresent,
    Json,
    JsonExists,
    JsonType,
    JsonNumber,
    JsonContains,
    BodySize,
    Latency,
    CaptureStatus,
    CaptureHeader,
    CaptureJson,
}

impl Kind {
    pub(super) const OUTPUTS: [Self; 3] =
        [Self::CaptureStatus, Self::CaptureHeader, Self::CaptureJson];

    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Status | Self::CaptureStatus => "HTTP status",
            Self::StatusRange => "Status range",
            Self::Header | Self::CaptureHeader => "Response header",
            Self::HeaderPresent => "Header exists",
            Self::Json | Self::CaptureJson => "JSON field",
            Self::JsonExists => "JSON field exists",
            Self::JsonType => "JSON field type",
            Self::JsonNumber => "JSON number comparison",
            Self::JsonContains => "JSON string contains",
            Self::BodySize => "Response body size",
            Self::Latency => "Response time",
        }
    }

    pub(super) fn short_tag(self) -> &'static str {
        match self {
            Self::Status | Self::CaptureStatus | Self::StatusRange => "Status",
            Self::Header | Self::CaptureHeader | Self::HeaderPresent => "Header",
            Self::Json | Self::CaptureJson => "JSON",
            Self::JsonExists => "Exists",
            Self::JsonType => "Type",
            Self::JsonNumber => "Number",
            Self::JsonContains => "Contains",
            Self::BodySize => "Size",
            Self::Latency => "Speed",
        }
    }

    fn fields(self) -> (&'static str, Option<&'static str>) {
        match self {
            Self::Status => ("200", None),
            Self::StatusRange => ("200-299", None),
            Self::Header => ("Header name", Some("Expected value")),
            Self::HeaderPresent => ("Header name", None),
            Self::Json => ("/path/to/field", Some("Expected JSON")),
            Self::JsonExists => ("/path/to/field", None),
            Self::JsonType => ("/path/to/field", Some("JSON type")),
            Self::JsonNumber => ("/path/to/field", Some(">= 10")),
            Self::JsonContains => ("/path/to/field", Some("Substring")),
            Self::BodySize => ("1024 bytes", None),
            Self::Latency => ("1000", None),
            Self::CaptureStatus => ("output_name", None),
            Self::CaptureHeader => ("output_name", Some("Header-Name")),
            Self::CaptureJson => ("output_name", Some("/path/to/field")),
        }
    }
}

pub(super) struct Rule {
    pub(super) kind: Kind,
    primary: Entity<InputState>,
    secondary: Option<Entity<InputState>>,
    pub(super) required: bool,
    pub(super) sensitive: bool,
}

pub(super) fn input(
    label: &str,
    value: String,
    window: &mut Window,
    cx: &mut App,
) -> Entity<InputState> {
    cx.new(|cx| {
        let mut input = InputState::new(window, cx).placeholder(label.to_owned());
        input.set_value(value, window, cx);
        input
    })
}

impl Rule {
    fn new(
        kind: Kind,
        primary: String,
        secondary: String,
        window: &mut Window,
        cx: &mut App,
    ) -> Self {
        let (label, other) = kind.fields();
        Self {
            kind,
            primary: input(label, primary, window, cx),
            secondary: other.map(|label| input(label, secondary, window, cx)),
            required: true,
            sensitive: true,
        }
    }

    pub(super) fn empty(kind: Kind, window: &mut Window, cx: &mut App) -> Self {
        let primary = match kind {
            Kind::Status => "200",
            Kind::StatusRange => "200-299",
            Kind::Latency => "1000",
            _ => "",
        };
        Self::new(kind, primary.into(), String::new(), window, cx)
    }

    pub(super) fn from_assertion(rule: AssertionRule, window: &mut Window, cx: &mut App) -> Self {
        let (kind, primary, secondary) = match rule {
            AssertionRule::Status { expected } => {
                (Kind::Status, expected.to_string(), String::new())
            }
            AssertionRule::StatusRange { min, max } => {
                (Kind::StatusRange, format!("{min}-{max}"), String::new())
            }
            AssertionRule::Header { name, expected } => (Kind::Header, name, expected),
            AssertionRule::HeaderPresent { name } => (Kind::HeaderPresent, name, String::new()),
            AssertionRule::JsonField { pointer, expected } => {
                (Kind::Json, pointer, expected.to_string())
            }
            AssertionRule::JsonFieldExists { pointer } => {
                (Kind::JsonExists, pointer, String::new())
            }
            AssertionRule::JsonFieldType { pointer, expected } => (
                Kind::JsonType,
                pointer,
                serde_json::to_value(expected)
                    .unwrap()
                    .as_str()
                    .unwrap()
                    .to_owned(),
            ),
            AssertionRule::JsonNumber {
                pointer,
                comparison,
                expected,
            } => (
                Kind::JsonNumber,
                pointer,
                format!("{} {expected}", comparison.symbol()),
            ),
            AssertionRule::JsonStringContains { pointer, substring } => {
                (Kind::JsonContains, pointer, substring)
            }
            AssertionRule::BodySize { max_bytes } => {
                (Kind::BodySize, max_bytes.to_string(), String::new())
            }
            AssertionRule::Latency { max_ms } => (Kind::Latency, max_ms.to_string(), String::new()),
        };
        Self::new(kind, primary, secondary, window, cx)
    }

    pub(super) fn from_capture(rule: CaptureRule, window: &mut Window, cx: &mut App) -> Self {
        let (kind, secondary) = match rule.source {
            CaptureSource::Status => (Kind::CaptureStatus, String::new()),
            CaptureSource::Header { name } => (Kind::CaptureHeader, name),
            CaptureSource::JsonField { pointer } | CaptureSource::LinkedJsonField { pointer } => {
                (Kind::CaptureJson, pointer)
            }
        };
        let mut form = Self::new(kind, rule.name, secondary, window, cx);
        form.required = rule.required;
        form.sensitive = rule.sensitive;
        form
    }

    fn values(&self, cx: &App) -> (String, String) {
        (
            self.primary.read(cx).value().to_string(),
            self.secondary
                .as_ref()
                .map_or_else(String::new, |field| field.read(cx).value().to_string()),
        )
    }

    pub(super) fn assertion(&self, cx: &App) -> Result<AssertionRule, &'static str> {
        let (primary, secondary) = self.values(cx);
        Ok(match self.kind {
            Kind::Status => AssertionRule::Status {
                expected: primary
                    .trim()
                    .parse::<u16>()
                    .ok()
                    .filter(|code| (100..=999).contains(code))
                    .ok_or("Enter an HTTP status from 100 to 999.")?,
            },
            Kind::StatusRange => {
                let (min, max) = status_range(primary)?;
                AssertionRule::StatusRange { min, max }
            }
            Kind::Header => AssertionRule::Header {
                name: header_name(primary)?,
                expected: secondary,
            },
            Kind::HeaderPresent => AssertionRule::HeaderPresent {
                name: header_name(primary)?,
            },
            Kind::Json => AssertionRule::JsonField {
                pointer: json_pointer(primary)?,
                expected: serde_json::from_str(&secondary)
                    .map_err(|_| "Enter a JSON value, with quotes for text.")?,
            },
            Kind::JsonExists => AssertionRule::JsonFieldExists {
                pointer: json_pointer(primary)?,
            },
            Kind::JsonType => AssertionRule::JsonFieldType {
                pointer: json_pointer(primary)?,
                expected: serde_json::from_value(serde_json::Value::String(
                    secondary.trim().to_owned(),
                ))
                .map_err(|_| "Enter null, boolean, number, string, array, or object.")?,
            },
            Kind::JsonNumber => {
                let (comparison, expected) = numeric_comparison(&secondary)?;
                AssertionRule::JsonNumber {
                    pointer: json_pointer(primary)?,
                    comparison,
                    expected,
                }
            }
            Kind::JsonContains => AssertionRule::JsonStringContains {
                pointer: json_pointer(primary)?,
                substring: secondary,
            },
            Kind::BodySize => AssertionRule::BodySize {
                max_bytes: primary
                    .trim()
                    .parse()
                    .map_err(|_| "Enter a whole number of bytes.")?,
            },
            Kind::Latency => AssertionRule::Latency {
                max_ms: primary
                    .trim()
                    .parse()
                    .map_err(|_| "Enter a whole number of milliseconds.")?,
            },
            _ => unreachable!("output form in assertions"),
        })
    }

    pub(super) fn output_name(&self, cx: &App) -> String {
        self.primary.read(cx).value().trim().to_owned()
    }

    pub(super) fn capture(&self, cx: &App) -> Result<CaptureRule, &'static str> {
        let name = self.output_name(cx);
        if name.is_empty()
            || name.len() > fastman_core::captures::MAX_CAPTURE_NAME_BYTES
            || name.contains(['{', '}'])
        {
            return Err("Enter an output name up to 128 bytes, without braces.");
        }
        let (_, secondary) = self.values(cx);
        Ok(CaptureRule {
            name,
            source: match self.kind {
                Kind::CaptureStatus => CaptureSource::Status,
                Kind::CaptureHeader => CaptureSource::Header {
                    name: header_name(secondary)?,
                },
                Kind::CaptureJson => CaptureSource::JsonField {
                    pointer: json_pointer(secondary)?,
                },
                _ => unreachable!("assertion form in outputs"),
            },
            required: self.required,
            sensitive: self.sensitive,
        })
    }

    /// Compact inline fields for a single-row assertion inside the step inspector.
    pub(super) fn render_assertion_fields(&self, cx: &App) -> AnyElement {
        let muted = cx.theme().muted_foreground;
        match self.kind {
            Kind::Status => div()
                .flex_1()
                .min_w_0()
                .flex()
                .items_center()
                .gap_1p5()
                .child(div().text_xs().text_color(muted).child("=="))
                .child(div().w(px(76.)).child(Input::new(&self.primary).xsmall()))
                .into_any_element(),
            Kind::Latency | Kind::BodySize => div()
                .flex_1()
                .min_w_0()
                .flex()
                .items_center()
                .gap_1p5()
                .child(div().text_xs().text_color(muted).child("<="))
                .child(div().w(px(84.)).child(Input::new(&self.primary).xsmall()))
                .child(
                    div()
                        .font_family(cx.theme().mono_font_family.clone())
                        .text_xs()
                        .text_color(muted)
                        .child(if matches!(self.kind, Kind::BodySize) {
                            "bytes"
                        } else {
                            "ms"
                        }),
                )
                .into_any_element(),
            Kind::StatusRange => div()
                .flex_1()
                .min_w_0()
                .flex()
                .items_center()
                .gap_1p5()
                .child(div().text_xs().text_color(muted).child("in"))
                .child(div().w(px(96.)).child(Input::new(&self.primary).xsmall()))
                .into_any_element(),
            Kind::HeaderPresent | Kind::JsonExists => div()
                .flex_1()
                .min_w_0()
                .child(Input::new(&self.primary).xsmall())
                .into_any_element(),
            Kind::Header | Kind::Json | Kind::JsonType | Kind::JsonNumber | Kind::JsonContains => {
                let mut row = div()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .items_center()
                    .gap_1p5()
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(Input::new(&self.primary).xsmall()),
                    );
                if let Some(secondary) = &self.secondary {
                    row = row
                        .child(div().text_xs().text_color(muted).child(match self.kind {
                            Kind::JsonNumber => "",
                            Kind::JsonContains => "contains",
                            _ => "=",
                        }))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .child(Input::new(secondary).xsmall()),
                        );
                }
                row.into_any_element()
            }
            _ => unreachable!("output form in assertions"),
        }
    }

    /// Compact fields for a custom output capture inside the outputs column.
    pub(super) fn render_capture_fields(&self, cx: &App) -> AnyElement {
        let muted = cx.theme().muted_foreground;
        let mut row = div()
            .flex()
            .flex_col()
            .gap_1()
            .child(Input::new(&self.primary).xsmall());
        if let Some(secondary) = &self.secondary {
            row = row.child(
                div()
                    .flex()
                    .items_center()
                    .gap_1()
                    .child(div().text_xs().text_color(muted).child("from"))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(Input::new(secondary).xsmall()),
                    ),
            );
        }
        row.into_any_element()
    }
}

fn header_name(name: String) -> Result<String, &'static str> {
    let name = name.trim();
    if !fastman_core::security::is_valid_header_name(name) {
        return Err("Enter a valid HTTP header name.");
    }
    Ok(name.into())
}

fn json_pointer(pointer: String) -> Result<String, &'static str> {
    if !fastman_core::captures::valid_json_pointer(&pointer) {
        return Err(
            "Enter a valid RFC 6901 JSON pointer starting with / (escape ~ as ~0 and / as ~1), or leave empty for the root value.",
        );
    }
    Ok(pointer)
}

fn numeric_comparison(
    input: &str,
) -> Result<(NumericComparison, serde_json::Number), &'static str> {
    const ERROR: &str = "Enter <, <=, >, or >= followed by a JSON number, e.g. >= 10.";
    let input = input.trim();
    let (operator, number) = input.split_at(
        input
            .find(|ch| ch != '<' && ch != '>' && ch != '=')
            .ok_or(ERROR)?,
    );
    let comparison = NumericComparison::ALL
        .into_iter()
        .find(|op| op.symbol() == operator)
        .ok_or(ERROR)?;
    Ok((comparison, number.trim().parse().map_err(|_| ERROR)?))
}

fn status_range(input: String) -> Result<(u16, u16), &'static str> {
    const ERROR: &str = "Enter a range like 200-299.";
    let (min, max) = input.trim().split_once('-').ok_or(ERROR)?;
    let parse = |value: &str| value.trim().parse::<u16>().map_err(|_| ERROR);
    let (min, max) = (parse(min)?, parse(max)?);
    if min > max || !(100..=999).contains(&min) || !(100..=999).contains(&max) {
        return Err(ERROR);
    }
    Ok((min, max))
}

#[cfg(test)]
mod tests {
    use super::{NumericComparison, numeric_comparison, status_range};

    #[test]
    fn parses_numeric_operator_and_rejects_non_numbers() {
        assert_eq!(
            numeric_comparison(" >= -3.5 "),
            Ok((NumericComparison::GreaterOrEqual, "-3.5".parse().unwrap()))
        );
        for input in ["", "== 3", ">=", "> \"3\"", "> NaN"] {
            assert!(numeric_comparison(input).is_err(), "{input}");
        }
    }

    #[test]
    fn status_range_parses_bounds_and_rejects_bad_input() {
        assert_eq!(status_range("200-299".into()), Ok((200, 299)));
        assert_eq!(status_range(" 100 - 599 ".into()), Ok((100, 599)));
        for input in [
            "", "200", "200-", "-299", "300-200", "99-200", "200-1000", "a-b",
        ] {
            assert!(status_range(input.into()).is_err(), "{input}");
        }
    }
}

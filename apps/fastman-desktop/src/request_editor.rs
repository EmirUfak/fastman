use crate::kv_editor::render_kv_table;
use crate::theme::{
    brand_accent, count_pill, dot_indicator, method_badge, method_mini_label, svg_icon, tab_icon,
};
use anyhow::{Context as _, Result};
use fastman_core::{ApiRequest, Auth, HttpBody, KeyValue, RequestProtocol};
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, Sizable as _,
    alert::Alert,
    button::{Button, ButtonVariants as _},
    empty::{
        Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyMediaVariant,
        EmptyTitle,
    },
    input::{Editor, Input, InputState, InputToken},
    menu::{DropdownMenu as _, PopupMenuItem},
    switch::Switch,
    tab::{Tab, TabBar},
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use crate::workspace::{METHODS, WorkspaceView};

const COMMON_HEADERS: &[(&str, &str)] = &[
    ("Accept", "application/json"),
    ("Content-Type", "application/json"),
    ("Cache-Control", "no-cache"),
    ("User-Agent", "Fastman/0.1"),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum AuthKind {
    #[default]
    None,
    Basic,
    Bearer,
    ApiKeyHeader,
    ApiKeyQuery,
}

impl AuthKind {
    const ALL: [Self; 5] = [
        Self::None,
        Self::Basic,
        Self::Bearer,
        Self::ApiKeyHeader,
        Self::ApiKeyQuery,
    ];

    pub(super) fn from_auth(auth: &Auth) -> Self {
        match auth {
            Auth::None => Self::None,
            Auth::Basic { .. } => Self::Basic,
            Auth::Bearer { .. } => Self::Bearer,
            Auth::ApiKeyHeader { .. } => Self::ApiKeyHeader,
            Auth::ApiKeyQuery { .. } => Self::ApiKeyQuery,
        }
    }

    pub(super) fn is_none(self) -> bool {
        matches!(self, Self::None)
    }

    pub(super) fn label(self) -> &'static str {
        match self {
            Self::None => "No Auth",
            Self::Basic => "Basic Auth",
            Self::Bearer => "Bearer Token",
            Self::ApiKeyHeader => "API Key (Header)",
            Self::ApiKeyQuery => "API Key (Query)",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum BodyKind {
    #[default]
    None,
    Json,
    Text,
    FormUrlEncoded,
    Upload,
}

impl BodyKind {
    const ALL: [Self; 5] = [
        Self::None,
        Self::Json,
        Self::Text,
        Self::FormUrlEncoded,
        Self::Upload,
    ];

    pub(super) fn is_none(self) -> bool {
        matches!(self, Self::None)
    }

    pub(super) fn label(self) -> &'static str {
        match self {
            Self::None => "None",
            Self::Json => "JSON",
            Self::Text => "Text",
            Self::FormUrlEncoded => "Form URL Encoded",
            Self::Upload => "Binary / Multipart",
        }
    }

    pub(super) fn badge(self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::Json => Some("JSON"),
            Self::Text => Some("Text"),
            Self::FormUrlEncoded => Some("Form"),
            Self::Upload => Some("Binary / Multipart"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum KvTableKind {
    Params,
    Headers,
    Form,
}

pub(super) struct RequestDraft {
    name: String,
    method: String,
    protocol: RequestProtocol,
    url: String,
    params: Vec<KeyValue>,
    path_params: Vec<KeyValue>,
    headers: Vec<KeyValue>,
    body: HttpBody,
    auth: Auth,
    timeout_ms: u64,
    verify_tls: bool,
}

impl RequestDraft {
    pub(super) fn apply_to(self, request: &mut ApiRequest) {
        if !self.name.is_empty() {
            request.name = self.name;
        }
        request.method = self.method;
        request.protocol = self.protocol;
        request.url = self.url;
        request.params = self.params;
        request.path_params = self.path_params;
        request.headers = self.headers;
        request.body = self.body;
        request.auth = self.auth;
        request.timeout_ms = self.timeout_ms;
        request.verify_tls = self.verify_tls;
    }
}

impl WorkspaceView {
    pub(super) fn snapshot_draft_request(&self, cx: &App) -> Result<ApiRequest> {
        let body = self.snapshot_draft_body(cx)?;
        Ok(self.build_draft_request_with_body(body, cx))
    }

    pub(super) fn snapshot_draft_request_lenient(&self, cx: &App) -> ApiRequest {
        let body = self.snapshot_draft_body(cx).unwrap_or(HttpBody::None);
        self.build_draft_request_with_body(body, cx)
    }

    fn snapshot_draft_body(&self, cx: &App) -> Result<HttpBody> {
        Ok(match self.body_kind {
            BodyKind::Json => HttpBody::Json(self.body_editor.read(cx).value().to_string()),
            BodyKind::Text => HttpBody::Text(self.body_editor.read(cx).value().to_string()),
            BodyKind::FormUrlEncoded => HttpBody::FormUrlEncoded(self.form_table.to_key_values(cx)),
            BodyKind::None => HttpBody::None,
            BodyKind::Upload => {
                let editor = self.body_editor.read(cx);
                serde_json::from_str(editor.value().as_ref())
                    .ok()
                    .filter(|body| {
                        matches!(
                            body,
                            HttpBody::Bytes(_) | HttpBody::File(_) | HttpBody::Multipart(_)
                        )
                    })
                    .context("Enter a binary, file, or multipart body as JSON")?
            }
        })
    }

    fn build_draft_request_with_body(&self, body: HttpBody, cx: &App) -> ApiRequest {
        let text = |input: &Entity<InputState>| input.read(cx).value().to_string();
        let timeout_ms = text(&self.timeout).trim().parse().unwrap_or(30_000);
        let auth = match self.auth_kind {
            AuthKind::Basic => Auth::Basic {
                username: text(&self.auth_user),
                password: text(&self.auth_password),
            },
            AuthKind::Bearer => Auth::Bearer {
                token: text(&self.auth_token),
            },
            AuthKind::ApiKeyHeader => Auth::ApiKeyHeader {
                name: text(&self.api_key_name),
                value: text(&self.api_key_value),
            },
            AuthKind::ApiKeyQuery => Auth::ApiKeyQuery {
                name: text(&self.api_key_name),
                value: text(&self.api_key_value),
            },
            AuthKind::None => Auth::None,
        };
        let mut req = ApiRequest::new(
            self.method.clone(),
            text(&self.request_name).trim(),
            text(&self.url),
        );
        req.params = self.params_table.to_key_values(cx);
        req.path_params = self.path_params_to_key_values(cx);
        req.headers = self.headers_table.to_key_values(cx);
        req.body = body;
        req.auth = auth;
        req.timeout_ms = timeout_ms;
        req.verify_tls = self.verify_tls;
        req.protocol = self.protocol;
        req
    }

    pub(super) fn read_request_draft(&self, cx: &App) -> Result<RequestDraft> {
        let timeout_ms = self
            .timeout
            .read(cx)
            .value()
            .trim()
            .parse()
            .context("Timeout must be an integer number of milliseconds")?;
        let snap = self.snapshot_draft_request(cx)?;
        Ok(RequestDraft {
            name: snap.name,
            method: snap.method,
            protocol: snap.protocol,
            url: snap.url,
            params: snap.params,
            path_params: snap.path_params,
            headers: snap.headers,
            body: snap.body,
            auth: snap.auth,
            timeout_ms,
            verify_tls: snap.verify_tls,
        })
    }

    pub(super) fn render_request_panel(&self, cx: &mut Context<Self>) -> AnyElement {
        let bg = cx.theme().background;
        let tab_bar_bg = cx.theme().tab_bar;
        let border = cx.theme().border;
        let muted_fg = cx.theme().muted_foreground;
        let is_dark = cx.theme().is_dark();

        let mut tabs = Vec::new();
        for id in &self.open_tabs {
            if let Some(req) = self.current().find_request(id) {
                let id = id.clone();
                let close_id = id.clone();
                let selected = self.selected_id.as_ref() == Some(&id);
                let method = if selected {
                    self.method.as_str()
                } else {
                    req.method.as_str()
                };
                let title = if selected {
                    let live = self.request_name.read(cx).value().to_string();
                    if live.trim().is_empty() {
                        req.name.clone()
                    } else {
                        live
                    }
                } else {
                    req.name.clone()
                };

                tabs.push(
                    div()
                        .id(format!("doc-tab-{id}"))
                        .relative()
                        .h_full()
                        .flex()
                        .items_center()
                        .gap_1p5()
                        .px_2p5()
                        .border_r_1()
                        .border_color(border)
                        .bg(if selected { bg } else { tab_bar_bg })
                        .when(!selected, |el| el.hover(|s| s.bg(cx.theme().list_hover)))
                        .when(selected, |el| {
                            el.child(
                                div()
                                    .absolute()
                                    .top_0()
                                    .left_0()
                                    .right_0()
                                    .h(px(2.))
                                    .bg(brand_accent(is_dark)),
                            )
                        })
                        .child(method_mini_label(method, cx))
                        .child(if selected && self.editing_request_name {
                            div()
                                .w(px(150.))
                                .child(Input::new(&self.request_name).xsmall())
                                .into_any_element()
                        } else {
                            div()
                                .id(format!("tab-open-{id}"))
                                .max_w(px(160.))
                                .truncate()
                                .cursor_pointer()
                                .text_size(px(12.))
                                .font_weight(if selected {
                                    FontWeight::MEDIUM
                                } else {
                                    FontWeight::NORMAL
                                })
                                .text_color(if selected {
                                    cx.theme().foreground
                                } else {
                                    muted_fg
                                })
                                .on_click(cx.listener({
                                    let id = id.clone();
                                    move |view, _, window, cx| {
                                        view.open_request(id.clone(), window, cx);
                                    }
                                }))
                                .child(title)
                                .into_any_element()
                        })
                        .when(selected && self.dirty, |el| {
                            el.child(dot_indicator(brand_accent(is_dark)))
                        })
                        .when(selected, |el| {
                            el.child(
                                Button::new("edit-request-name")
                                    .ghost()
                                    .xsmall()
                                    .icon(
                                        svg_icon(if self.editing_request_name {
                                            "icons/check.svg"
                                        } else {
                                            "icons/pencil.svg"
                                        })
                                        .xsmall(),
                                    )
                                    .tooltip(if self.editing_request_name {
                                        "Finish renaming"
                                    } else {
                                        "Rename request"
                                    })
                                    .on_click(cx.listener(|view, _, window, cx| {
                                        view.toggle_rename_request(window, cx);
                                    })),
                            )
                        })
                        .child(
                            Button::new(format!("close-tab-{close_id}"))
                                .ghost()
                                .xsmall()
                                .icon(svg_icon("icons/x.svg").xsmall())
                                .tooltip("Close tab (Ctrl+W)")
                                .on_click(cx.listener(move |view, _, window, cx| {
                                    view.close_tab(&close_id, window, cx);
                                })),
                        )
                        .into_any_element(),
                );
            }
        }

        let tab_strip = div()
            .h(px(36.))
            .flex_shrink_0()
            .flex()
            .items_center()
            .bg(tab_bar_bg)
            .border_b_1()
            .border_color(border)
            .child(
                div()
                    .id("tabs-scroll")
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .flex()
                    .items_center()
                    .overflow_x_scroll()
                    .children(tabs),
            )
            .child(
                div().px_1p5().flex_shrink_0().child(
                    Button::new("tab-new-request")
                        .ghost()
                        .xsmall()
                        .icon(svg_icon("icons/plus.svg").xsmall())
                        .tooltip("New request (Ctrl+N)")
                        .on_click(cx.listener(|view, _, window, cx| {
                            view.add_request(window, cx);
                        })),
                ),
            );

        if self.selected_id.is_none() {
            return div()
                .size_full()
                .flex()
                .flex_col()
                .bg(bg)
                .child(tab_strip)
                .child(
                    div().flex_1().min_h_0().flex().items_center().justify_center().p_6().child(
                        Empty::new()
                            .header(
                                EmptyHeader::new()
                                    .media(
                                        EmptyMedia::new()
                                            .with_variant(EmptyMediaVariant::Icon)
                                            .child(svg_icon("icons/zap.svg")),
                                    )
                                    .title(EmptyTitle::new().child("No request open"))
                                    .description(EmptyDescription::new().child(
                                        "Select a request from the explorer, create a new one, or import a Collection / cURL.",
                                    )),
                            )
                            .content(
                                EmptyContent::new().child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap_2()
                                        .child(
                                            Button::new("empty-new-request")
                                                .small()
                                                .primary()
                                                .icon(svg_icon("icons/file-plus.svg").small())
                                                .label("New Request")
                                                .on_click(cx.listener(|view, _, window, cx| {
                                                    view.add_request(window, cx);
                                                })),
                                        )
                                        .child(
                                            Button::new("empty-import")
                                                .small()
                                                .outline()
                                                .icon(svg_icon("icons/import.svg").small())
                                                .label("Import")
                                                .on_click(cx.listener(|view, _, window, cx| {
                                                    view.open_import_dialog(window, cx);
                                                })),
                                        ),
                                ),
                            ),
                    ),
                )
                .into_any_element();
        }

        let method_view = cx.weak_entity();
        let current_method = self.method.clone();
        let protocol_view = cx.weak_entity();
        let current_protocol = self.protocol;
        let in_flight = self.in_flight_request_id.is_some();
        let params_count = self.params_active_count;
        let headers_count = self.headers_active_count;
        let mono = cx.theme().mono_font_family.clone();
        let url_val = self.url.read(cx).value().to_string();
        let curl_in_url = fastman_core::curl::looks_like_curl_command(&url_val);
        let tmpl = &self.template_inspection;
        let has_missing_vars = !tmpl.missing_variables.is_empty() || tmpl.unclosed;
        let show_resolved_url =
            !curl_in_url && tmpl.url_has_templates && tmpl.url_preview != url_val;
        let orange_accent = brand_accent(is_dark);

        let url_bar = div()
            .flex()
            .items_center()
            .gap_2()
            .px_3()
            .pt_2p5()
            .pb_2()
            .flex_shrink_0()
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .h(px(32.))
                    .px_1()
                    .flex()
                    .items_center()
                    .gap_1()
                    .rounded(cx.theme().radius)
                    .border_1()
                    .border_color(cx.theme().input)
                    .bg(cx.theme().input_background())
                    .child(
                        Button::new("method")
                            .ghost()
                            .small()
                            .disabled(!current_protocol.is_http())
                            .dropdown_caret(current_protocol.is_http())
                            .child(method_badge(&self.method, None, cx))
                            .dropdown_menu(move |mut menu, _, _| {
                                if !current_protocol.is_http() {
                                    return menu;
                                }
                                for method in METHODS {
                                    let view = method_view.clone();
                                    let checked = current_method == *method;
                                    menu =
                                        menu.item(
                                            PopupMenuItem::element(move |_, cx| {
                                                method_badge(method, Some(px(58.)), cx)
                                            })
                                            .checked(checked)
                                            .on_click(move |_, _, cx| {
                                                let _ = view.update(cx, |view, cx| {
                                                    view.method = (*method).into();
                                                    view.mark_dirty(cx);
                                                });
                                            }),
                                        );
                                }
                                menu
                            }),
                    )
                    .child(
                        Button::new("protocol")
                            .ghost()
                            .small()
                            .dropdown_caret(true)
                            .label(current_protocol.label())
                            .dropdown_menu(move |mut menu, _, _| {
                                for protocol in [
                                    RequestProtocol::Http,
                                    RequestProtocol::WebSocket,
                                    RequestProtocol::ServerSentEvents,
                                ] {
                                    let view = protocol_view.clone();
                                    let checked = current_protocol == protocol;
                                    menu = menu.item(
                                        PopupMenuItem::new(protocol.label())
                                            .checked(checked)
                                            .on_click(move |_, _, cx| {
                                                let _ = view.update(cx, |view, cx| {
                                                    if view.protocol != protocol {
                                                        view.stop_stream_session();
                                                        view.protocol = protocol;
                                                        if !protocol.is_http() {
                                                            view.method = "GET".into();
                                                            view.body_kind = BodyKind::None;
                                                        }
                                                        view.mark_dirty(cx);
                                                    }
                                                });
                                            }),
                                    );
                                }
                                menu
                            }),
                    )
                    .child(div().w(px(1.)).h(px(18.)).bg(border).flex_shrink_0())
                    .child(
                        div().flex_1().min_w_0().child(
                            Input::new(&self.url)
                                .small()
                                .appearance(false)
                                .font_family(mono)
                                .text_size(px(12.5))
                                .token(move |token_ctx, _, _| {
                                    let bg = if token_ctx.is_selected() {
                                        orange_accent.opacity(0.28)
                                    } else {
                                        orange_accent.opacity(0.16)
                                    };
                                    let border_color = if token_ctx.is_selected() {
                                        orange_accent
                                    } else {
                                        orange_accent.opacity(0.45)
                                    };
                                    InputToken::new(token_ctx)
                                        .bg(bg)
                                        .border_color(border_color)
                                        .text_color(orange_accent)
                                        .font_weight(FontWeight::MEDIUM)
                                })
                                .on_token_click(cx.listener(|view, _, window, cx| {
                                    view.open_variables_sheet(window, cx);
                                })),
                        ),
                    )
                    .when(
                        !curl_in_url && (has_missing_vars || tmpl.url_resolved_count > 0),
                        |el| {
                            let (pill_bg, pill_border, pill_fg, pill_label) = if has_missing_vars {
                                let count = tmpl.missing_variables.len();
                                let label = if tmpl.unclosed && count == 0 {
                                    "Unclosed".to_owned()
                                } else {
                                    format!("{count} missing")
                                };
                                (
                                    cx.theme().warning.opacity(0.16),
                                    cx.theme().warning.opacity(0.45),
                                    cx.theme().warning,
                                    label,
                                )
                            } else {
                                let count = tmpl.url_resolved_count;
                                (
                                    orange_accent.opacity(0.16),
                                    orange_accent.opacity(0.45),
                                    orange_accent,
                                    if count == 1 {
                                        "1 var".to_owned()
                                    } else {
                                        format!("{count} vars")
                                    },
                                )
                            };
                            el.child(
                                div()
                                    .flex_shrink_0()
                                    .mr_1()
                                    .px_1p5()
                                    .py(px(1.))
                                    .rounded(px(4.))
                                    .border_1()
                                    .border_color(pill_border)
                                    .bg(pill_bg)
                                    .text_color(pill_fg)
                                    .text_size(px(10.5))
                                    .font_weight(FontWeight::MEDIUM)
                                    .child(pill_label),
                            )
                        },
                    )
                    .when(!self.verify_tls, |el| {
                        let warn = cx.theme().warning;
                        el.child(
                            div()
                                .id("url-tls-disabled-badge")
                                .cursor_pointer()
                                .flex_shrink_0()
                                .mr_1()
                                .px_1p5()
                                .py(px(1.))
                                .rounded(px(4.))
                                .border_1()
                                .border_color(warn.opacity(0.45))
                                .bg(warn.opacity(0.16))
                                .text_color(warn)
                                .text_size(px(10.5))
                                .font_weight(FontWeight::MEDIUM)
                                .flex()
                                .items_center()
                                .gap_1()
                                .on_click(cx.listener(|view, _, _, cx| {
                                    view.section = 5;
                                    cx.notify();
                                }))
                                .child(svg_icon("icons/triangle-alert.svg").xsmall())
                                .child("TLS off"),
                        )
                    }),
            )
            .child(if in_flight {
                Button::new("cancel")
                    .danger()
                    .icon(svg_icon("icons/square.svg").small())
                    .label("Cancel")
                    .tooltip("Cancel in-flight request")
                    .on_click(cx.listener(|view, _, _, cx| view.cancel(cx)))
            } else {
                Button::new("send")
                    .primary()
                    .icon(svg_icon("icons/send.svg").small())
                    .label("Send")
                    .tooltip("Send request (Ctrl+Enter)")
                    .on_click(cx.listener(|view, _, window, cx| view.send(Some(window), cx)))
            })
            .child(
                Button::new("save-request")
                    .outline()
                    .icon(svg_icon("icons/save.svg").small())
                    .label("Save")
                    .tooltip("Save request (Ctrl+S)")
                    .on_click(cx.listener(|view, _, window, cx| view.save_with_toast(window, cx))),
            )
            .child({
                let curl_view = cx.weak_entity();
                let has_sensitive = self.dirty
                    || !self.auth_kind.is_none()
                    || self.current_request().is_some_and(|req| {
                        fastman_core::curl::to_curl_export_with_secrets(
                            req,
                            &self.resolved_variables.values,
                            &self.resolved_variables.secret_names,
                            true,
                        )
                        .is_ok_and(|res| res.had_secrets || res.had_variables)
                    });
                Button::new("copy-curl")
                    .outline()
                    .dropdown_caret(true)
                    .icon(svg_icon("icons/terminal.svg").small())
                    .tooltip("Copy as cURL")
                    .dropdown_menu(move |mut menu, _, _| {
                        let v_safe = curl_view.clone();
                        menu = menu.item(
                            PopupMenuItem::new(if has_sensitive {
                                "Copy Redacted cURL (Safe)"
                            } else {
                                "Copy as cURL"
                            })
                            .icon(svg_icon(if has_sensitive {
                                "icons/shield-check.svg"
                            } else {
                                "icons/terminal.svg"
                            }))
                            .on_click(move |_, window, cx| {
                                let _ = v_safe.update(cx, |view, cx| {
                                    view.copy_request_as_curl(None, false, window, cx);
                                });
                            }),
                        );
                        if has_sensitive {
                            let v_full = curl_view.clone();
                            menu = menu.item(
                                PopupMenuItem::new("Copy Full cURL (Includes Secrets)...")
                                    .icon(svg_icon("icons/triangle-alert.svg"))
                                    .on_click(move |_, window, cx| {
                                        let _ = v_full.update(cx, |view, cx| {
                                            view.copy_request_as_curl(None, true, window, cx);
                                        });
                                    }),
                            );
                        }
                        menu
                    })
            });

        let body_tag = self.body_kind.badge();
        let section_tabs = div()
            .px_3()
            .border_b_1()
            .border_color(border)
            .flex_shrink_0()
            .child(
                TabBar::new("request-sections")
                    .underline()
                    .small()
                    .selected_index(self.section)
                    .on_click(cx.listener(|view, idx, _, cx| {
                        view.section = *idx;
                        cx.notify();
                    }))
                    .child(
                        Tab::new()
                            .prefix(tab_icon("icons/sliders-horizontal.svg"))
                            .label("Params")
                            .when(params_count > 0, |t| t.suffix(count_pill(params_count, cx))),
                    )
                    .child(
                        Tab::new()
                            .prefix(tab_icon("icons/lock.svg"))
                            .label("Auth")
                            .when(!self.auth_kind.is_none(), |t| {
                                t.suffix(dot_indicator(cx.theme().success))
                            }),
                    )
                    .child(
                        Tab::new()
                            .prefix(tab_icon("icons/layers.svg"))
                            .label("Headers")
                            .when(headers_count > 0, |t| {
                                t.suffix(count_pill(headers_count, cx))
                            }),
                    )
                    .child(
                        Tab::new()
                            .prefix(tab_icon("icons/braces.svg"))
                            .label("Body")
                            .when_some(body_tag, |t, tag| {
                                t.suffix(
                                    div()
                                        .px_1p5()
                                        .py(px(1.))
                                        .rounded(px(4.))
                                        .bg(cx.theme().muted)
                                        .text_color(muted_fg)
                                        .text_size(px(10.))
                                        .font_weight(FontWeight::MEDIUM)
                                        .child(tag),
                                )
                            }),
                    )
                    .child(
                        Tab::new()
                            .prefix(tab_icon("icons/code.svg"))
                            .label("Scripts"),
                    )
                    .child(
                        Tab::new()
                            .prefix(tab_icon("icons/settings.svg"))
                            .label("Settings")
                            .when(!self.verify_tls, |t| {
                                t.suffix(dot_indicator(cx.theme().warning))
                            }),
                    ),
            );

        let show_url_assist = curl_in_url || show_resolved_url || has_missing_vars;
        let url_assist_bar = show_url_assist.then(|| {
            let missing_summary = format_missing_vars_summary(
                &tmpl.missing_variables,
                &tmpl.unresolved_secrets,
                tmpl.unclosed,
            );
            let mono_font = cx.theme().mono_font_family.clone();
            div()
                .px_3()
                .pb_2()
                .flex_shrink_0()
                .flex()
                .items_center()
                .gap_2()
                .text_size(px(11.5))
                .when(curl_in_url, |el| {
                    el.child(
                        div()
                            .flex()
                            .items_center()
                            .gap_1p5()
                            .px_2()
                            .py(px(2.))
                            .rounded(px(5.))
                            .bg(cx.theme().info.opacity(0.14))
                            .text_color(cx.theme().info)
                            .child(svg_icon("icons/terminal.svg").xsmall())
                            .child("cURL command detected in URL bar"),
                    )
                    .child(
                        Button::new("parse-url-curl")
                            .xsmall()
                            .primary()
                            .label("Parse cURL")
                            .on_click(cx.listener(|view, _, window, cx| {
                                view.parse_url_bar_curl(window, cx);
                            })),
                    )
                })
                .when(show_resolved_url, |el| {
                    el.child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .items_center()
                            .gap_1p5()
                            .text_color(muted_fg)
                            .child(svg_icon("icons/globe.svg").xsmall())
                            .child("Resolved:")
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .font_family(mono_font)
                                    .child(tmpl.url_preview.clone()),
                            ),
                    )
                })
                .when(has_missing_vars, |el| {
                    el.when(curl_in_url || !show_resolved_url, |inner| {
                        inner.child(div().flex_1())
                    })
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_1()
                            .flex_shrink_0()
                            .text_color(cx.theme().warning)
                            .child(svg_icon("icons/triangle-alert.svg").xsmall())
                            .child(missing_summary),
                    )
                    .child(
                        Button::new("define-missing-vars")
                            .ghost()
                            .xsmall()
                            .icon(svg_icon("icons/variable.svg").xsmall())
                            .label("Variables")
                            .on_click(cx.listener(|view, _, window, cx| {
                                view.open_variables_sheet(window, cx);
                            })),
                    )
                })
        });

        let draft_secret_banner = (!self.draft_sensitive_findings.is_empty()).then(|| {
            let summary = fastman_core::security::summarize_sensitive_findings(
                &self.draft_sensitive_findings,
            );
            let warn = cx.theme().warning;
            div()
                .px_3()
                .pb_2()
                .flex_shrink_0()
                .child(
                    div()
                        .w_full()
                        .px_2p5()
                        .py_1p5()
                        .rounded(cx.theme().radius)
                        .border_1()
                        .border_color(warn.opacity(0.45))
                        .bg(warn.opacity(0.10))
                        .flex()
                        .items_center()
                        .gap_2()
                        .text_size(px(11.5))
                        .child(svg_icon("icons/triangle-alert.svg").xsmall().text_color(warn))
                        .child(div().flex_1().min_w_0().truncate().child(format!(
                            "Plaintext credential in draft ({summary}). Move to session Auth or use a Secret variable."
                        )))
                        .child(
                            Button::new("sanitize-draft-secrets")
                                .xsmall()
                                .outline()
                                .label("Move to Auth / Strip")
                                .on_click(cx.listener(|view, _, window, cx| {
                                    view.sanitize_active_draft_credentials(window, cx);
                                })),
                        )
                        .child(
                            Button::new("open-draft-secret-vars")
                                .xsmall()
                                .ghost()
                                .label("Secret Variables")
                                .on_click(cx.listener(|view, _, window, cx| {
                                    view.open_variables_sheet(window, cx);
                                })),
                        ),
                )
        });

        div()
            .id("request-panel-root")
            .size_full()
            .flex()
            .flex_col()
            .bg(bg)
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|view, _, _, _| {
                    view.active_pane = crate::workspace::ActivePane::Request;
                }),
            )
            .child(tab_strip)
            .child(url_bar)
            .when_some(url_assist_bar, |el, bar| el.child(bar))
            .when_some(draft_secret_banner, |el, banner| el.child(banner))
            .child(section_tabs)
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .p_3()
                    .flex()
                    .flex_col()
                    .child(self.render_request_section(cx)),
            )
            .into_any_element()
    }

    fn render_request_section(&self, cx: &mut Context<Self>) -> AnyElement {
        let muted_fg = cx.theme().muted_foreground;
        let border = cx.theme().border;
        let mono = cx.theme().mono_font_family.clone();

        match self.section {
            0 => {
                let has_query = fastman_core::security::has_url_query(&self.url.read(cx).value());
                let has_path_params = !self.path_params.is_empty();
                let path_table = has_path_params.then(|| {
                    let row_border = cx.theme().table_row_border;
                    let head_bg = cx.theme().table_head;
                    let head_fg = cx.theme().table_head_foreground;
                    let rows = self.path_params.iter().map(|row| {
                        div()
                            .h(px(32.))
                            .flex()
                            .items_center()
                            .border_t_1()
                            .border_color(row_border)
                            .child(
                                div()
                                    .w(px(180.))
                                    .flex_shrink_0()
                                    .px_2p5()
                                    .font_family(mono.clone())
                                    .text_size(px(12.))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(cx.theme().foreground)
                                    .truncate()
                                    .child(row.key.clone()),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .px_1p5()
                                    .border_l_1()
                                    .border_color(row_border)
                                    .child(Input::new(&row.value).xsmall()),
                            )
                    });
                    div()
                        .flex()
                        .flex_col()
                        .gap_1p5()
                        .pt_2()
                        .child(
                            div()
                                .text_size(px(12.))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(muted_fg)
                                .child("Path Variables (matched from :param segments in URL)"),
                        )
                        .child(
                            div()
                                .w_full()
                                .rounded(cx.theme().radius)
                                .border_1()
                                .border_color(border)
                                .overflow_hidden()
                                .flex()
                                .flex_col()
                                .child(
                                    div()
                                        .h(px(26.))
                                        .flex()
                                        .items_center()
                                        .bg(head_bg)
                                        .text_color(head_fg)
                                        .text_size(px(11.))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .child(div().w(px(180.)).px_2p5().child("KEY"))
                                        .child(
                                            div()
                                                .flex_1()
                                                .px_2p5()
                                                .border_l_1()
                                                .border_color(row_border)
                                                .child("VALUE"),
                                        ),
                                )
                                .children(rows),
                        )
                });
                div()
                    .id("params-table-scroll")
                    .size_full()
                    .overflow_y_scroll()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .flex_shrink_0()
                            .child(
                                div()
                                    .text_size(px(12.))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(muted_fg)
                                    .child("Query Params (interpolates {{variables}})"),
                            )
                            .when(has_query, |el| {
                                el.child(
                                    Button::new("extract-url-params")
                                        .ghost()
                                        .xsmall()
                                        .icon(svg_icon("icons/sliders-horizontal.svg").xsmall())
                                        .label("Extract from URL")
                                        .on_click(cx.listener(|view, _, window, cx| {
                                            view.extract_url_query_params(window, cx);
                                        })),
                                )
                            }),
                    )
                    .child(render_kv_table(
                        "params",
                        &self.params_table,
                        cx,
                        |view, idx, cx| {
                            view.params_table.toggle_row(idx);
                            view.refresh_kv_counts(cx);
                            view.mark_dirty(cx);
                        },
                        |view, idx, window, cx| {
                            view.remove_kv_row(KvTableKind::Params, idx, window, cx);
                        },
                        |view, window, cx| {
                            view.add_kv_row(KvTableKind::Params, window, cx);
                        },
                    ))
                    .when_some(path_table, |el, table| el.child(table))
                    .into_any_element()
            }
            1 => {
                let current_auth = self.auth_kind;
                let view = cx.weak_entity();
                div()
                    .id("auth-scroll")
                    .size_full()
                    .overflow_y_scroll()
                    .flex()
                    .flex_col()
                    .gap_3()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_3()
                            .child(
                                div()
                                    .w(px(110.))
                                    .text_size(px(12.))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(muted_fg)
                                    .child("Auth Type"),
                            )
                            .child(
                                div().w(px(220.)).child(
                                    Button::new("auth-kind")
                                        .small()
                                        .outline()
                                        .w_full()
                                        .dropdown_caret(true)
                                        .icon(svg_icon("icons/key-round.svg").small())
                                        .label(current_auth.label())
                                        .dropdown_menu(move |mut menu, _, _| {
                                            for kind in AuthKind::ALL {
                                                let view = view.clone();
                                                menu = menu.item(
                                                    PopupMenuItem::new(kind.label())
                                                        .checked(current_auth == kind)
                                                        .on_click(move |_, _, cx| {
                                                            let _ = view.update(cx, |view, cx| {
                                                                view.auth_kind = kind;
                                                                view.mark_dirty(cx);
                                                            });
                                                        }),
                                                );
                                            }
                                            menu
                                        }),
                                ),
                            ),
                    )
                    .child(
                        div()
                            .max_w(px(540.))
                            .p_3()
                            .rounded(cx.theme().radius)
                            .border_1()
                            .border_color(border)
                            .bg(cx.theme().secondary.opacity(0.35))
                            .flex()
                            .flex_col()
                            .gap_2p5()
                            .child(match self.auth_kind {
                                AuthKind::Basic => div()
                                    .flex()
                                    .flex_col()
                                    .gap_2()
                                    .child(labeled_field(
                                        "Username",
                                        Input::new(&self.auth_user)
                                            .small()
                                            .font_family(mono.clone()),
                                        muted_fg,
                                    ))
                                    .child(labeled_field(
                                        "Password",
                                        Input::new(&self.auth_password)
                                            .small()
                                            .mask_toggle()
                                            .font_family(mono),
                                        muted_fg,
                                    ))
                                    .into_any_element(),
                                AuthKind::Bearer => labeled_field(
                                    "Bearer Token",
                                    Input::new(&self.auth_token)
                                        .small()
                                        .mask_toggle()
                                        .font_family(mono),
                                    muted_fg,
                                ),
                                AuthKind::ApiKeyHeader | AuthKind::ApiKeyQuery => div()
                                    .flex()
                                    .flex_col()
                                    .gap_2()
                                    .child(labeled_field(
                                        if self.auth_kind == AuthKind::ApiKeyHeader {
                                            "Header Name"
                                        } else {
                                            "Query Param"
                                        },
                                        Input::new(&self.api_key_name)
                                            .small()
                                            .font_family(mono.clone()),
                                        muted_fg,
                                    ))
                                    .child(labeled_field(
                                        "API Key Value",
                                        Input::new(&self.api_key_value)
                                            .small()
                                            .mask_toggle()
                                            .font_family(mono),
                                        muted_fg,
                                    ))
                                    .into_any_element(),
                                AuthKind::None => div()
                                    .text_size(px(12.5))
                                    .text_color(muted_fg)
                                    .child("No authentication headers or query credentials will be attached.")
                                    .into_any_element(),
                            }),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_1p5()
                            .text_size(px(11.5))
                            .text_color(muted_fg)
                            .child(
                                svg_icon("icons/shield-check.svg")
                                    .xsmall()
                                    .text_color(cx.theme().success),
                            )
                            .child("Session-only: Auth fields stay in memory and are excluded from saved project JSON. Use Secret Variables (OS keychain or Env ref) for reusable credentials."),
                    )
                    .into_any_element()
            }
            2 => {
                let view = cx.weak_entity();
                div()
                    .size_full()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .flex_shrink_0()
                            .child(
                                div()
                                    .text_size(px(12.))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(muted_fg)
                                    .child("Request Headers"),
                            )
                            .child(
                                Button::new("common-header-preset")
                                    .ghost()
                                    .xsmall()
                                    .dropdown_caret(true)
                                    .icon(svg_icon("icons/plus.svg").xsmall())
                                    .label("Common header")
                                    .dropdown_menu(move |mut menu, _, _| {
                                        for (key, val) in COMMON_HEADERS {
                                            let view = view.clone();
                                            menu = menu.item(
                                                PopupMenuItem::new(format!("{key}: {val}"))
                                                    .on_click(move |_, window, cx| {
                                                        let _ = view.update(cx, |view, cx| {
                                                            view.append_header_preset(
                                                                key, val, window, cx,
                                                            );
                                                        });
                                                    }),
                                            );
                                        }
                                        menu
                                    }),
                            ),
                    )
                    .child(
                        div()
                            .id("headers-table-scroll")
                            .flex_1()
                            .min_h_0()
                            .overflow_y_scroll()
                            .child(render_kv_table(
                                "headers",
                                &self.headers_table,
                                cx,
                                |view, idx, cx| {
                                    view.headers_table.toggle_row(idx);
                                    view.refresh_kv_counts(cx);
                                    view.mark_dirty(cx);
                                },
                                |view, idx, window, cx| {
                                    view.remove_kv_row(KvTableKind::Headers, idx, window, cx);
                                },
                                |view, window, cx| {
                                    view.add_kv_row(KvTableKind::Headers, window, cx);
                                },
                            )),
                    )
                    .into_any_element()
            }
            3 => {
                let json_valid = self.body_kind != BodyKind::Json || self.body_json_valid;

                let body_pills: Vec<AnyElement> = BodyKind::ALL
                    .into_iter()
                    .enumerate()
                    .map(|(i, kind)| {
                        let active = self.body_kind == kind;
                        let mut btn = Button::new(format!("body-kind-{i}"))
                            .xsmall()
                            .label(kind.label())
                            .on_click(cx.listener(move |view, _, window, cx| {
                                if kind == BodyKind::Upload && view.body_kind != kind
                                    && view.body_editor.read(cx).value().trim().is_empty()
                                {
                                    view.body_editor.update(cx, |editor, cx| {
                                        editor.set_value(r#"{"kind":"bytes","value":[]}"#, window, cx);
                                    });
                                }
                                view.body_kind = kind;
                                if kind == BodyKind::FormUrlEncoded {
                                    view.form_table.ensure_trailing_blank(
                                        window,
                                        cx,
                                        WorkspaceView::kv_change_handler(KvTableKind::Form),
                                    );
                                }
                                view.refresh_body_json_valid(cx);
                                view.mark_dirty(cx);
                            }));
                        btn = if active { btn.secondary() } else { btn.ghost() };
                        btn.into_any_element()
                    })
                    .collect();

                div()
                    .size_full()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .flex_shrink_0()
                            .child(
                                div()
                                    .p(px(2.))
                                    .rounded(cx.theme().radius)
                                    .bg(cx.theme().tab_bar_segmented)
                                    .flex()
                                    .items_center()
                                    .gap_0p5()
                                    .children(body_pills),
                            )
                            .when(self.body_kind == BodyKind::Json, |el| {
                                el.child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap_2()
                                        .child(
                                            div()
                                                .flex()
                                                .items_center()
                                                .gap_1()
                                                .text_size(px(11.5))
                                                .text_color(if json_valid {
                                                    cx.theme().success
                                                } else {
                                                    cx.theme().danger
                                                })
                                                .child(
                                                    svg_icon(if json_valid {
                                                        "icons/check.svg"
                                                    } else {
                                                        "icons/triangle-alert.svg"
                                                    })
                                                    .xsmall(),
                                                )
                                                .child(if json_valid {
                                                    "Valid JSON"
                                                } else {
                                                    "Invalid JSON"
                                                }),
                                        )
                                        .child(
                                            Button::new("format-body-json")
                                                .ghost()
                                                .xsmall()
                                                .icon(svg_icon("icons/braces.svg").xsmall())
                                                .label("Format")
                                                .on_click(cx.listener(|view, _, window, cx| {
                                                    view.format_body_json(window, cx);
                                                })),
                                        ),
                                )
                            }),
                    )
                    .child(match self.body_kind {
                        BodyKind::None => div()
                            .flex_1()
                            .min_h_0()
                            .flex()
                            .items_center()
                            .justify_center()
                            .rounded(cx.theme().radius)
                            .border_1()
                            .border_color(border)
                            .child(
                                Empty::new().header(
                                    EmptyHeader::new()
                                        .media(
                                            EmptyMedia::new()
                                                .with_variant(EmptyMediaVariant::Icon)
                                                .child(svg_icon("icons/braces.svg")),
                                        )
                                        .title(EmptyTitle::new().child("No request body"))
                                        .description(EmptyDescription::new().child(
                                            "Choose JSON, Text, or Form URL Encoded above to attach a payload.",
                                        )),
                                ),
                            )
                            .into_any_element(),
                        BodyKind::FormUrlEncoded => div()
                            .id("form-table-scroll")
                            .flex_1()
                            .min_h_0()
                            .overflow_y_scroll()
                            .child(render_kv_table(
                                "form",
                                &self.form_table,
                                cx,
                                |view, idx, cx| {
                                    view.form_table.toggle_row(idx);
                                    view.mark_dirty(cx);
                                },
                                |view, idx, window, cx| {
                                    view.remove_kv_row(KvTableKind::Form, idx, window, cx);
                                },
                                |view, window, cx| {
                                    view.add_kv_row(KvTableKind::Form, window, cx);
                                },
                            ))
                            .into_any_element(),
                        BodyKind::Upload => div()
                            .flex_1()
                            .min_h(px(120.))
                            .flex()
                            .flex_col()
                            .gap_1p5()
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(cx.theme().muted_foreground)
                                    .child("Edit the body JSON: kind bytes, file, or multipart, with a value. File uploads require FASTMAN_UPLOAD_DIR and FASTMAN_UPLOAD_ORIGIN."),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_h_0()
                                    .child(Editor::new(&self.body_editor).small().h(relative(1.))),
                            )
                            .into_any_element(),
                        BodyKind::Json | BodyKind::Text => div()
                            .flex_1()
                            .min_h(px(120.))
                            .child(Editor::new(&self.body_editor).small().h(relative(1.)))
                            .into_any_element(),
                    })
                    .into_any_element()
            }
            4 => div()
                .max_w(px(620.))
                .child(
                    Alert::info(
                        "scripts-planned",
                        format!(
                            "Pre-request and post-response scripts are intentionally inert in v{} so imported collections never run untrusted code automatically.",
                            env!("CARGO_PKG_VERSION")
                        ),
                    )
                    .title("Scripts & Assertions (Planned Sandbox)"),
                )
                .into_any_element(),
            _ => div()
                .id("settings-scroll")
                .size_full()
                .overflow_y_scroll()
                .child(
                    div()
                        .max_w(px(540.))
                        .p_3()
                        .rounded(cx.theme().radius)
                        .border_1()
                        .border_color(border)
                        .bg(cx.theme().secondary.opacity(0.35))
                        .flex()
                        .flex_col()
                        .gap_3()
                        .child(labeled_field(
                            "Timeout (ms)",
                            Input::new(&self.timeout).small().font_family(mono),
                            muted_fg,
                        ))
                        .child(
                            div()
                                .text_size(px(11.5))
                                .text_color(muted_fg)
                                .pl(px(118.))
                                .child("Clamped between 100 ms and 300,000 ms (5 minutes)."),
                        )
                        .child(div().h(px(1.)).bg(border))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_between()
                                .gap_3()
                                .text_size(px(12.))
                                .child(
                                    div()
                                        .flex()
                                        .flex_col()
                                        .gap_0p5()
                                        .child(
                                            div()
                                                .font_weight(FontWeight::MEDIUM)
                                                .child("TLS Certificate Verification"),
                                        )
                                        .child(
                                            div()
                                                .text_size(px(11.))
                                                .text_color(muted_fg)
                                                .child(if self.verify_tls {
                                                    "Verify server TLS certificates (recommended)."
                                                } else {
                                                    "Disabled for this request — dev/local self-signed certs only."
                                                }),
                                        ),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap_2p5()
                                        .flex_shrink_0()
                                        .child(if self.verify_tls {
                                            div()
                                                .flex()
                                                .items_center()
                                                .gap_1()
                                                .text_color(cx.theme().success)
                                                .child(svg_icon("icons/shield-check.svg").xsmall())
                                                .child("Enabled")
                                        } else {
                                            div()
                                                .flex()
                                                .items_center()
                                                .gap_1()
                                                .text_color(cx.theme().warning)
                                                .child(svg_icon("icons/triangle-alert.svg").xsmall())
                                                .child("Disabled")
                                        })
                                        .child(
                                            Switch::new("request-verify-tls")
                                                .checked(self.verify_tls)
                                                .on_click(cx.listener(|view, _, _, cx| {
                                                    view.toggle_verify_tls(cx);
                                                })),
                                        ),
                                ),
                        )
                        .when(!self.verify_tls, |el| {
                            el.child(
                                Alert::warning(
                                    "tls-disabled-warning",
                                    "TLS certificate verification is disabled for this request. Use only for local development or self-signed certificates—never against production endpoints or untrusted networks.",
                                )
                                .title("Insecure TLS (Dev Only)"),
                            )
                        })
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_between()
                                .text_size(px(12.))
                                .child(div().text_color(muted_fg).child("Redirect Policy"))
                                .child(
                                    div()
                                        .font_weight(FontWeight::MEDIUM)
                                        .child("Up to 10 same-origin hops"),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_between()
                                .text_size(px(12.))
                                .child(
                                    div()
                                        .text_color(muted_fg)
                                        .child("Cross-Origin & HTTPS Downgrade"),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap_1()
                                        .text_color(cx.theme().success)
                                        .child(svg_icon("icons/shield-check.svg").xsmall())
                                        .child("Blocked"),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_between()
                                .gap_3()
                                .text_size(px(12.))
                                .child(div().text_color(muted_fg).child("Environment Proxy"))
                                .child(
                                    div()
                                        .truncate()
                                        .font_family(cx.theme().mono_font_family.clone())
                                        .text_size(px(11.5))
                                        .child(
                                            fastman_core::http::configured_env_proxy_summary()
                                                .unwrap_or_else(|| {
                                                    "None in env (OS proxy may apply)".to_owned()
                                                }),
                                        ),
                                ),
                        ),
                )
                .into_any_element(),
        }
    }
}

fn format_missing_vars_summary(
    missing: &[String],
    unresolved_secrets: &[(String, String)],
    unclosed: bool,
) -> String {
    let mut parts = Vec::new();
    if !unresolved_secrets.is_empty() {
        let shown: Vec<String> = unresolved_secrets
            .iter()
            .take(2)
            .map(|(name, reason)| format!("{{{{{name}}}}} ({reason})"))
            .collect();
        let extra = unresolved_secrets.len().saturating_sub(2);
        let list = if extra > 0 {
            format!("{} (+{extra} more)", shown.join(", "))
        } else {
            shown.join(", ")
        };
        parts.push(format!("Unresolved secret: {list}"));
    }
    let plain_missing: Vec<&String> = missing
        .iter()
        .filter(|name| !unresolved_secrets.iter().any(|(s, _)| s == *name))
        .collect();
    if !plain_missing.is_empty() {
        let shown: Vec<String> = plain_missing
            .iter()
            .take(3)
            .map(|name| format!("{{{{{name}}}}}"))
            .collect();
        let extra = plain_missing.len().saturating_sub(3);
        let list = if extra > 0 {
            format!("{} (+{extra} more)", shown.join(", "))
        } else {
            shown.join(", ")
        };
        parts.push(format!("Unresolved: {list}"));
    }
    if unclosed {
        parts.push("Unclosed {{variable}}".to_owned());
    }
    parts.join(" · ")
}

fn labeled_field(label: &'static str, control: impl IntoElement, label_color: Hsla) -> AnyElement {
    div()
        .flex()
        .items_center()
        .gap_3()
        .child(
            div()
                .w(px(106.))
                .flex_shrink_0()
                .text_size(px(12.))
                .font_weight(FontWeight::MEDIUM)
                .text_color(label_color)
                .child(label),
        )
        .child(div().flex_1().min_w_0().child(control))
        .into_any_element()
}

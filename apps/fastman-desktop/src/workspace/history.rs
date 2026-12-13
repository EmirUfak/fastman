use super::*;
use crate::theme::method_badge;
use fastman_core::{
    ChainFailure, ChainStepReport, RequestChain,
    storage::history::{
        HistoryMethod, HistorySnapshot, HistoryStep, HistoryStore, HistoryTicket, canonical_id,
    },
};
use gpui_kit::component::Disableable as _;

pub(crate) struct HistoryDispatch {
    store: HistoryStore,
    worker: PersistenceWorker,
    ticket: OneshotReceiver<anyhow::Result<Option<HistoryTicket>>>,
    pub(crate) project_stamp: Option<u64>,
}

pub(crate) struct HistoryWriter {
    store: HistoryStore,
    worker: PersistenceWorker,
    ticket: HistoryTicket,
}

impl HistoryDispatch {
    pub(crate) async fn ready(self) -> Option<HistoryWriter> {
        match self.ticket.await {
            Ok(Some(ticket)) => Some(HistoryWriter {
                ticket,
                store: self.store,
                worker: self.worker,
            }),
            Ok(None) => None,
            Err(_) => {
                eprintln!("Could not open workspace request history");
                None
            }
        }
    }
}

impl HistoryWriter {
    pub(crate) fn append(&self, rows: Vec<HistoryRecord>) {
        self.worker
            .append_history(self.store.clone(), self.ticket, rows);
    }
}

pub(super) fn complete_http(row: &mut HistoryRecord, status: u16, bytes: usize) {
    row.outcome = HistoryOutcome::Completed;
    row.status = Some(status);
    row.decoded_bytes = Some(bytes);
}

pub(super) fn fail_http(row: &mut HistoryRecord, error: &HttpError) {
    row.outcome = HistoryOutcome::Failed;
    match error {
        HttpError::Transport(error) if error.is_timeout() => row.outcome = HistoryOutcome::TimedOut,
        HttpError::DownloadTimeout => row.outcome = HistoryOutcome::TimedOut,
        HttpError::DownloadStatus(status) => row.status = Some(*status),
        _ => {}
    }
}

pub(crate) fn chain_record(
    project: &Project,
    chain: &RequestChain,
    report: &ChainStepReport,
    project_stamp: Option<u64>,
) -> Option<HistoryRecord> {
    if !report.attempted {
        return None;
    }
    let step = chain.steps.get(report.definition_index)?;
    let request = project.find_request(&step.request_id)?;
    let mut row =
        HistoryRecord::for_request(&project.id, &request.id, &request.method, report.elapsed)?;
    row.project_stamp = project_stamp;
    row.step = Some(HistoryStep {
        chain_id: canonical_id(&chain.id)?,
        step_id: canonical_id(&report.step_id)?,
        definition_index: report.definition_index,
        completion_index: report.completion_index,
        finalizer: report.finalizer,
    });
    row.outcome = match report.failure {
        None => HistoryOutcome::Completed,
        Some(ChainFailure::Cancelled) => HistoryOutcome::Cancelled,
        Some(ChainFailure::RequestTimeout | ChainFailure::RunTimeout) => HistoryOutcome::TimedOut,
        Some(_) => HistoryOutcome::Failed,
    };
    if let Some(response) = &report.response {
        row.status = Some(response.status);
        row.decoded_bytes = Some(response.decoded_bytes_observed);
    }
    Some(row)
}

impl WorkspaceView {
    pub(crate) fn history_dispatch(&self) -> HistoryDispatch {
        let store = self.store.history();
        let begin = store.clone();
        HistoryDispatch {
            store,
            worker: self.persistence.clone(),
            ticket: self.persistence.submit_io(move || begin.begin()),
            project_stamp: (!self.dirty && !self.editor_dirty)
                .then(|| self.store.known_project_stamp(&self.current().id))
                .flatten(),
        }
    }
}

const PAGE_SIZE: usize = 24;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Filter {
    Workspace,
    Project,
    Request,
    Chain { project: [u8; 16], chain: [u8; 16] },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum StatusTone {
    Muted,
    Warning,
    Danger,
}

struct LabeledHistoryRow {
    index: usize,
    record: HistoryRecord,
    name: String,
    detail: Option<&'static str>,
}

fn format_method(method: HistoryMethod) -> &'static str {
    match method {
        HistoryMethod::Get => "GET",
        HistoryMethod::Head => "HEAD",
        HistoryMethod::Post => "POST",
        HistoryMethod::Put => "PUT",
        HistoryMethod::Patch => "PATCH",
        HistoryMethod::Delete => "DELETE",
        HistoryMethod::Options => "OPTIONS",
        HistoryMethod::Trace => "TRACE",
        HistoryMethod::Connect => "CONNECT",
        HistoryMethod::Other => "Other",
    }
}

fn format_relative_age(timestamp_ms: u64, now_secs: u64) -> String {
    let age_secs = now_secs.saturating_sub(timestamp_ms / 1_000);
    match age_secs {
        0..60 => "Just now".to_owned(),
        60..3_600 => format!("{} min ago", age_secs / 60),
        3_600..86_400 => format!("{} h ago", age_secs / 3_600),
        _ => format!("{} d ago", age_secs / 86_400),
    }
}

fn outcome_label(outcome: HistoryOutcome) -> &'static str {
    match outcome {
        HistoryOutcome::Completed => "Completed",
        HistoryOutcome::Failed => "Failed",
        HistoryOutcome::TimedOut => "Timed out",
        HistoryOutcome::Cancelled => "Cancelled",
    }
}

struct HistoryView {
    workspace: WeakEntity<WorkspaceView>,
    worker: PersistenceWorker,
    store: HistoryStore,
    project_id: String,
    request_id: Option<String>,
    filter: Filter,
    page: usize,
    matching_rows: Vec<usize>,
    snapshot: Option<HistorySnapshot>,
    busy: bool,
    error: bool,
    confirm_clear: bool,
    _workspace_sub: Option<Subscription>,
}

impl HistoryView {
    fn new(
        workspace_view: &WorkspaceView,
        workspace_entity: &Entity<WorkspaceView>,
        cx: &mut Context<Self>,
    ) -> Self {
        let store = workspace_view.store.history();
        let worker = workspace_view.persistence.clone();
        let project_id = workspace_view.current().id.clone();
        let request_id = workspace_view.selected_id.clone();
        let sub = cx.observe(workspace_entity, |view: &mut Self, workspace, cx| {
            let live = workspace.read(cx);
            if live.store.history() == view.store {
                let next_project = live.current().id.clone();
                let next_request = live.selected_id.clone();
                if view.project_id != next_project || view.request_id != next_request {
                    view.project_id = next_project;
                    view.request_id = next_request;
                    if view.filter == Filter::Request && view.request_id.is_none() {
                        view.filter = Filter::Project;
                    }
                    view.recompute_matching_rows();
                }
            } else {
                view.confirm_clear = false;
            }
            cx.notify();
        });
        let mut view = Self {
            workspace: workspace_entity.downgrade(),
            worker,
            store,
            project_id,
            request_id,
            filter: Filter::Workspace,
            page: 0,
            matching_rows: Vec::new(),
            snapshot: None,
            busy: false,
            error: false,
            confirm_clear: false,
            _workspace_sub: Some(sub),
        };
        view.load(None, cx);
        view
    }

    fn load(
        &mut self,
        change: Option<fn(&HistoryStore) -> anyhow::Result<()>>,
        cx: &mut Context<Self>,
    ) {
        self.busy = true;
        self.confirm_clear = false;
        self.error = false;
        let store = self.store.clone();
        let rx = self.worker.submit_io(move || {
            if let Some(change) = change {
                change(&store)?;
            }
            store.snapshot()
        });
        cx.spawn(async move |this, cx| {
            let result = rx.await;
            _ = this.update(cx, |view, cx| {
                view.busy = false;
                match result {
                    Ok(snapshot) => {
                        view.error = false;
                        view.snapshot = Some(snapshot);
                        view.recompute_matching_rows();
                    }
                    Err(_) => {
                        view.error = true;
                    }
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn set_filter(&mut self, filter: Filter) {
        self.filter = filter;
        self.page = 0;
        self.confirm_clear = false;
        self.recompute_matching_rows();
    }

    fn recompute_matching_rows(&mut self) {
        self.matching_rows.clear();
        if let Some(snapshot) = &self.snapshot {
            let project = canonical_id(&self.project_id);
            let request = self.request_id.as_deref().and_then(canonical_id);
            self.matching_rows
                .extend(
                    snapshot
                        .records
                        .iter()
                        .enumerate()
                        .filter_map(|(index, row)| {
                            let matches = match self.filter {
                                Filter::Workspace => true,
                                Filter::Project => project == Some(row.project_id),
                                Filter::Request => {
                                    project == Some(row.project_id)
                                        && request == Some(row.request_id)
                                }
                                Filter::Chain { project, chain } => {
                                    row.project_id.as_bytes() == &project
                                        && row
                                            .step
                                            .is_some_and(|step| step.chain_id.as_bytes() == &chain)
                                }
                            };
                            matches.then_some(index)
                        }),
                );
        }
        let max_page = self.total_pages().saturating_sub(1);
        if self.page > max_page {
            self.page = max_page;
        }
    }

    fn total_pages(&self) -> usize {
        self.matching_rows.len().div_ceil(PAGE_SIZE).max(1)
    }

    fn page_rows(&self) -> impl Iterator<Item = HistoryRecord> + '_ {
        self.snapshot.iter().flat_map(|snapshot| {
            self.matching_rows
                .iter()
                .skip(self.page * PAGE_SIZE)
                .take(PAGE_SIZE)
                .map(|&index| snapshot.records[index])
        })
    }

    fn status_message(
        &self,
        workspace_changed: bool,
        has_rows: bool,
    ) -> (&'static str, StatusTone) {
        let enabled = self.snapshot.as_ref().map(|snapshot| snapshot.enabled);
        let recovered = self
            .snapshot
            .as_ref()
            .is_some_and(|snapshot| snapshot.recovered);
        if workspace_changed {
            (
                "Workspace changed — close and reopen History.",
                StatusTone::Warning,
            )
        } else if self.busy {
            ("Loading history…", StatusTone::Muted)
        } else if self.error {
            (
                "Could not read or update workspace history.",
                StatusTone::Danger,
            )
        } else if self.confirm_clear {
            ("Clear all history for this workspace?", StatusTone::Warning)
        } else if recovered {
            (
                "History was reset and recording turned off because the history file was unreadable.",
                StatusTone::Warning,
            )
        } else if enabled == Some(false) {
            (
                "Recording off. Existing history remains until cleared or expired.",
                StatusTone::Muted,
            )
        } else if !has_rows {
            ("No matching requests.", StatusTone::Muted)
        } else {
            (
                "Metadata only · keeps up to 1,000 attempts, 30 days, or 256 KiB",
                StatusTone::Muted,
            )
        }
    }

    fn render_filter_bar(&self, workspace_changed: bool, cx: &mut Context<Self>) -> Div {
        let muted = cx.theme().muted_foreground;
        div()
            .flex()
            .gap_2()
            .items_center()
            .children(
                [
                    ("history-filter-workspace", Filter::Workspace, "Workspace"),
                    ("history-filter-project", Filter::Project, "Current project"),
                    ("history-filter-request", Filter::Request, "Current request"),
                ]
                .map(|(id, filter, label)| {
                    let button = Button::new(id)
                        .small()
                        .label(label)
                        .disabled(
                            workspace_changed
                                || (filter == Filter::Request && self.request_id.is_none()),
                        )
                        .on_click(cx.listener(move |view, _, _, cx| {
                            view.set_filter(filter);
                            cx.notify();
                        }));
                    if self.filter == filter {
                        button.primary()
                    } else {
                        button.ghost()
                    }
                }),
            )
            .when(matches!(self.filter, Filter::Chain { .. }), |bar| {
                bar.child(
                    div()
                        .flex()
                        .items_center()
                        .gap_1()
                        .text_sm()
                        .text_color(muted)
                        .child("Filtered by chain")
                        .child(
                            Button::new("history-filter-chain-clear")
                                .xsmall()
                                .ghost()
                                .label("Clear")
                                .disabled(workspace_changed)
                                .on_click(cx.listener(|view, _, _, cx| {
                                    view.set_filter(Filter::Workspace);
                                    cx.notify();
                                })),
                        ),
                )
            })
    }

    fn render_row(
        &self,
        item: LabeledHistoryRow,
        workspace_changed: bool,
        now_secs: u64,
        cx: &mut Context<Self>,
    ) -> Div {
        let LabeledHistoryRow {
            index,
            record: row,
            name,
            detail,
        } = item;
        let muted = cx.theme().muted_foreground;
        let warning = cx.theme().warning;
        let danger = cx.theme().danger;
        let border = cx.theme().border;
        let detail_color = match detail {
            Some("Project deleted" | "Request deleted") => danger,
            Some(_) => warning,
            None => muted,
        };
        let scope = self.store.clone();
        let workspace = self.workspace.clone();
        let summary = format!(
            "{}{} · {} ms{}",
            outcome_label(row.outcome),
            row.status
                .map(|status| format!(" · HTTP {status}"))
                .unwrap_or_default(),
            row.elapsed_ms,
            row.decoded_bytes
                .map(|bytes| format!(" · {bytes} B"))
                .unwrap_or_default(),
        );
        let when = format_relative_age(row.timestamp_ms, now_secs);

        div()
            .flex()
            .items_center()
            .gap_2()
            .py_2()
            .border_b_1()
            .border_color(border)
            .child(method_badge(format_method(row.method), Some(px(54.)), cx))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .overflow_hidden()
                    .child(div().truncate().child(name))
                    .child(
                        div()
                            .text_sm()
                            .text_color(muted)
                            .child(format!("{when} · {summary}")),
                    )
                    .when_some(detail, |line, detail| {
                        line.child(div().text_sm().text_color(detail_color).child(detail))
                    }),
            )
            .when_some(row.step, |line, step| {
                let label = format!(
                    "{} {}",
                    if step.finalizer { "Finalizer" } else { "Step" },
                    step.definition_index.saturating_add(1)
                );
                line.child(
                    Button::new(("history-chain", index))
                        .small()
                        .ghost()
                        .label(label)
                        .tooltip("Filter by this chain")
                        .disabled(workspace_changed)
                        .on_click(cx.listener(move |view, _, _, cx| {
                            view.set_filter(Filter::Chain {
                                project: *row.project_id.as_bytes(),
                                chain: *step.chain_id.as_bytes(),
                            });
                            cx.notify();
                        })),
                )
            })
            .child(
                Button::new(("history-replay", index))
                    .small()
                    .outline()
                    .label("Replay")
                    .disabled(
                        workspace_changed
                            || matches!(detail, Some("Project deleted" | "Request deleted")),
                    )
                    .on_click(move |_, window, cx| {
                        let _ = workspace.update(cx, |view, cx| {
                            view.confirm_history_replay(scope.clone(), row, window, cx)
                        });
                    }),
            )
    }

    fn render_footer(&self, workspace_changed: bool, cx: &mut Context<Self>) -> Div {
        let muted = cx.theme().muted_foreground;
        let more = (self.page + 1) * PAGE_SIZE < self.matching_rows.len();
        let enabled = self.snapshot.as_ref().map(|snapshot| snapshot.enabled);
        let page_info = if self.matching_rows.is_empty() {
            "0 items".to_owned()
        } else {
            format!(
                "Page {} / {} ({})",
                self.page + 1,
                self.total_pages(),
                self.matching_rows.len()
            )
        };
        let clear_button = if self.confirm_clear {
            Button::new("history-clear")
                .small()
                .danger()
                .label("Confirm clear")
        } else {
            Button::new("history-clear")
                .small()
                .outline()
                .label("Clear history")
        };

        div()
            .flex()
            .gap_2()
            .items_center()
            .child(
                Button::new("history-prev")
                    .small()
                    .label("Previous")
                    .disabled(workspace_changed || self.page == 0)
                    .on_click(cx.listener(|view, _, _, cx| {
                        view.page = view.page.saturating_sub(1);
                        view.confirm_clear = false;
                        cx.notify();
                    })),
            )
            .child(div().text_sm().text_color(muted).child(page_info))
            .child(
                Button::new("history-next")
                    .small()
                    .label("Next")
                    .disabled(workspace_changed || !more)
                    .on_click(cx.listener(|view, _, _, cx| {
                        view.page += 1;
                        view.confirm_clear = false;
                        cx.notify();
                    })),
            )
            .child(div().flex_1())
            .child(
                Button::new("history-refresh")
                    .small()
                    .ghost()
                    .label("Refresh")
                    .disabled(workspace_changed || self.busy)
                    .on_click(cx.listener(|view, _, _, cx| view.load(None, cx))),
            )
            .when_some(enabled, |bar, enabled| {
                bar.child(
                    Button::new("history-enabled")
                        .small()
                        .outline()
                        .label(if enabled { "Disable" } else { "Enable" })
                        .disabled(workspace_changed || self.busy)
                        .on_click(cx.listener(move |view, _, _, cx| {
                            let change: fn(&HistoryStore) -> anyhow::Result<()> = if enabled {
                                |store| store.set_enabled(false)
                            } else {
                                |store| store.set_enabled(true)
                            };
                            view.load(Some(change), cx);
                        })),
                )
            })
            .when(self.confirm_clear && !workspace_changed, |bar| {
                bar.child(
                    Button::new("history-clear-cancel")
                        .small()
                        .ghost()
                        .label("Cancel")
                        .disabled(self.busy)
                        .on_click(cx.listener(|view, _, _, cx| {
                            view.confirm_clear = false;
                            cx.notify();
                        })),
                )
            })
            .child(
                clear_button
                    .disabled(workspace_changed || self.busy || enabled.is_none())
                    .on_click(cx.listener(|view, _, _, cx| {
                        if view.confirm_clear {
                            view.load(Some(HistoryStore::clear), cx);
                        } else {
                            view.confirm_clear = true;
                            cx.notify();
                        }
                    })),
            )
    }
}

impl Render for HistoryView {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let workspace = self.workspace.upgrade();
        let (workspace_changed, labeled_rows) = {
            let view = workspace
                .as_ref()
                .map(|entity| entity.read(cx))
                .filter(|view| view.store.history() == self.store);
            let labeled: Vec<_> = self
                .page_rows()
                .enumerate()
                .map(|(index, record)| {
                    let (name, detail) = view.map_or_else(
                        || ("Workspace changed".to_owned(), Some("Replay unavailable")),
                        |view| view.history_label(&record),
                    );
                    LabeledHistoryRow {
                        index,
                        record,
                        name,
                        detail,
                    }
                })
                .collect();
            (view.is_none(), labeled)
        };
        let now_secs = std::time::UNIX_EPOCH
            .elapsed()
            .unwrap_or_default()
            .as_secs();
        let rows: Vec<_> = labeled_rows
            .into_iter()
            .map(|item| self.render_row(item, workspace_changed, now_secs, cx))
            .collect();
        let (status, tone) = self.status_message(workspace_changed, !rows.is_empty());
        let status_color = match tone {
            StatusTone::Muted => cx.theme().muted_foreground,
            StatusTone::Warning => cx.theme().warning,
            StatusTone::Danger => cx.theme().danger,
        };

        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(self.render_filter_bar(workspace_changed, cx))
            .child(div().text_sm().text_color(status_color).child(status))
            .child(
                div()
                    .id(("history-rows", self.page))
                    .h(px(360.))
                    .overflow_y_scroll()
                    .children(rows),
            )
            .child(self.render_footer(workspace_changed, cx))
    }
}

impl WorkspaceView {
    pub(crate) fn open_history(&self, window: &mut Window, cx: &mut Context<Self>) {
        let workspace_entity = cx.entity();
        let history = cx.new(|cx| HistoryView::new(self, &workspace_entity, cx));
        window.open_dialog(cx, move |dialog, _, _| {
            dialog
                .w(px(720.))
                .title("Request history")
                .child(history.clone())
        });
    }

    pub(super) fn history_label(&self, row: &HistoryRecord) -> (String, Option<&'static str>) {
        let Some(project) = self
            .projects
            .iter()
            .find(|project| canonical_id(&project.id) == Some(row.project_id))
        else {
            return (row.project_id.to_string(), Some("Project deleted"));
        };
        let Some(request) = project.find_request(&row.request_id.to_string()) else {
            return (project.name.clone(), Some("Request deleted"));
        };
        let current_stamp = self.store.known_project_stamp(&project.id);
        let dirty = project.id == self.current().id && (self.dirty || self.editor_dirty);
        let changed = dirty || current_stamp.is_none() || row.project_stamp != current_stamp;
        let detail = changed.then_some("Definition may have changed");
        (format!("{} / {}", project.name, request.name), detail)
    }

    fn confirm_history_replay(
        &mut self,
        scope: HistoryStore,
        row: HistoryRecord,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if scope != self.store.history() || self.chain_blocks_navigation(window, cx) {
            return;
        }
        let (name, detail) = self.history_label(&row);
        if matches!(detail, Some("Project deleted" | "Request deleted")) {
            let msg = detail.unwrap_or_default();
            self.set_status(msg, true, cx);
            Self::push_window_notification(Some(window), Notification::warning(msg), cx);
            return;
        }
        let Some(target_project) = self
            .projects
            .iter()
            .find(|project| canonical_id(&project.id) == Some(row.project_id))
        else {
            return;
        };
        let env_label = target_project
            .active_env()
            .map_or_else(|| "Base only".to_owned(), |env| env.name.clone());
        let confirmed_env = target_project.active_environment.clone();
        let confirmed_revision = self.current_edit_rev(&target_project.id);
        let workspace = cx.weak_entity();
        window.close_dialog(cx);
        window.open_dialog(cx, move |dialog, _, _| {
            let workspace = workspace.clone();
            let scope = scope.clone();
            let confirmed_env = confirmed_env.clone();
            dialog
                .title("Replay request?")
                .button_props(
                    DialogButtonProps::default()
                        .ok_text("Send current request")
                        .show_cancel(true),
                )
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_1()
                        .child(name.clone())
                        .child(div().text_sm().child(format!("Environment: {env_label}")))
                        .when_some(detail, |body, detail| {
                            body.child(div().text_sm().child(detail))
                        })
                        .child(div().text_sm().child(
                            "Uses the current definition, environment, and credentials. Chain captures and cookies are not replayed.",
                        )),
                )
                .on_ok(move |_, window, cx| {
                    let scope = scope.clone();
                    let confirmed_env = confirmed_env.clone();
                    let _ = workspace.update(cx, |view, cx| {
                        view.replay_history_with_confirmation(
                            scope,
                            row,
                            Some(confirmed_revision),
                            Some(confirmed_env),
                            window,
                            cx,
                        );
                    });
                    true
                })
        });
    }

    #[cfg(test)]
    pub(super) fn replay_history(
        &mut self,
        scope: HistoryStore,
        row: HistoryRecord,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.replay_history_with_confirmation(scope, row, None, None, window, cx);
    }

    fn replay_history_with_confirmation(
        &mut self,
        scope: HistoryStore,
        row: HistoryRecord,
        confirmed_revision: Option<u64>,
        confirmed_env: Option<Option<String>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if scope != self.store.history() || self.chain_blocks_navigation(window, cx) {
            return;
        }
        let project_id = row.project_id.to_string();
        if let Some(target_project) = self
            .projects
            .iter()
            .find(|project| canonical_id(&project.id) == Some(row.project_id))
            && (confirmed_revision.is_some_and(|rev| self.current_edit_rev(&project_id) != rev)
                || confirmed_env
                    .as_ref()
                    .is_some_and(|env| target_project.active_environment != *env))
        {
            let msg = "Request edited after replay confirmation";
            self.set_status(msg, true, cx);
            Self::push_window_notification(Some(window), Notification::warning(msg), cx);
            return;
        }
        self.flush_current_project_then(
            "Cannot replay",
            Some(window),
            cx,
            move |view, window, cx| {
                let Some(window) = window else { return };
                if scope != view.store.history() || view.chain_blocks_navigation(window, cx) {
                    return;
                }
                let request_id = row.request_id.to_string();
                let store = view.store.clone();
                let expected_revision =
                    confirmed_revision.unwrap_or_else(|| view.current_edit_rev(&project_id));
                let generation = view.run_generation;
                let transition = view.transition_generation;
                let rx = view
                    .persistence
                    .submit_io(move || store.verify_project_snapshot(&project_id));
                view.spawn_io_callback(rx, cx, move |view, verified, window, cx| {
                    let Some(window) = window else { return };
                    if scope != view.store.history()
                        || view.run_generation != generation
                        || view.chain_blocks_navigation(window, cx)
                    {
                        return;
                    }
                    let Some(index) = view
                        .projects
                        .iter()
                        .position(|project| canonical_id(&project.id) == Some(row.project_id))
                    else {
                        let msg = "Cannot replay: project deleted";
                        view.set_status(msg, true, cx);
                        Self::push_window_notification(
                            Some(window),
                            Notification::warning(msg),
                            cx,
                        );
                        return;
                    };
                    if view.projects[index].find_request(&request_id).is_none() {
                        let msg = "Cannot replay: request deleted";
                        view.set_status(msg, true, cx);
                        Self::push_window_notification(
                            Some(window),
                            Notification::warning(msg),
                            cx,
                        );
                        return;
                    }
                    if view.dirty
                        || view.editor_dirty
                        || view.current_edit_rev(&view.projects[index].id) != expected_revision
                        || confirmed_env
                            .as_ref()
                            .is_some_and(|env| view.projects[index].active_environment != *env)
                    {
                        let msg = "Request edited after replay confirmation";
                        view.set_status(msg, true, cx);
                        Self::push_window_notification(
                            Some(window),
                            Notification::warning(msg),
                            cx,
                        );
                        return;
                    }
                    if view.transition_generation != transition {
                        return;
                    }
                    if let Err(error) = verified {
                        let msg = format!("Cannot replay: {error}");
                        view.set_status(msg.clone(), true, cx);
                        Self::push_window_notification(
                            Some(window),
                            Notification::warning(msg),
                            cx,
                        );
                        return;
                    }
                    view.chain_mode = false;
                    if index != view.active_project {
                        view.activate_project(index, Some(request_id), Some(window), cx);
                    } else {
                        view.refresh_resolved_variables();
                        view.activate_request_tab(Some(request_id), Some(window), cx);
                    }
                    view.send(Some(window), cx);
                });
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Filter, HistoryView, PAGE_SIZE, StatusTone, chain_record, complete_http, fail_http,
        format_method, format_relative_age,
    };
    use crate::workspace::{
        WorkspaceView,
        tests::{drain_persistence, run_view_test},
    };
    use fastman_core::{
        ApiRequest, Auth, ChainFailure, ChainStep, ChainStepOutcome, ChainStepReport, Environment,
        HttpError, Project, ProjectStore, RequestChain, SecretRef,
        secrets::{MemorySecretStore, SecretStore as _},
        storage::history::{
            HistoryMethod, HistoryOutcome, HistoryRecord, HistoryStep, canonical_id,
        },
    };
    use gpui_kit::{AppContext, TestAppContext};
    use std::{
        io::{Read as _, Write as _},
        net::TcpListener,
        sync::Arc,
        time::{Duration, Instant},
    };

    fn sample_row(project_id: &str, request_id: &str, chain_id: Option<&str>) -> HistoryRecord {
        let mut row =
            HistoryRecord::for_request(project_id, request_id, "GET", Duration::from_millis(12))
                .unwrap();
        row.outcome = HistoryOutcome::Completed;
        row.status = Some(200);
        if let Some(chain_id) = chain_id {
            row.step = Some(HistoryStep {
                chain_id: canonical_id(chain_id).unwrap(),
                step_id: canonical_id(&ChainStep::new(request_id).id).unwrap(),
                definition_index: 0,
                completion_index: 0,
                finalizer: false,
            });
        }
        row
    }

    #[test]
    fn formatting_fail_http_and_chain_record_map_outcomes_and_filter_invalid_ids() {
        assert_eq!(format_method(HistoryMethod::Get), "GET");
        assert_eq!(format_method(HistoryMethod::Patch), "PATCH");
        assert_eq!(format_method(HistoryMethod::Other), "Other");

        assert_eq!(format_relative_age(1_000_000, 1_000), "Just now");
        assert_eq!(format_relative_age(1_000_000, 1_120), "2 min ago");
        assert_eq!(format_relative_age(1_000_000, 8_200), "2 h ago");
        assert_eq!(format_relative_age(1_000_000, 173_800), "2 d ago");

        let mut project = Project::new("Core");
        let req = ApiRequest::new("POST", "Create", "http://127.0.0.1:1/items");
        let req_id = req.id.clone();
        project.collections[0].requests.push(req);
        let mut chain = RequestChain::new("Flow");
        let step = ChainStep::new(&req_id);
        let step_id = step.id.clone();
        chain.steps.push(step);

        // fail_http explicitly sets Failed/TimedOut/DownloadStatus.
        let mut row =
            HistoryRecord::for_request(&project.id, &req_id, "POST", Duration::ZERO).unwrap();
        complete_http(&mut row, 200, 10);
        fail_http(&mut row, &HttpError::DownloadTimeout);
        assert_eq!(row.outcome, HistoryOutcome::TimedOut);
        fail_http(&mut row, &HttpError::DownloadStatus(503));
        assert_eq!(row.outcome, HistoryOutcome::Failed);
        assert_eq!(row.status, Some(503));

        // Non-attempted chain step is omitted.
        let mut report = ChainStepReport {
            step_id: step_id.clone(),
            definition_index: 0,
            completion_index: 0,
            finalizer: false,
            outcome: ChainStepOutcome::Skipped,
            failure: Some(ChainFailure::Cancelled),
            assertion_failures: Vec::new(),
            elapsed: Duration::from_millis(5),
            attempted: false,
            response: None,
            captures: Vec::new(),
            capture_types: Vec::new(),
        };
        assert!(chain_record(&project, &chain, &report, Some(42)).is_none());

        // Attempted failures map Cancelled / TimedOut / Failed cleanly.
        report.attempted = true;
        let cancelled = chain_record(&project, &chain, &report, Some(42)).unwrap();
        assert_eq!(cancelled.outcome, HistoryOutcome::Cancelled);
        assert_eq!(cancelled.project_stamp, Some(42));
        assert_eq!(cancelled.method, HistoryMethod::Post);

        report.failure = Some(ChainFailure::RequestTimeout);
        assert_eq!(
            chain_record(&project, &chain, &report, None)
                .unwrap()
                .outcome,
            HistoryOutcome::TimedOut
        );

        report.failure = Some(ChainFailure::Assertion);
        assert_eq!(
            chain_record(&project, &chain, &report, None)
                .unwrap()
                .outcome,
            HistoryOutcome::Failed
        );

        // Non-canonical chain ID is excluded.
        let mut noncanonical_chain = chain.clone();
        noncanonical_chain.id = "legacy-chain".into();
        assert!(chain_record(&project, &noncanonical_chain, &report, None).is_none());
    }

    #[test]
    fn history_view_filters_paginates_preserves_errors_and_disables_on_workspace_switch() {
        run_view_test(|| {
            let root = tempfile::tempdir().unwrap();
            let store = ProjectStore::at(root.path());
            let other_ws = store.create_workspace("Second").unwrap();
            let mut p1 = store.create("Alpha").unwrap();
            let r1 = ApiRequest::new("GET", "One", "http://127.0.0.1:1/one");
            let r2 = ApiRequest::new("POST", "Two", "http://127.0.0.1:1/two");
            let r1_id = r1.id.clone();
            let r2_id = r2.id.clone();
            p1.collections[0].requests.extend([r1, r2]);
            let chain = RequestChain::new("Pipe");
            let chain_id = chain.id.clone();
            p1.chains.push(chain);
            store.save(&p1).unwrap();

            let mut p2 = store.create("Beta").unwrap();
            let r3 = ApiRequest::new("DELETE", "Three", "http://127.0.0.1:1/three");
            let r3_id = r3.id.clone();
            p2.collections[0].requests.push(r3);
            store.save(&p2).unwrap();

            let history = store.history();
            let ticket = history.begin().unwrap().unwrap();
            let mut batch = Vec::new();
            for _ in 0..25 {
                batch.push(sample_row(&p1.id, &r1_id, None));
            }
            batch.push(sample_row(&p1.id, &r2_id, Some(&chain_id)));
            batch.push(sample_row(&p2.id, &r3_id, None));
            history.append(ticket, batch).unwrap();

            let mut cx = TestAppContext::single();
            cx.update(gpui_kit::init);
            let (window, workspace) = cx
                .update(|cx| {
                    gpui_kit::open_window(Default::default(), cx, |window, cx| {
                        cx.new(|cx| WorkspaceView::with_store(store.clone(), window, cx).unwrap())
                    })
                })
                .unwrap();

            let history_view = cx
                .update_window(window, |_, _, cx| {
                    workspace.update(cx, |view, cx| {
                        let entity = cx.entity();
                        cx.new(|cx| HistoryView::new(view, &entity, cx))
                    })
                })
                .unwrap();
            drain_persistence(&mut cx, &workspace);

            cx.read(|cx| {
                let hv = history_view.read(cx);
                assert_eq!(hv.matching_rows.len(), 27);
                assert_eq!(hv.total_pages(), 2);
                assert_eq!(hv.page_rows().count(), PAGE_SIZE);
                assert_eq!(
                    hv.status_message(false, true).0,
                    "Metadata only · keeps up to 1,000 attempts, 30 days, or 256 KiB"
                );
            });

            // Filter by Project, Request, Chain, and paginate cleanly.
            cx.update(|cx| {
                history_view.update(cx, |hv, _| {
                    hv.page = 1;
                    assert_eq!(hv.page_rows().count(), 3);
                    hv.confirm_clear = true;
                    hv.set_filter(Filter::Project);
                    assert_eq!(hv.page, 0);
                    assert!(!hv.confirm_clear);
                    assert_eq!(hv.matching_rows.len(), 26);

                    hv.set_filter(Filter::Request);
                    assert_eq!(hv.matching_rows.len(), 25);

                    hv.set_filter(Filter::Chain {
                        project: *canonical_id(&p1.id).unwrap().as_bytes(),
                        chain: *canonical_id(&chain_id).unwrap().as_bytes(),
                    });
                    assert_eq!(hv.matching_rows.len(), 1);
                });
            });

            // Disable -> Enable toggles persisted enabled state.
            cx.update(|cx| {
                history_view.update(cx, |hv, cx| {
                    hv.load(Some(|s| s.set_enabled(false)), cx);
                });
            });
            drain_persistence(&mut cx, &workspace);
            cx.read(|cx| {
                let hv = history_view.read(cx);
                assert!(!hv.snapshot.as_ref().unwrap().enabled);
                assert_eq!(
                    hv.status_message(false, true).0,
                    "Recording off. Existing history remains until cleared or expired."
                );
            });

            // Transient failure preserves previously loaded snapshot instead of wiping controls.
            let broken_path = root.path().join(".history/history.json");
            std::fs::remove_file(&broken_path).unwrap();
            std::fs::create_dir(&broken_path).unwrap();
            cx.update(|cx| {
                history_view.update(cx, |hv, cx| hv.load(None, cx));
            });
            drain_persistence(&mut cx, &workspace);
            cx.read(|cx| {
                let hv = history_view.read(cx);
                assert!(hv.error);
                assert!(hv.snapshot.is_some());
                assert_eq!(hv.status_message(false, true).1, StatusTone::Danger);
            });
            std::fs::remove_dir(&broken_path).unwrap();

            // Corrupt history file reports explicit recovery banner.
            std::fs::write(&broken_path, b"corrupt-json").unwrap();
            cx.update(|cx| {
                history_view.update(cx, |hv, cx| hv.load(None, cx));
            });
            drain_persistence(&mut cx, &workspace);
            cx.read(|cx| {
                let hv = history_view.read(cx);
                assert!(!hv.error);
                assert!(hv.snapshot.as_ref().unwrap().recovered);
                assert!(!hv.snapshot.as_ref().unwrap().enabled);
                assert!(hv.status_message(false, false).0.contains("reset"));
            });

            // Switching workspace notifies HistoryView and marks workspace changed.
            let _ = other_ws;
            cx.update_window(window, |_, window, cx| {
                workspace.update(cx, |view, cx| view.switch_workspace(1, window, cx));
            })
            .unwrap();
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                cx.run_until_parked();
                if cx.read(|cx| workspace.read(cx).active_workspace == 1) {
                    break;
                }
                assert!(Instant::now() < deadline, "workspace switch timed out");
                std::thread::yield_now();
            }
            cx.read(|cx| {
                let hv = history_view.read(cx);
                let live = workspace.read(cx);
                assert_ne!(live.store.history(), hv.store);
                assert_eq!(
                    hv.status_message(true, false).0,
                    "Workspace changed — close and reopen History."
                );
            });
        });
    }

    #[test]
    fn replay_switches_project_with_single_tab_and_enforces_snapshot_and_confirmation_guards() {
        run_view_test(|| {
            let root = tempfile::tempdir().unwrap();
            let store = ProjectStore::at(root.path());

            let mut p1 = store.create("Alpha").unwrap();
            p1.collections[0].requests.push(ApiRequest::new(
                "GET",
                "Alpha Req",
                "http://127.0.0.1:1/alpha",
            ));
            store.save(&p1).unwrap();

            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let origin = format!("http://{}", listener.local_addr().unwrap());

            let mut p2 = store.create("Beta").unwrap();
            let r_first = ApiRequest::new("GET", "Beta First", format!("{origin}/first"));
            let mut r_target = ApiRequest::new("GET", "Beta Target", format!("{origin}/target"));
            r_target.auth = Auth::Bearer {
                token: "{{api_token}}".into(),
            };
            let target_id = r_target.id.clone();
            p2.collections[0].requests.extend([r_first, r_target]);
            let mut env = Environment::new("Prod");
            let secret_key = fastman_core::secrets::make_keychain_key(&p2.id, "prod_token");
            env.secret_variables.insert(
                "api_token".into(),
                SecretRef::Keychain {
                    key: secret_key.clone(),
                },
            );
            let env_id = env.id.clone();
            p2.environments.push(env);
            p2.active_environment = Some(env_id);
            store.save(&p2).unwrap();

            let secrets = Arc::new(MemorySecretStore::new());
            secrets.set(&secret_key, "prod-secret-canary").unwrap();

            let server = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut buf = Vec::new();
                while !buf.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    stream.read_exact(&mut byte).unwrap();
                    buf.extend(byte);
                }
                let req = String::from_utf8(buf).unwrap();
                assert!(req.starts_with("GET /target "), "{req}");
                assert!(
                    req.contains("authorization: Bearer prod-secret-canary"),
                    "{req}"
                );
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .unwrap();
            });

            let history = store.history();
            let row = sample_row(&p2.id, &target_id, None);
            let mut cx = TestAppContext::single();
            cx.update(gpui_kit::init);
            let (window, view) = cx
                .update(|cx| {
                    gpui_kit::open_window(Default::default(), cx, |window, cx| {
                        cx.new(|cx| {
                            WorkspaceView::with_store_and_secrets(
                                store.clone(),
                                secrets,
                                window,
                                cx,
                            )
                            .unwrap()
                        })
                    })
                })
                .unwrap();

            // 1. Stale confirmed revision immediately surfaces post-confirmation edit warning.
            cx.update_window(window, |_, window, cx| {
                view.update(cx, |view, cx| {
                    view.replay_history_with_confirmation(
                        history.clone(),
                        row,
                        Some(999),
                        None,
                        window,
                        cx,
                    );
                });
            })
            .unwrap();
            cx.read(|cx| {
                assert_eq!(
                    view.read(cx).status,
                    "Request edited after replay confirmation"
                );
            });

            // 2. Cross-project replay switches directly to Beta with a single tab and Prod secret.
            cx.update_window(window, |_, window, cx| {
                view.update(cx, |view, cx| {
                    view.replay_history(history.clone(), row, window, cx);
                });
            })
            .unwrap();
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                cx.run_until_parked();
                if history.snapshot().unwrap().records.len() == 1 {
                    break;
                }
                assert!(Instant::now() < deadline, "cross-project replay timed out");
                std::thread::yield_now();
            }
            server.join().unwrap();
            cx.read(|cx| {
                let ws = view.read(cx);
                assert_eq!(ws.current().id, p2.id);
                assert_eq!(ws.selected_id.as_deref(), Some(target_id.as_str()));
                assert_eq!(ws.open_tabs, vec![target_id.clone()]);
            });

            // 3. External disk modification blocks replay via verify_project_snapshot.
            let external_store = ProjectStore::at(root.path());
            let mut external = external_store.load(&p2.id).unwrap();
            external.name = "Modified externally".into();
            external_store.save(&external).unwrap();

            cx.update_window(window, |_, window, cx| {
                view.update(cx, |view, cx| {
                    view.replay_history(history.clone(), row, window, cx);
                });
            })
            .unwrap();
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                cx.run_until_parked();
                if cx.read(|cx| view.read(cx).status.contains("changed on disk")) {
                    break;
                }
                assert!(Instant::now() < deadline, "disk conflict status timed out");
                std::thread::yield_now();
            }

            // 4. Deleted project returns clear error.
            let missing_project = Project::new("Missing");
            let missing_row = sample_row(&missing_project.id, &target_id, None);
            cx.update_window(window, |_, window, cx| {
                view.update(cx, |view, cx| {
                    view.replay_history(history.clone(), missing_row, window, cx);
                });
            })
            .unwrap();
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                cx.run_until_parked();
                if cx.read(|cx| view.read(cx).status == "Cannot replay: project deleted") {
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "missing project status timed out"
                );
                std::thread::yield_now();
            }
        });
    }
}

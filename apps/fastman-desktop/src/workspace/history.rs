use super::*;
use fastman_core::{
    ChainFailure, ChainStepReport, RequestChain,
    storage::history::{HistorySnapshot, HistoryStep, HistoryStore, HistoryTicket, canonical_id},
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum Filter {
    Workspace,
    Project,
    Request,
    Chain { project: [u8; 16], chain: [u8; 16] },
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
}

impl HistoryView {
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
                view.error = result.is_err();
                view.snapshot = result.ok();
                view.set_filter(view.filter);
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn set_filter(&mut self, filter: Filter) {
        self.filter = filter;
        self.page = 0;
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
                            let matches = match filter {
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
}

impl Render for HistoryView {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let workspace = self.workspace.upgrade();
        let view = workspace
            .as_ref()
            .map(|entity| entity.read(cx))
            .filter(|view| view.store.history() == self.store);
        let rows: Vec<_> = self
            .page_rows()
            .enumerate()
            .map(|(index, row)| {
                let (name, detail) = view.map_or_else(
                    || ("Workspace changed".to_owned(), Some("Replay unavailable")),
                    |view| view.history_label(&row),
                );
                let scope = self.store.clone();
                let workspace = self.workspace.clone();
                let method = format!("{:?}", row.method).to_ascii_uppercase();
                let summary = format!(
                    "{method} · {}{} · {} ms{}",
                    match row.outcome {
                        HistoryOutcome::Completed => "Completed",
                        HistoryOutcome::Failed => "Failed",
                        HistoryOutcome::TimedOut => "Timed out",
                        HistoryOutcome::Cancelled => "Cancelled",
                    },
                    row.status
                        .map(|status| format!(" · HTTP {status}"))
                        .unwrap_or_default(),
                    row.elapsed_ms,
                    row.decoded_bytes
                        .map(|bytes| format!(" · {bytes} B"))
                        .unwrap_or_default(),
                );
                let timestamp = row.timestamp_ms / 1_000;
                let days_ago = (std::time::UNIX_EPOCH
                    .elapsed()
                    .unwrap_or_default()
                    .as_secs())
                .saturating_sub(timestamp);
                let when = match days_ago {
                    0..60 => "Just now".to_owned(),
                    60..3_600 => format!("{} min ago", days_ago / 60),
                    3_600..86_400 => format!("{} h ago", days_ago / 3_600),
                    _ => format!("{} d ago", days_ago / 86_400),
                };
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .py_2()
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .overflow_hidden()
                            .child(div().truncate().child(name))
                            .child(div().text_sm().child(format!("{when} · {summary}")))
                            .when_some(detail, |line, detail| {
                                line.child(div().text_sm().child(detail))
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
                                view.is_none()
                                    || matches!(
                                        detail,
                                        Some("Project deleted" | "Request deleted")
                                    ),
                            )
                            .on_click(move |_, window, cx| {
                                let _ = workspace.update(cx, |view, cx| {
                                    view.confirm_history_replay(scope.clone(), row, window, cx)
                                });
                            }),
                    )
            })
            .collect();
        let more = (self.page + 1) * PAGE_SIZE < self.matching_rows.len();
        let enabled = self.snapshot.as_ref().map(|snapshot| snapshot.enabled);
        let status = if self.busy {
            "Loading history…"
        } else if self.error {
            "Could not read or update workspace history."
        } else if self.confirm_clear {
            "Clear all history for this workspace?"
        } else if enabled == Some(false) {
            "Recording off. Existing history remains until cleared or expired."
        } else if rows.is_empty() {
            "No matching requests."
        } else {
            "Metadata only · keeps up to 1,000 attempts, 30 days, or 256 KiB"
        };

        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(
                div()
                    .flex()
                    .gap_2()
                    .items_center()
                    .children(
                        [
                            (Filter::Workspace, "Workspace"),
                            (Filter::Project, "Current project"),
                            (Filter::Request, "Current request"),
                        ]
                        .map(|(filter, label)| {
                            let button = Button::new(label)
                                .small()
                                .label(label)
                                .disabled(filter == Filter::Request && self.request_id.is_none())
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
                        bar.child(div().text_sm().child("Filtered by chain"))
                    }),
            )
            .child(div().text_sm().child(status))
            .child(
                div()
                    .id(("history-rows", self.page))
                    .h(px(360.))
                    .overflow_y_scroll()
                    .children(rows),
            )
            .child(
                div()
                    .flex()
                    .gap_2()
                    .items_center()
                    .child(
                        Button::new("history-prev")
                            .small()
                            .label("Previous")
                            .disabled(self.page == 0)
                            .on_click(cx.listener(|view, _, _, cx| {
                                view.page = view.page.saturating_sub(1);
                                cx.notify();
                            })),
                    )
                    .child(
                        Button::new("history-next")
                            .small()
                            .label("Next")
                            .disabled(!more)
                            .on_click(cx.listener(|view, _, _, cx| {
                                view.page += 1;
                                cx.notify();
                            })),
                    )
                    .child(div().flex_1())
                    .child(
                        Button::new("history-refresh")
                            .small()
                            .ghost()
                            .label("Refresh")
                            .disabled(self.busy)
                            .on_click(cx.listener(|view, _, _, cx| view.load(None, cx))),
                    )
                    .when_some(enabled, |bar, enabled| {
                        bar.child(
                            Button::new("history-enabled")
                                .small()
                                .outline()
                                .label(if enabled { "Disable" } else { "Enable" })
                                .disabled(self.busy)
                                .on_click(cx.listener(move |view, _, _, cx| {
                                    let change: fn(&HistoryStore) -> anyhow::Result<()> = if enabled
                                    {
                                        |store| store.set_enabled(false)
                                    } else {
                                        |store| store.set_enabled(true)
                                    };
                                    view.load(Some(change), cx);
                                })),
                        )
                    })
                    .child(
                        Button::new("history-clear")
                            .small()
                            .outline()
                            .label(if self.confirm_clear {
                                "Confirm clear"
                            } else {
                                "Clear history"
                            })
                            .disabled(self.busy || enabled.is_none())
                            .on_click(cx.listener(|view, _, _, cx| {
                                if view.confirm_clear {
                                    view.load(Some(HistoryStore::clear), cx);
                                } else {
                                    view.confirm_clear = true;
                                    cx.notify();
                                }
                            })),
                    ),
            )
    }
}

impl WorkspaceView {
    pub(super) fn open_history(&self, window: &mut Window, cx: &mut Context<Self>) {
        let workspace = cx.weak_entity();
        let history = cx.new(|cx| {
            let mut view = HistoryView {
                workspace,
                worker: self.persistence.clone(),
                store: self.store.history(),
                project_id: self.current().id.clone(),
                request_id: self.selected_id.clone(),
                filter: Filter::Workspace,
                page: 0,
                matching_rows: Vec::new(),
                snapshot: None,
                busy: false,
                error: false,
                confirm_clear: false,
            };
            view.load(None, cx);
            view
        });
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
            self.set_status(detail.unwrap_or_default(), true, cx);
            return;
        }
        let workspace = cx.weak_entity();
        window.close_dialog(cx);
        window.open_dialog(cx, move |dialog, _, _| {
            let workspace = workspace.clone();
            let scope = scope.clone();
            dialog.title("Replay request?")
                .button_props(DialogButtonProps::default().ok_text("Send current request").show_cancel(true))
                .child(div().child(name.clone())
                    .when_some(detail, |body, detail| body.child(div().child(detail)))
                    .child(div().child("Uses the current definition, environment, and credentials. Chain captures and cookies are not replayed.")))
                .on_ok(move |_, window, cx| {
                    let scope = scope.clone();
                    let _ = workspace.update(cx, |view, cx| {
                        view.replay_history(scope, row, window, cx);
                    });
                    true
                })
        });
    }

    pub(super) fn replay_history(
        &mut self,
        scope: HistoryStore,
        row: HistoryRecord,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.flush_current_project_then(
            "Cannot replay",
            Some(window),
            cx,
            move |view, window, cx| {
                let Some(window) = window else { return };
                if scope != view.store.history() || view.chain_blocks_navigation(window, cx) {
                    return;
                }
                let project_id = row.project_id.to_string();
                let request_id = row.request_id.to_string();
                let store = view.store.clone();
                let revision = view.current_edit_rev(&project_id);
                let generation = view.run_generation;
                let transition = view.transition_generation;
                let rx = view
                    .persistence
                    .submit_io(move || store.verify_project_snapshot(&project_id));
                view.spawn_io_callback(rx, cx, move |view, verified, window, cx| {
                    let Some(window) = window else { return };
                    if scope != view.store.history()
                        || view.run_generation != generation
                        || view.transition_generation != transition
                        || view.chain_blocks_navigation(window, cx)
                    {
                        return;
                    }
                    let Some(index) = view
                        .projects
                        .iter()
                        .position(|project| canonical_id(&project.id) == Some(row.project_id))
                    else {
                        view.set_status("Cannot replay: project deleted", true, cx);
                        return;
                    };
                    if view.projects[index].find_request(&request_id).is_none() {
                        view.set_status("Cannot replay: request deleted", true, cx);
                        return;
                    }
                    if let Err(error) = verified {
                        view.set_status(format!("Cannot replay: {error}"), true, cx);
                        return;
                    }
                    if view.dirty
                        || view.editor_dirty
                        || view.current_edit_rev(&view.projects[index].id) != revision
                    {
                        view.set_status("Request edited after replay confirmation", true, cx);
                        return;
                    }
                    if index != view.active_project {
                        view.activate_project(index, Some(window), cx);
                    } else {
                        view.refresh_resolved_variables();
                    }
                    view.chain_mode = false;
                    view.activate_request_tab(Some(request_id), Some(window), cx);
                    view.send(Some(window), cx);
                });
            },
        );
    }
}

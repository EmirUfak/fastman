use super::*;
use crate::HttpResponse;
use futures_util::stream::{FuturesUnordered, StreamExt};
use std::pin::Pin;
use std::task::{Context, Waker};

const MAX_IN_FLIGHT: usize = 4;
const CLEANUP_TIME: Duration = Duration::from_secs(5);

#[derive(Default)]
struct StepTiming {
    started: OnceLock<Instant>,
    attempt: Arc<OnceLock<std::time::Instant>>,
}

fn poll_ready(fut: Pin<&mut impl Future<Output = ()>>) -> bool {
    let mut cx = Context::from_waker(Waker::noop());
    fut.poll(&mut cx).is_ready()
}

pub(super) struct Graph {
    dependencies: Vec<BTreeSet<usize>>,
    pub(super) ancestors: Vec<BTreeSet<usize>>,
    pub(super) writers: BTreeMap<String, usize>,
    conditions: Vec<Vec<usize>>,
}

impl Graph {
    pub(super) fn build(chain: &RequestChain) -> Result<Option<Self>, ChainExecutionError> {
        if chain.version == 0 || chain.version > crate::CHAIN_SCHEMA_VERSION {
            return Err(ChainExecutionError::UnsupportedVersion);
        }
        if !chain.is_graph() {
            return Ok(None);
        }
        if chain.version < 2 {
            return Err(ChainExecutionError::UnsupportedVersion);
        }
        let count = chain.steps.len();
        if count > MAX_CHAIN_STEPS {
            return Err(ChainExecutionError::InvalidLength);
        }
        let indices = validate_unique_step_ids(chain)?;
        let mut dependencies = vec![BTreeSet::new(); count];
        let mut previous = [None; 2];
        let mut writers = BTreeMap::new();
        for (index, step) in chain
            .steps
            .iter()
            .enumerate()
            .filter(|(_, step)| step.enabled)
        {
            if step.always_run {
                return Err(invalid(
                    index,
                    "use finalizer instead of always_run in a graph",
                ));
            }
            for capture in &step.captures {
                if !matches!(capture.source, CaptureSource::LinkedJsonField { .. })
                    && writers.insert(capture.name.clone(), index).is_some()
                {
                    return Err(invalid(index, "competing implicit capture writers"));
                }
            }
            let phase = usize::from(step.finalizer);
            if let Some(ids) = &step.depends_on {
                for id in ids {
                    let source = *indices
                        .get(id.as_str())
                        .ok_or_else(|| invalid(index, "dependency does not exist"))?;
                    let producer = &chain.steps[source];
                    if !producer.enabled || (!step.finalizer && producer.finalizer) {
                        return Err(invalid(index, "dependency is disabled or in a later phase"));
                    }
                    if !dependencies[index].insert(source) {
                        return Err(invalid(index, "duplicate dependency"));
                    }
                }
            } else if let Some(source) = previous[phase] {
                dependencies[index].insert(source);
            }
            previous[phase] = Some(index);
        }

        let mut ancestors = vec![BTreeSet::new(); count];
        let mut remaining: BTreeSet<_> = (0..count).collect();
        while !remaining.is_empty() {
            let index = remaining
                .iter()
                .copied()
                .find(|&index| dependencies[index].is_disjoint(&remaining))
                .ok_or_else(|| invalid(*remaining.first().unwrap(), "dependency cycle"))?;
            for &source in &dependencies[index] {
                let inherited = ancestors[source].clone();
                ancestors[index].insert(source);
                ancestors[index].extend(inherited);
            }
            remaining.remove(&index);
        }
        let mut conditions = vec![Vec::new(); count];
        for (index, step) in chain
            .steps
            .iter()
            .enumerate()
            .filter(|(_, step)| step.enabled)
        {
            if let Some(condition) = &step.condition {
                let source = indices
                    .get(condition.source_step_id.as_str())
                    .copied()
                    .filter(|source| ancestors[index].contains(source))
                    .ok_or_else(|| {
                        invalid(index, "condition must reference an enabled prerequisite")
                    })?;
                conditions[source].push(index);
            }
        }
        Ok(Some(Self {
            dependencies,
            ancestors,
            writers,
            conditions,
        }))
    }
}

fn invalid(index: usize, reason: &'static str) -> ChainExecutionError {
    ChainExecutionError::InvalidStep { index, reason }
}

/// Keep definition indices for progress. Materialize omitted dependencies before
/// disabling steps outside the target's prerequisite closure.
pub fn restrict_chain_to_step(
    chain: &mut RequestChain,
    target: usize,
) -> Result<(), ChainExecutionError> {
    let step = chain
        .steps
        .get(target)
        .ok_or_else(|| invalid(target, "target does not exist"))?;
    if !step.enabled {
        return Err(invalid(target, "target is disabled"));
    }
    let Some(graph) = Graph::build(chain)? else {
        chain.steps.truncate(target + 1);
        return Ok(());
    };
    let ids: Vec<_> = chain.steps.iter().map(|step| step.id.clone()).collect();
    for (index, step) in chain.steps.iter_mut().enumerate() {
        step.enabled &= index == target || graph.ancestors[target].contains(&index);
        if step.enabled {
            step.depends_on = Some(
                graph.dependencies[index]
                    .iter()
                    .map(|&source| ids[source].clone())
                    .collect(),
            );
        }
    }
    Ok(())
}

impl Graph {
    pub(super) async fn run<BeforeStep: Future<Output = ()>>(
        &self,
        prepared: PreparedChain<'_>,
        run_deadline: Instant,
        fail_on_http_error: bool,
        (cancel, stop_cleanup): (impl Future<Output = ()>, impl Future<Output = ()>),
        (mut before_step, mut progress): (
            impl FnMut(usize) -> BeforeStep,
            impl FnMut(&ChainStepReport, Option<&HttpResponse>),
        ),
    ) -> Vec<ChainStepReport> {
        let PreparedChain {
            chain,
            mut context,
            engine,
            plan,
            ..
        } = prepared;
        let mut reports = vec![None; plan.len()];
        let mut completion_index = 0;
        let mut conditions = vec![true; plan.len()];
        let serial: Vec<_> = plan
            .iter()
            .map(|planned| {
                let step = &planned.step;
                let request = &planned.request;
                !step.isolate_cookies
                    || !matches!(request.auth, Auth::None)
                    || request.headers.iter().any(|header| {
                        header.enabled
                            && (header.key.contains("{{")
                                || crate::security::is_sensitive_header_name(&header.key))
                    })
                    || step
                        .inputs
                        .iter()
                        .any(|input| !matches!(input.target, ChainInputTarget::Variable { .. }))
            })
            .collect();

        tokio::pin!(cancel, stop_cleanup);
        for finalizer in [false, true] {
            let deadline = if finalizer {
                Instant::now() + CLEANUP_TIME
            } else {
                run_deadline
            };
            let timer = sleep_until(deadline);
            tokio::pin!(timer);
            let mut active = FuturesUnordered::new();
            let mut started = BTreeMap::<usize, Arc<StepTiming>>::new();
            let mut serial_running = false;
            let mut stopped = false;
            let mut aborted = false;
            let mut pending: BTreeSet<_> = (0..plan.len())
                .filter(|&index| plan[index].step.finalizer == finalizer)
                .collect();

            'phase: while !pending.is_empty() || !active.is_empty() {
                for index in pending.clone() {
                    let planned = &plan[index];
                    let step = &planned.step;
                    let request = &planned.request;
                    let origin = &planned.origin;
                    let prerequisites = &self.dependencies[index];
                    if step.enabled
                        && !stopped
                        && !aborted
                        && prerequisites
                            .iter()
                            .any(|&source| reports[source].is_none())
                    {
                        continue;
                    }
                    if !step.enabled
                        || stopped
                        || aborted
                        || !conditions[index]
                        || prerequisites.iter().any(|&source| {
                            !matches!(
                                reports[source]
                                    .as_ref()
                                    .map(|report: &ChainStepReport| &report.outcome),
                                Some(ChainStepOutcome::Passed { .. })
                            )
                        })
                    {
                        publish(
                            &mut reports,
                            &mut completion_index,
                            index,
                            step,
                            None,
                            &mut progress,
                        );
                    } else {
                        let pre_abort = if (!finalizer && poll_ready(cancel.as_mut()))
                            || (finalizer && poll_ready(stop_cleanup.as_mut()))
                        {
                            Some(ChainFailure::Cancelled)
                        } else if Instant::now() >= deadline {
                            Some(ChainFailure::RunTimeout)
                        } else {
                            None
                        };
                        if let Some(reason) = pre_abort {
                            if active.is_empty() {
                                publish(
                                    &mut reports,
                                    &mut completion_index,
                                    index,
                                    step,
                                    Some((reason, None)),
                                    &mut progress,
                                );
                                pending.remove(&index);
                                aborted = true;
                                continue;
                            }
                            drop(active);
                            for (active_index, start) in started {
                                publish(
                                    &mut reports,
                                    &mut completion_index,
                                    active_index,
                                    &plan[active_index].step,
                                    Some((reason, Some(&start))),
                                    &mut progress,
                                );
                            }
                            for pending_index in pending {
                                publish(
                                    &mut reports,
                                    &mut completion_index,
                                    pending_index,
                                    &plan[pending_index].step,
                                    None,
                                    &mut progress,
                                );
                            }
                            break 'phase;
                        }
                        if serial_running
                            || active.len() >= MAX_IN_FLIGHT
                            || (serial[index] && !active.is_empty())
                        {
                            break;
                        }
                        serial_running = serial[index];
                        let origin = origin
                            .as_deref()
                            .expect("enabled step has an approved origin");
                        let snapshot = context.clone();
                        let unavailable = self
                            .writers
                            .iter()
                            .filter(|&(name, source)| {
                                !self.ancestors[index].contains(source)
                                    || snapshot.capture_origin(name)
                                        != Some(plan[*source].step.id.as_str())
                            })
                            .map(|(name, _)| name.clone())
                            .collect();
                        let mark = Arc::new(StepTiming::default());
                        started.insert(index, Arc::clone(&mark));
                        let before = before_step(index);
                        let request = request.clone();
                        let engine = &engine;
                        active.push(async move {
                            before.await;
                            if Instant::now() >= deadline {
                                return (index, Err(ChainFailure::RunTimeout));
                            }
                            let _ = mark.started.set(Instant::now());
                            (
                                index,
                                send_step(
                                    engine,
                                    &snapshot,
                                    request,
                                    step,
                                    origin,
                                    &unavailable,
                                    Arc::clone(&mark.attempt),
                                )
                                .await,
                            )
                        });
                    }
                    pending.remove(&index);
                }

                if active.is_empty() {
                    continue;
                }
                let result = tokio::select! {
                    biased;
                    () = &mut cancel, if !finalizer => Err(ChainFailure::Cancelled),
                    () = &mut stop_cleanup, if finalizer => Err(ChainFailure::Cancelled),
                    () = &mut timer => Err(ChainFailure::RunTimeout),
                    result = active.next() => Ok(result.expect("active step")),
                };
                let (index, result) = match result {
                    Ok(result) => result,
                    Err(reason) => {
                        drop(active);
                        for (index, start) in started {
                            publish(
                                &mut reports,
                                &mut completion_index,
                                index,
                                &plan[index].step,
                                Some((reason, Some(&start))),
                                &mut progress,
                            );
                        }
                        for index in pending {
                            publish(
                                &mut reports,
                                &mut completion_index,
                                index,
                                &plan[index].step,
                                None,
                                &mut progress,
                            );
                        }
                        break;
                    }
                };
                let planned = &plan[index];
                let step = &planned.step;
                let mut report = ChainStepReport::new(index, completion_index, step);
                let response = report.finish(
                    result,
                    &mut context,
                    planned,
                    &chain.steps[index],
                    deadline,
                    fail_on_http_error,
                );
                if let Some(timing) = started.remove(&index) {
                    set_report_timing(&mut report, &timing);
                }
                if matches!(report.outcome, ChainStepOutcome::Passed { .. })
                    && let Some(response) = &response
                {
                    for &target in &self.conditions[index] {
                        let condition = chain.steps[target]
                            .condition
                            .as_ref()
                            .expect("planned condition");
                        conditions[target] = crate::evaluate_assertions(
                            std::slice::from_ref(&condition.assertion),
                            response,
                        )
                        .is_ok();
                    }
                }
                aborted |= matches!(
                    report.failure,
                    Some(ChainFailure::Cancelled | ChainFailure::RunTimeout)
                );
                stopped |= !finalizer && report.failure.is_some() && !step.continue_on_failure;
                serial_running = false;
                progress(&report, response.as_ref());
                reports[index] = Some(report);
                completion_index += 1;
            }
        }
        reports
            .into_iter()
            .map(|report| report.expect("terminal step"))
            .collect()
    }
}

fn publish(
    reports: &mut [Option<ChainStepReport>],
    completion_index: &mut usize,
    index: usize,
    step: &ChainStep,
    failure: Option<(ChainFailure, Option<&StepTiming>)>,
    progress: &mut impl FnMut(&ChainStepReport, Option<&HttpResponse>),
) {
    let mut report = ChainStepReport::new(index, *completion_index, step);
    if let Some((reason, start)) = failure {
        report.request_failed(reason);
        if let Some(timing) = start {
            set_report_timing(&mut report, timing);
        }
    }
    progress(&report, None);
    reports[index] = Some(report);
    *completion_index += 1;
}

fn set_report_timing(report: &mut ChainStepReport, timing: &StepTiming) {
    report.elapsed = timing
        .started
        .get()
        .map_or(Duration::ZERO, Instant::elapsed);
    report.attempted = timing.attempt.get().is_some();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ApiRequest, CaptureRule, ChainCondition, ChainInput, MemorySecretStore, ProjectStore,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::{mpsc, oneshot};

    fn fixture(origin: &str, ids: &[&str]) -> Project {
        let mut project = Project::new("Fixture");
        let mut chain = RequestChain::new("Fixture");
        chain.version = 2;
        for &id in ids {
            let request = ApiRequest::new("GET", id, format!("{origin}/{id}"));
            let mut step = ChainStep::new(&request.id);
            step.id = id.into();
            step.depends_on = Some(vec![]);
            step.isolate_cookies = true;
            chain.steps.push(step);
            project.collections[0].requests.push(request);
        }
        project.chains.push(chain);
        project
    }

    fn options(origin: &str) -> ChainRunOptions<'_> {
        ChainRunOptions {
            primary_origin: origin,
            trusted_origins: &[],
            timeout: Duration::from_secs(15),
            fail_on_http_error: false,
        }
    }

    async fn receive(listener: &TcpListener) -> (TcpStream, String) {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            request.push(stream.read_u8().await.unwrap());
        }
        (stream, String::from_utf8(request).unwrap())
    }

    async fn reply(mut stream: TcpStream, status: u16, headers: &str) {
        stream.write_all(format!(
            "HTTP/1.1 {status} Fixture\r\nContent-Length: 0\r\nConnection: close\r\n{headers}\r\n"
        ).as_bytes()).await.unwrap();
    }

    fn dependencies(step: &mut ChainStep, ids: &[&str]) {
        step.depends_on = Some(ids.iter().map(|id| (*id).into()).collect());
    }

    #[tokio::test]
    async fn diamond_orders_ready_steps_and_reports_and_isolates_cookies() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let mut project = fixture(&origin, &["join", "left", "right", "root", "false"]);
        let steps = &mut project.chains[0].steps;
        dependencies(&mut steps[0], &["left", "right"]);
        steps[0].isolate_cookies = false;
        dependencies(&mut steps[1], &["root"]);
        dependencies(&mut steps[2], &["root"]);
        steps[3].isolate_cookies = false;
        dependencies(&mut steps[4], &["root"]);
        steps[4].condition = Some(ChainCondition {
            source_step_id: "root".into(),
            assertion: AssertionRule::Status { expected: 204 },
        });
        let chain_id = &project.chains[0].id;
        let store = MemorySecretStore::new();
        validate_chain_run(&project, chain_id, None, &store, &options(&origin)).unwrap();
        let mut launches = Vec::new();
        let (notify, mut completions) = mpsc::unbounded_channel();
        let run = run_chain_controlled(
            &project,
            chain_id,
            None,
            &store,
            options(&origin),
            pending(),
            (
                |index| {
                    launches.push(index);
                    async {}
                },
                |report: &ChainStepReport, _: Option<&HttpResponse>| {
                    notify.send(report.definition_index).unwrap();
                },
            ),
        );
        let server = async {
            let (root, request) = receive(&listener).await;
            assert!(request.starts_with("GET /root "));
            reply(root, 200, "Set-Cookie: shared=root; Path=/\r\n").await;
            let mut branches = BTreeMap::new();
            for _ in 0..2 {
                let (stream, request) = receive(&listener).await;
                assert!(!request.contains("cookie: "));
                branches.insert(
                    request.split_whitespace().nth(1).unwrap().to_owned(),
                    stream,
                );
            }
            reply(
                branches.remove("/right").unwrap(),
                200,
                "Set-Cookie: isolated=right; Path=/\r\n",
            )
            .await;
            while completions.recv().await.unwrap() != 2 {}
            reply(branches.remove("/left").unwrap(), 200, "").await;
            let (join, request) = receive(&listener).await;
            assert!(request.starts_with("GET /join "));
            assert!(request.contains("cookie: shared=root\r\n"));
            reply(join, 200, "").await;
        };
        let (report, ()) =
            tokio::time::timeout(Duration::from_secs(5), async { tokio::join!(run, server) })
                .await
                .unwrap();
        let reports = report.unwrap();
        assert_eq!(launches, [3, 1, 2, 0]);
        assert_eq!(
            reports
                .iter()
                .map(|report| report.step_id.as_str())
                .collect::<Vec<_>>(),
            ["join", "left", "right", "root", "false"]
        );
        assert!(reports[2].completion_index < reports[1].completion_index);
        assert_eq!(reports[4].outcome, ChainStepOutcome::Skipped);
        assert!(
            reports[..4]
                .iter()
                .all(|report| report.outcome == ChainStepOutcome::Passed { status: 200 })
        );
    }

    #[tokio::test]
    async fn concurrency_limit_holds_while_connections_are_open() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let project = fixture(&origin, &["a", "b", "c", "d", "e"]);
        let (launch, mut launches) = mpsc::unbounded_channel();
        let store = MemorySecretStore::new();
        let run = run_chain_controlled(
            &project,
            &project.chains[0].id,
            None,
            &store,
            options(&origin),
            pending(),
            (
                |index| {
                    launch.send(index).unwrap();
                    async {}
                },
                |_: &ChainStepReport, _: Option<&HttpResponse>| {},
            ),
        );
        let server = async {
            let mut open = Vec::new();
            for index in 0..MAX_IN_FLIGHT {
                assert_eq!(launches.recv().await, Some(index));
                open.push(receive(&listener).await.0);
            }
            assert!(launches.try_recv().is_err());
            reply(open.pop().unwrap(), 200, "").await;
            assert_eq!(launches.recv().await, Some(MAX_IN_FLIGHT));
            open.push(receive(&listener).await.0);
            for stream in open {
                reply(stream, 200, "").await;
            }
        };
        let (report, ()) =
            tokio::time::timeout(Duration::from_secs(5), async { tokio::join!(run, server) })
                .await
                .unwrap();
        assert!(
            report
                .unwrap()
                .iter()
                .all(|report| report.outcome == ChainStepOutcome::Passed { status: 200 })
        );
    }

    #[tokio::test]
    async fn failed_prerequisite_skips_dependents_and_independent_work_obeys_policy() {
        for keep_going in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let origin = format!("http://{}", listener.local_addr().unwrap());
            let mut project = fixture(&origin, &["fail", "dependent", "independent", "cleanup"]);
            let steps = &mut project.chains[0].steps;
            steps[0].isolate_cookies = false;
            steps[0].continue_on_failure = keep_going;
            steps[0]
                .assertions
                .push(AssertionRule::Status { expected: 204 });
            dependencies(&mut steps[1], &["fail"]);
            steps[3].finalizer = true;
            let server = async {
                let (first, request) = receive(&listener).await;
                assert!(request.starts_with("GET /fail "));
                reply(first, 200, "").await;
                if keep_going {
                    let (independent, request) = receive(&listener).await;
                    assert!(request.starts_with("GET /independent "));
                    reply(independent, 200, "").await;
                }
                let (cleanup, request) = receive(&listener).await;
                assert!(request.starts_with("GET /cleanup "));
                reply(cleanup, 204, "").await;
            };
            let store = MemorySecretStore::new();
            let run = run_chain_with_report(
                &project,
                &project.chains[0].id,
                None,
                &store,
                options(&origin),
                pending(),
            );
            let (report, ()) =
                tokio::time::timeout(Duration::from_secs(5), async { tokio::join!(run, server) })
                    .await
                    .unwrap();
            let reports = report.unwrap();
            assert_eq!(reports[0].failure, Some(ChainFailure::Assertion));
            assert_eq!(reports[1].outcome, ChainStepOutcome::Skipped);
            assert_eq!(
                reports[2].outcome,
                if keep_going {
                    ChainStepOutcome::Passed { status: 200 }
                } else {
                    ChainStepOutcome::Skipped
                }
            );
            assert!(reports[3].finalizer);
            assert_eq!(reports[3].outcome, ChainStepOutcome::Passed { status: 204 });
        }
    }

    #[tokio::test]
    async fn first_cancel_drops_active_requests_and_cleanup_has_its_own_interrupt_and_deadline() {
        for interrupt_cleanup in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let origin = format!("http://{}", listener.local_addr().unwrap());
            let mut project = fixture(&origin, &["a", "b", "cleanup"]);
            project.chains[0].steps[2].finalizer = true;
            let (cancel, cancelled) = oneshot::channel();
            let (stop, stopped) = oneshot::channel();
            let server = async {
                let (mut a, _) = receive(&listener).await;
                let (mut b, _) = receive(&listener).await;
                cancel.send(()).unwrap();
                let (mut cleanup, request) = receive(&listener).await;
                assert!(request.starts_with("GET /cleanup "));
                assert_eq!(a.read(&mut [0]).await.unwrap(), 0);
                assert_eq!(b.read(&mut [0]).await.unwrap(), 0);
                if interrupt_cleanup {
                    stop.send(()).unwrap();
                } else {
                    tokio::time::pause();
                    tokio::time::advance(CLEANUP_TIME).await;
                }
                assert_eq!(cleanup.read(&mut [0]).await.unwrap(), 0);
            };
            let store = MemorySecretStore::new();
            let run = run_chain_interruptible(
                &project,
                &project.chains[0].id,
                None,
                &store,
                options(&origin),
                (async { cancelled.await.unwrap() }, async {
                    stopped.await.unwrap()
                }),
                (|_| async {}, |_, _| {}),
            );
            let (report, ()) =
                tokio::time::timeout(Duration::from_secs(10), async { tokio::join!(run, server) })
                    .await
                    .unwrap();
            let reports = report.unwrap();
            assert!(
                reports[..2]
                    .iter()
                    .all(|report| report.failure == Some(ChainFailure::Cancelled))
            );
            assert_eq!(
                reports[2].failure,
                Some(if interrupt_cleanup {
                    ChainFailure::Cancelled
                } else {
                    ChainFailure::RunTimeout
                })
            );
        }
    }

    #[test]
    fn preflight_and_storage_check_graph_links_before_io() {
        let origin = "http://127.0.0.1:1";
        let mut project = fixture(origin, &["consumer", "producer", "other"]);
        let chain_id = project.chains[0].id.clone();
        let valid = |project: &Project| {
            validate_chain_run(
                project,
                &chain_id,
                None,
                &MemorySecretStore::new(),
                &options(origin),
            )
        };
        let steps = &mut project.chains[0].steps;
        dependencies(&mut steps[0], &["producer"]);
        steps[1].captures.push(CaptureRule {
            name: "value".into(),
            source: CaptureSource::Status,
            required: true,
            sensitive: true,
        });
        steps[0].inputs.push(ChainInput {
            source_step_id: "producer".into(),
            capture_name: "value".into(),
            target: ChainInputTarget::Variable {
                name: "linked".into(),
            },
        });
        steps[2].depends_on = None;
        let mut reopen = project.clone();
        let root = tempfile::tempdir().unwrap();
        let store = ProjectStore::at(root.path());
        store.save(&project).unwrap();
        assert_eq!(store.load(&project.id).unwrap().chains, project.chains);
        valid(&project).unwrap();
        restrict_chain_to_step(&mut reopen.chains[0], 0).unwrap();
        assert!(!reopen.chains[0].steps[2].enabled);
        assert!(reopen.chains[0].steps[1].enabled);
        valid(&reopen).unwrap();

        for (index, reason, change) in [
            (0, "dependency cycle", 0),
            (0, "dependency does not exist", 1),
            (0, "dependency is disabled or in a later phase", 2),
            (0, "input must come from an enabled prerequisite", 3),
            (0, "condition must reference an enabled prerequisite", 4),
            (2, "competing implicit capture writers", 5),
        ] {
            let mut broken = project.clone();
            let steps = &mut broken.chains[0].steps;
            match change {
                0 => dependencies(&mut steps[1], &["consumer"]),
                1 => dependencies(&mut steps[0], &["missing"]),
                2 => steps[1].enabled = false,
                3 => dependencies(&mut steps[0], &[]),
                4 => {
                    steps[0].condition = Some(ChainCondition {
                        source_step_id: "other".into(),
                        assertion: AssertionRule::Status { expected: 200 },
                    })
                }
                _ => steps[2].captures = steps[1].captures.clone(),
            }
            assert!(
                matches!(valid(&broken), Err(ChainExecutionError::InvalidStep { index: actual_index, reason: actual_reason }) if actual_index == index && actual_reason == reason)
            );
            assert!(store.save(&broken).is_err());
        }
    }

    #[tokio::test]
    async fn graph_zero_timeout_and_pre_cancelled_skip_before_step_and_fail_first_step() {
        let origin = "http://127.0.0.1:1";
        let mut project = fixture(origin, &["a", "b", "c", "d", "e"]);
        for step in &mut project.chains[0].steps {
            dependencies(step, &[]);
        }
        let chain_id = project.chains[0].id.clone();

        // Zero timeout: before_step must never run; step 0 fails RunTimeout, rest skip.
        let before_calls = std::sync::atomic::AtomicUsize::new(0);
        let mut zero_opts = options(origin);
        zero_opts.timeout = Duration::ZERO;
        let reports = run_chain_controlled(
            &project,
            &chain_id,
            None,
            &MemorySecretStore::new(),
            zero_opts,
            pending(),
            (
                |_| {
                    before_calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    async {}
                },
                |_, _| {},
            ),
        )
        .await
        .unwrap();
        assert_eq!(before_calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(reports[0].failure, Some(ChainFailure::RunTimeout));
        assert!(reports.iter().all(|report| !report.attempted));
        assert!(
            reports[1..]
                .iter()
                .all(|report| matches!(report.outcome, ChainStepOutcome::Skipped))
        );

        // Pre-resolved cancel: before_step must never run; step 0 fails Cancelled, rest skip.
        let reports = run_chain_controlled(
            &project,
            &chain_id,
            None,
            &MemorySecretStore::new(),
            options(origin),
            async {},
            (
                |_| {
                    before_calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    async {}
                },
                |_, _| {},
            ),
        )
        .await
        .unwrap();
        assert_eq!(before_calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(reports[0].failure, Some(ChainFailure::Cancelled));
        assert!(reports.iter().all(|report| !report.attempted));
        assert!(
            reports[1..]
                .iter()
                .all(|report| matches!(report.outcome, ChainStepOutcome::Skipped))
        );
    }

    #[tokio::test]
    async fn graph_marks_missing_capture_input_unattempted() {
        let (origin, server) = serve_once(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        )
        .await;
        let mut project = fixture(&origin, &["first", "second"]);
        project.chains[0].steps[0].captures.push(CaptureRule {
            name: "tok".into(),
            source: CaptureSource::JsonField {
                pointer: "/missing".into(),
            },
            required: false,
            sensitive: false,
        });
        dependencies(&mut project.chains[0].steps[1], &["first"]);
        project.chains[0].steps[1].inputs.push(ChainInput {
            source_step_id: "first".into(),
            capture_name: "tok".into(),
            target: ChainInputTarget::Variable { name: "tok".into() },
        });
        project.collections[0].requests[1].url = format!("{origin}/{{{{tok}}}}");
        let chain_id = project.chains[0].id.clone();
        let reports = run_chain_with_report(
            &project,
            &chain_id,
            None,
            &MemorySecretStore::new(),
            options(&origin),
            pending(),
        )
        .await
        .unwrap();
        server.await.unwrap();
        assert!(reports[0].attempted);
        assert_eq!(reports[1].failure, Some(ChainFailure::MissingDependency));
        assert!(!reports[1].attempted);
    }

    #[test]
    fn v1_validate_chain_inputs_enforces_max_chain_steps() {
        let mut chain = RequestChain::new("Too long");
        for i in 0..=MAX_CHAIN_STEPS {
            chain.steps.push(ChainStep::new(format!("req-{i}")));
        }
        assert!(matches!(
            validate_chain_inputs(&chain),
            Err(ChainExecutionError::InvalidLength)
        ));
    }

    #[tokio::test]
    async fn pruned_unused_linked_capture_preserves_extraction_failure_rule_index() {
        let (origin, server) = serve_once(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        )
        .await;
        let mut project = fixture(&origin, &["only"]);
        project.chains[0].version = 1;
        let step = &mut project.chains[0].steps[0];
        step.depends_on = None;
        step.captures = vec![
            CaptureRule {
                name: "unused_link".into(),
                source: CaptureSource::LinkedJsonField {
                    pointer: "/unused".into(),
                },
                required: true,
                sensitive: true,
            },
            CaptureRule {
                name: "missing_val".into(),
                source: CaptureSource::JsonField {
                    pointer: "/missing".into(),
                },
                required: true,
                sensitive: false,
            },
        ];
        let chain_id = project.chains[0].id.clone();
        let reports = run_chain_with_report(
            &project,
            &chain_id,
            None,
            &MemorySecretStore::new(),
            options(&origin),
            pending(),
        )
        .await
        .unwrap();
        server.await.unwrap();
        assert!(matches!(
            reports[0].outcome,
            ChainStepOutcome::CheckFailed(ChainRunError::Capture(CaptureFailure::Extraction {
                rule_index: 1,
                ..
            }))
        ));
    }

    async fn serve_once(response: &'static str) -> (String, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = socket.read(&mut buf).await;
            let _ = socket.write_all(response.as_bytes()).await;
        });
        (origin, task)
    }
}

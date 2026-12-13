use anyhow::{Context, Result, bail};
use fastman_core::{
    ChainFailure, ChainRunOptions, ChainStepOutcome, OsSecretStore, ProjectStore,
    chain_runner::run_chain_interruptible, security::sanitize_terminal_line, validate_chain_run,
};
use serde_json::json;
use std::io::Write;
use std::path::Path;
use std::time::Duration;

pub(super) async fn run(mut args: impl Iterator<Item = String>) -> Result<i32> {
    let validate = match args.next().as_deref() {
        Some("list") => return list(args),
        Some("run") => false,
        Some("validate") => true,
        _ => bail!("Expected `chain list`, `chain validate`, or `chain run` (see --help)"),
    };
    let (mut project, mut chain, mut origin, mut environment, mut workspace) =
        (None, None, None, None, None);
    let mut timeout_ms = None;
    let mut report_path = None;
    let mut trusted_origins = Vec::new();
    let mut json_output = false;
    let mut fail_on_http_error = false;
    while let Some(flag) = args.next() {
        let target = match flag.as_str() {
            "--project" => &mut project,
            "--chain" => &mut chain,
            "--origin" => &mut origin,
            "--env" => &mut environment,
            "--workspace" => &mut workspace,
            "--timeout-ms" if !validate => &mut timeout_ms,
            "--report" if !validate => &mut report_path,
            "--trust-origin" => {
                trusted_origins.push(flag_value(&mut args)?);
                continue;
            }
            "--json" if !json_output => {
                json_output = true;
                continue;
            }
            "--fail-on-http-error" if !validate && !fail_on_http_error => {
                fail_on_http_error = true;
                continue;
            }
            _ => bail!("Unknown or repeated chain option (see --help)"),
        };
        if target.is_some() {
            bail!("Repeated chain option (see --help)");
        }
        *target = Some(flag_value(&mut args)?);
    }
    let project_id = project.context("Missing --project")?;
    let chain_id = chain.context("Missing --chain")?;
    let origin = origin.context("Missing --origin")?;
    let timeout_ms = timeout_ms
        .as_deref()
        .unwrap_or("300000")
        .parse::<u64>()
        .ok()
        .filter(|value| *value <= 300_000)
        .context("--timeout-ms must be an integer from 0 to 300000")?;
    let report_dest = report_path
        .as_deref()
        .map(validate_report_destination)
        .transpose()?;
    let project = load_project(workspace.as_deref(), &project_id)?;
    let env_id = environment
        .as_deref()
        .map(|name| project.find_environment_by_name_or_id(name))
        .transpose()
        .map_err(|_| anyhow::anyhow!("Environment not found or ambiguous"))?
        .map(|env| env.id.as_str());
    let options = ChainRunOptions {
        primary_origin: &origin,
        trusted_origins: &trusted_origins,
        timeout: Duration::from_millis(timeout_ms),
        fail_on_http_error,
    };
    let secrets = OsSecretStore::default();
    if validate {
        validate_chain_run(&project, &chain_id, env_id, &secrets, &options)?;
        if json_output {
            println!(
                "{}",
                json!({ "schema_version": 1, "exit_code": 0, "outcome": "valid", "steps": [] })
            );
        } else {
            println!("Chain validation passed");
        }
        return Ok(0);
    }
    let (cancel, cancelled) = tokio::sync::oneshot::channel();
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let signals = tokio::spawn(async move {
        if listen_for_interrupts(cancel, stop).await.is_err() {
            eprintln!("Could not listen for Ctrl-C");
        }
    });
    let reports = run_chain_interruptible(
        &project,
        &chain_id,
        env_id,
        &secrets,
        options,
        (wait_for_interrupt(cancelled), wait_for_interrupt(stopped)),
        (|_| async {}, |_, _| {}),
    )
    .await;
    signals.abort();
    let reports = reports?;
    let (outcome, exit_code) = summarize_run(&reports);
    let mut steps = Vec::new();
    for (index, report) in reports.iter().enumerate() {
        let state = match &report.outcome {
            ChainStepOutcome::Passed { .. } => "passed",
            ChainStepOutcome::RequestFailed | ChainStepOutcome::CheckFailed(_) => "failed",
            ChainStepOutcome::Disabled => "disabled",
            ChainStepOutcome::Skipped => "skipped",
        };
        let detail = match &report.outcome {
            ChainStepOutcome::CheckFailed(error) => Some(error.to_string()),
            _ => None,
        };
        if json_output || report_dest.is_some() {
            steps.push(json!({
                "index": index, "state": state, "failure": report.failure,
                "elapsed_ms": report.elapsed.as_millis(), "response": report.response, "detail": detail,
                "assertion_failures": report.assertion_failures,
                "completion_index": report.completion_index, "finalizer": report.finalizer,
            }));
        }
        if !json_output {
            print!(
                "{} {}: {state} · {} ms",
                if report.finalizer {
                    "Finalizer"
                } else {
                    "Step"
                },
                index + 1,
                report.elapsed.as_millis()
            );
            if let Some(response) = &report.response {
                print!(" · HTTP {}", response.status);
                if response.truncated {
                    print!(" · response truncated");
                }
            }
            if let Some(failure) = report.failure {
                print!(" · {failure:?}");
            }
            if let Some(detail) = detail {
                print!(" · {detail}");
            }
            println!();
            for failure in report.assertion_failures.iter().skip(1) {
                println!("  {failure}");
            }
        }
    }
    if json_output || report_dest.is_some() {
        let report = json!({
            "schema_version": 1, "exit_code": exit_code, "outcome": outcome, "steps": steps,
        });
        if let Some(path) = report_dest
            && let Err(error) = write_report_file(path, &report)
        {
            if json_output {
                println!(
                    "{}",
                    json!({
                        "schema_version": 1, "exit_code": 2, "outcome": outcome,
                        "error": error.to_string(), "steps": steps,
                    })
                );
            } else {
                eprintln!("Report error: {error}");
            }
            return Ok(2);
        }
        if json_output {
            println!("{report}");
        }
    }
    Ok(exit_code)
}

fn load_project(workspace: Option<&str>, project_id: &str) -> Result<fastman_core::Project> {
    ProjectStore::system_default()
        .and_then(|store| store.for_workspace(workspace.unwrap_or("default")))
        .and_then(|store| store.load(project_id))
        .map_err(|_| anyhow::anyhow!("Could not load or validate project"))
}

fn validate_report_destination(path: &str) -> Result<&Path> {
    let path = Path::new(path);
    if path.symlink_metadata().is_ok() {
        bail!("Report path already exists");
    }
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if !parent.is_dir() {
        bail!("Could not create report file");
    }
    Ok(path)
}

fn write_report_file(path: &Path, report: &serde_json::Value) -> Result<()> {
    if path.symlink_metadata().is_ok() {
        bail!("Report path already exists");
    }
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(parent)
        .map_err(|_| anyhow::anyhow!("Could not create report file"))?;
    writeln!(file, "{report}")
        .and_then(|()| file.as_file().sync_all())
        .map_err(|_| anyhow::anyhow!("Could not write report file"))?;
    file.persist_noclobber(path)
        .map_err(|_| anyhow::anyhow!("Could not publish report file"))?;
    Ok(())
}

fn summarize_run(reports: &[fastman_core::ChainStepReport]) -> (&'static str, i32) {
    let primary_failed = reports
        .iter()
        .any(|report| !report.finalizer && report.failure.is_some());
    let mut first_failure = None;
    let mut cancelled = false;
    for failure in reports
        .iter()
        .filter(|report| !primary_failed || !report.finalizer)
        .filter_map(|report| report.failure)
    {
        first_failure.get_or_insert(failure);
        if failure == ChainFailure::Cancelled {
            cancelled = true;
        }
    }
    let winning = if cancelled {
        Some(ChainFailure::Cancelled)
    } else {
        first_failure
    };
    let exit_code = match winning {
        None => 0,
        Some(ChainFailure::Policy) => 2,
        Some(
            ChainFailure::Transport
            | ChainFailure::RequestTimeout
            | ChainFailure::RunTimeout
            | ChainFailure::Cancelled,
        ) => 3,
        Some(ChainFailure::Assertion | ChainFailure::HttpStatusPolicy) => 4,
        Some(ChainFailure::Capture | ChainFailure::MissingDependency) => 5,
    };
    let outcome = match winning {
        None => "passed",
        Some(ChainFailure::Cancelled) => "cancelled",
        Some(_) => "failed",
    };
    (outcome, exit_code)
}

async fn wait_for_interrupt(signal: tokio::sync::oneshot::Receiver<()>) {
    if signal.await.is_err() {
        std::future::pending::<()>().await;
    }
}

async fn listen_for_interrupts(
    cancel: tokio::sync::oneshot::Sender<()>,
    stop: tokio::sync::oneshot::Sender<()>,
) -> std::io::Result<()> {
    #[cfg(unix)]
    let mut interrupts = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    #[cfg(windows)]
    let mut interrupts = tokio::signal::windows::ctrl_c()?;

    for event in [cancel, stop] {
        if interrupts.recv().await.is_some() {
            let _ = event.send(());
        }
    }
    Ok(())
}

fn list(mut args: impl Iterator<Item = String>) -> Result<i32> {
    let (mut project, mut workspace) = (None, None);
    let mut json_output = false;
    while let Some(flag) = args.next() {
        let target = match flag.as_str() {
            "--project" => &mut project,
            "--workspace" => &mut workspace,
            "--json" if !json_output => {
                json_output = true;
                continue;
            }
            _ => bail!("Unknown or repeated chain list option (see --help)"),
        };
        if target.is_some() {
            bail!("Repeated chain list option (see --help)");
        }
        *target = Some(flag_value(&mut args)?);
    }
    let project_id = project.context("Missing --project")?;
    let project = load_project(workspace.as_deref(), &project_id)?;
    if json_output {
        let chains: Vec<_> = project
            .chains
            .iter()
            .map(|c| json!({ "id": c.id, "name": c.name, "steps": c.steps.len() }))
            .collect();
        println!("{}", json!({ "chains": chains }));
    } else {
        for chain in &project.chains {
            println!(
                "{}\t{}\t{} steps",
                sanitize_terminal_line(&chain.id),
                sanitize_terminal_line(&chain.name),
                chain.steps.len()
            );
        }
    }
    Ok(0)
}

fn flag_value(args: &mut impl Iterator<Item = String>) -> Result<String> {
    args.next()
        .filter(|value| !value.starts_with("--") && !value.trim().is_empty())
        .context("Missing chain option value (see --help)")
}

#[cfg(test)]
mod tests {
    use super::summarize_run;
    use fastman_core::{ChainFailure, ChainStepOutcome, ChainStepReport};
    use std::time::Duration;

    fn report(index: usize, finalizer: bool, failure: Option<ChainFailure>) -> ChainStepReport {
        ChainStepReport {
            step_id: format!("s{index}"),
            definition_index: index,
            completion_index: index,
            finalizer,
            outcome: if failure.is_some() {
                ChainStepOutcome::RequestFailed
            } else {
                ChainStepOutcome::Passed { status: 200 }
            },
            failure,
            elapsed: Duration::ZERO,
            attempted: true,
            response: None,
            captures: Vec::new(),
            capture_types: Vec::new(),
            assertion_failures: Vec::new(),
        }
    }

    #[test]
    fn summarize_run_is_consistent_and_order_independent_for_cancellation() {
        let a_then_c = [
            report(0, false, Some(ChainFailure::Assertion)),
            report(1, false, Some(ChainFailure::Cancelled)),
        ];
        let c_then_a = [
            report(0, false, Some(ChainFailure::Cancelled)),
            report(1, false, Some(ChainFailure::Assertion)),
        ];
        assert_eq!(summarize_run(&a_then_c), ("cancelled", 3));
        assert_eq!(summarize_run(&c_then_a), ("cancelled", 3));

        // Primary failure still wins over a cancelled finalizer.
        let primary_fail_cleanup_cancel = [
            report(0, false, Some(ChainFailure::Assertion)),
            report(1, true, Some(ChainFailure::Cancelled)),
        ];
        assert_eq!(summarize_run(&primary_fail_cleanup_cancel), ("failed", 4));

        // Cancelled finalizer after passing primary reports cancelled.
        let primary_ok_cleanup_cancel = [
            report(0, false, None),
            report(1, true, Some(ChainFailure::Cancelled)),
        ];
        assert_eq!(summarize_run(&primary_ok_cleanup_cancel), ("cancelled", 3));
    }
}

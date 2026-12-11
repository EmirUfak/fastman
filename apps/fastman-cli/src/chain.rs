use anyhow::{Context, Result, bail};
use fastman_core::{
    ChainFailure, ChainRunOptions, ChainStepOutcome, OsSecretStore, ProjectStore,
    run_chain_with_report, security::sanitize_terminal_line, validate_chain_run,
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
    let report_file = report_path
        .as_deref()
        .map(|path| {
            let path = Path::new(path);
            if path.symlink_metadata().is_ok() {
                bail!("Report path already exists");
            }
            let parent = path
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty());
            tempfile::NamedTempFile::new_in(parent.unwrap_or(Path::new(".")))
                .map(|file| (file, path))
                .map_err(|_| anyhow::anyhow!("Could not create report file"))
        })
        .transpose()?;
    let project = ProjectStore::system_default()
        .and_then(|store| store.for_workspace(workspace.as_deref().unwrap_or("default")))
        .and_then(|store| store.load(&project_id))
        .map_err(|_| anyhow::anyhow!("Could not load or validate project"))?;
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
    let reports = run_chain_with_report(&project, &chain_id, env_id, &secrets, options, async {
        if tokio::signal::ctrl_c().await.is_err() {
            eprintln!("Could not listen for Ctrl-C");
        }
    })
    .await?;
    let mut exit_code = 0;
    let mut steps = Vec::new();
    for (index, report) in reports.iter().enumerate() {
        let state = match &report.outcome {
            ChainStepOutcome::Passed { .. } => "passed",
            ChainStepOutcome::RequestFailed | ChainStepOutcome::CheckFailed(_) => "failed",
            ChainStepOutcome::Disabled => "disabled",
            ChainStepOutcome::Skipped => "skipped",
        };
        if exit_code == 0
            && let Some(failure) = report.failure
        {
            exit_code = match failure {
                ChainFailure::Policy => 2,
                ChainFailure::Transport
                | ChainFailure::RequestTimeout
                | ChainFailure::RunTimeout
                | ChainFailure::Cancelled => 3,
                ChainFailure::Assertion | ChainFailure::HttpStatusPolicy => 4,
                ChainFailure::Capture | ChainFailure::MissingDependency => 5,
            };
        }
        let detail = match &report.outcome {
            ChainStepOutcome::CheckFailed(error) => Some(error.to_string()),
            _ => None,
        };
        if json_output || report_file.is_some() {
            steps.push(json!({
                "index": index, "state": state, "failure": report.failure,
                "elapsed_ms": report.elapsed.as_millis(), "response": report.response, "detail": detail,
                "assertion_failures": report.assertion_failures,
            }));
        }
        if !json_output {
            print!(
                "Step {}: {state} · {} ms",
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
    if json_output || report_file.is_some() {
        let outcome = if reports
            .iter()
            .any(|step| step.failure == Some(ChainFailure::Cancelled))
        {
            "cancelled"
        } else if exit_code == 0 {
            "passed"
        } else {
            "failed"
        };
        let report = json!({
            "schema_version": 1, "exit_code": exit_code, "outcome": outcome, "steps": steps,
        });
        if let Some((mut file, path)) = report_file {
            writeln!(file, "{report}")
                .and_then(|()| file.as_file().sync_all())
                .map_err(|_| anyhow::anyhow!("Could not write report file"))?;
            file.persist_noclobber(path)
                .map_err(|_| anyhow::anyhow!("Could not publish report file"))?;
        }
        if json_output {
            println!("{report}");
        }
    }
    Ok(exit_code)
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
    let project = ProjectStore::system_default()
        .and_then(|store| store.for_workspace(workspace.as_deref().unwrap_or("default")))
        .and_then(|store| store.load(&project_id))
        .map_err(|_| anyhow::anyhow!("Could not load or validate project"))?;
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
                chain.id,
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

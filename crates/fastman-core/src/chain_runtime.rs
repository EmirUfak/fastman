use crate::captures::{CaptureFailure, CapturedValue, MAX_CAPTURES, extract_captures};
use crate::{ChainStep, HttpResponse, Project, ResolvedVariables, SecretStore};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

/// Private state for one run. Never serialized, logged, or shared between runs.
#[derive(Clone)]
pub struct ChainRunContext {
    base: ResolvedVariables,
    captures: BTreeMap<String, RunCapture>,
    sources: BTreeMap<(String, String), Option<Arc<CapturedValue>>>,
}

#[derive(Clone)]
struct RunCapture {
    source_step_id: String,
    captured: Arc<CapturedValue>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainRunError {
    UnknownEnvironment,
    UnexpectedHttpStatus(u16),
    Capture(CaptureFailure),
    TooManyCaptures,
    DuplicateCapture,
}

impl fmt::Display for ChainRunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownEnvironment => {
                f.write_str("selected environment does not exist in this project")
            }
            Self::UnexpectedHttpStatus(status) => {
                write!(
                    f,
                    "unexpected HTTP {status}; add a status assertion if expected"
                )
            }
            Self::Capture(err) => err.fmt(f),
            Self::TooManyCaptures => write!(f, "run capture count exceeds {MAX_CAPTURES}"),
            Self::DuplicateCapture => f.write_str("step captured the same variable more than once"),
        }
    }
}

impl std::error::Error for ChainRunError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Capture(err) => err.source(),
            _ => None,
        }
    }
}

impl From<CaptureFailure> for ChainRunError {
    fn from(err: CaptureFailure) -> Self {
        Self::Capture(err)
    }
}

impl ChainRunContext {
    /// Snapshot base variables and the explicitly selected environment. `None` uses project only.
    pub fn new(
        project: &Project,
        env_id: Option<&str>,
        secret_store: &dyn SecretStore,
    ) -> Result<Self, ChainRunError> {
        if env_id.is_some_and(|id| project.find_environment(id).is_none()) {
            return Err(ChainRunError::UnknownEnvironment);
        }
        Ok(Self {
            base: project.resolve_variables(env_id, secret_store),
            captures: BTreeMap::new(),
            sources: BTreeMap::new(),
        })
    }

    /// Build inputs for the next request without altering the run snapshot.
    pub fn resolved_variables(&self) -> ResolvedVariables {
        let mut resolved = self.base.clone();
        for (name, entry) in &self.captures {
            insert_capture(&mut resolved, name.clone(), &entry.captured);
        }
        resolved
    }

    pub(crate) fn retain_sources(&mut self, sources: BTreeSet<(String, String)>) {
        self.sources = sources.into_iter().map(|key| (key, None)).collect();
    }

    pub(crate) fn bind_capture(
        &self,
        resolved: &mut ResolvedVariables,
        source: &crate::ChainInput,
        target: String,
    ) -> Option<()> {
        let captured = self
            .sources
            .get(&(source.source_step_id.clone(), source.capture_name.clone()))?
            .as_ref()?;
        insert_capture(resolved, target, captured);
        Some(())
    }

    pub fn capture_origin(&self, name: &str) -> Option<&str> {
        self.captures
            .get(name)
            .map(|entry| entry.source_step_id.as_str())
    }

    pub(crate) fn step_capture_type(
        &self,
        step_id: &str,
        name: &str,
    ) -> Option<crate::JsonValueType> {
        let captured = if self.capture_origin(name) == Some(step_id) {
            &self.captures.get(name)?.captured
        } else {
            self.sources
                .get(&(step_id.to_owned(), name.to_owned()))?
                .as_ref()?
        };
        Some(crate::JsonValueType::from(&captured.value))
    }

    /// Commit one executed step's captures atomically, only after assertions pass.
    pub fn apply_step_response(
        &mut self,
        step: &ChainStep,
        response: &HttpResponse,
    ) -> Result<(), ChainRunError> {
        crate::evaluate_assertions(&step.assertions, response).map_err(CaptureFailure::from)?;
        self.commit_step_captures(step, response)
    }

    pub(crate) fn commit_step_captures(
        &mut self,
        step: &ChainStep,
        response: &HttpResponse,
    ) -> Result<(), ChainRunError> {
        self.publish_captures(step, extract_captures(step, response)?)
    }

    pub(crate) fn publish_captures(
        &mut self,
        step: &ChainStep,
        staged: Vec<CapturedValue>,
    ) -> Result<(), ChainRunError> {
        let linked: BTreeSet<_> = step
            .captures
            .iter()
            .filter(|rule| matches!(rule.source, crate::CaptureSource::LinkedJsonField { .. }))
            .map(|rule| rule.name.as_str())
            .collect();
        let mut names = BTreeSet::new();
        let mut total = self.captures.len();
        for capture in &staged {
            if !names.insert(&capture.name) {
                return Err(ChainRunError::DuplicateCapture);
            }
            total += usize::from(
                !linked.contains(capture.name.as_str())
                    && !self.captures.contains_key(&capture.name),
            );
        }
        if total > MAX_CAPTURES {
            return Err(ChainRunError::TooManyCaptures);
        }
        for captured in staged {
            let captured = Arc::new(captured);
            if let Some(source) = self
                .sources
                .get_mut(&(step.id.clone(), captured.name.clone()))
            {
                *source = Some(Arc::clone(&captured));
            }
            if linked.contains(captured.name.as_str()) {
                continue;
            }
            self.captures.insert(
                captured.name.clone(),
                RunCapture {
                    source_step_id: step.id.clone(),
                    captured,
                },
            );
        }
        Ok(())
    }
}

fn insert_capture(resolved: &mut ResolvedVariables, name: String, capture: &CapturedValue) {
    let value = &capture.value;
    let text = value
        .as_str()
        .map_or_else(|| value.to_string(), str::to_owned);
    resolved.values.insert(name.clone(), text);
    resolved.unresolved_secrets.remove(&name);
    if capture.sensitive {
        resolved.secret_names.insert(name);
    } else {
        resolved.secret_names.remove(&name);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CaptureRule, CaptureSource, Environment, MemorySecretStore, SecretRef};

    fn step(names: impl IntoIterator<Item = String>) -> ChainStep {
        ChainStep {
            id: "login".into(),
            request_id: "request".into(),
            enabled: true,
            assertions: vec![],
            inputs: vec![],
            isolate_cookies: false,
            always_run: false,
            continue_on_failure: false,
            captures: names
                .into_iter()
                .map(|name| CaptureRule {
                    name,
                    source: CaptureSource::Header {
                        name: "token".into(),
                    },
                    required: true,
                    sensitive: true,
                })
                .collect(),
            ..ChainStep::new("request")
        }
    }

    fn response(token: &str) -> HttpResponse {
        HttpResponse {
            status: 200,
            reason: "OK".into(),
            ttfb_ms: 1,
            body_read_ms: 0,
            elapsed_ms: 1,
            final_url: "https://example.com/".into(),
            headers: vec![("Token".into(), token.into())],
            body: Vec::new(),
            decoded_bytes_observed: 0,
            captured_bytes: 0,
            truncated: false,
            transfer_limited: false,
            content_type: None,
            charset: None,
        }
    }

    #[test]
    fn snapshots_variables_and_overrides_unresolved_secrets() {
        let mut project = Project::new("API");
        project.variables.insert("host".into(), "base".into());
        project.secret_variables.insert(
            "token".into(),
            SecretRef::Keychain {
                key: "fixture-key".into(),
            },
        );
        let mut env = Environment::new("Test");
        env.variables.insert("host".into(), "environment".into());
        let env_id = env.id.clone();
        project.environments.push(env);
        let store = MemorySecretStore::new();
        let mut run = ChainRunContext::new(&project, Some(&env_id), &store).unwrap();
        project.environments.clear();
        assert_eq!(run.resolved_variables().values["host"], "environment");
        assert!(
            run.resolved_variables()
                .unresolved_secrets
                .contains_key("token")
        );
        run.apply_step_response(
            &step(["host".into(), "token".into()]),
            &response("captured"),
        )
        .unwrap();
        let variables = run.resolved_variables();
        assert_eq!(variables.values["host"], "captured");
        assert_eq!(variables.values["token"], "captured");
        assert!(variables.unresolved_secrets.is_empty());
        assert!(variables.secret_names.contains("token"));
        assert_eq!(run.capture_origin("token"), Some("login"));
        assert_eq!(
            ChainRunContext::new(&project, Some(&env_id), &store).err(),
            Some(ChainRunError::UnknownEnvironment)
        );
    }

    #[test]
    fn isolates_parallel_runs_and_projects() {
        let mut first = Project::new("First");
        first.variables.insert("token".into(), "first base".into());
        let mut second = Project::new("Second");
        second
            .variables
            .insert("token".into(), "second base".into());
        let store = MemorySecretStore::new();
        std::thread::scope(|scope| {
            for (project, token) in [(&first, "a"), (&first, "b"), (&second, "c")] {
                let store = &store;
                scope.spawn(move || {
                    let mut run = ChainRunContext::new(project, None, store).unwrap();
                    run.apply_step_response(&step(["token".into()]), &response(token))
                        .unwrap();
                    assert_eq!(run.resolved_variables().values["token"], token);
                });
            }
        });
        for project in [&first, &second] {
            let run = ChainRunContext::new(project, None, &store).unwrap();
            assert_eq!(run.resolved_variables().values, project.variables);
            assert_eq!(run.capture_origin("token"), None);
        }
    }

    #[test]
    fn rejects_oversized_and_duplicate_batches_atomically() {
        let project = Project::new("API");
        let mut run = ChainRunContext::new(&project, None, &MemorySecretStore::new()).unwrap();
        let full = step((0..MAX_CAPTURES).map(|i| format!("token_{i}")));
        run.apply_step_response(&full, &response("original"))
            .unwrap();
        assert_eq!(
            run.apply_step_response(&step(["token_0".into(), "extra".into()]), &response("new")),
            Err(ChainRunError::TooManyCaptures)
        );
        assert_eq!(
            run.apply_step_response(
                &step(["token_0".into(), "token_0".into()]),
                &response("new")
            ),
            Err(ChainRunError::DuplicateCapture)
        );
        assert!(
            run.apply_step_response(&step(["token_0".into()]), &response(&"a".repeat(17 * 1024)))
                .is_err()
        );
        assert_eq!(run.resolved_variables().values["token_0"], "original");
        assert_eq!(run.capture_origin("extra"), None);
    }
}

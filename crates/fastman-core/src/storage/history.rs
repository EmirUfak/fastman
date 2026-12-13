//! Workspace-local history. Only typed metadata crosses the persistence boundary.
use super::{DirLockGuard, ProjectStore, ensure_private_dir, sync_directory};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::{ErrorKind, Read, Write},
    path::{Path, PathBuf},
    time::{Duration, UNIX_EPOCH},
};
use uuid::Uuid;

pub const MAX_HISTORY_ROWS: usize = 1_000;
const MAX_HISTORY_BYTES: usize = 256 * 1024;
const MAX_AGE_MS: u64 = 30 * 24 * 60 * 60 * 1_000;
const VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HistoryMethod {
    Get,
    Head,
    Post,
    Put,
    Patch,
    Delete,
    Options,
    Trace,
    Connect,
    Other,
}

impl From<&str> for HistoryMethod {
    fn from(method: &str) -> Self {
        match method {
            "GET" => Self::Get,
            "HEAD" => Self::Head,
            "POST" => Self::Post,
            "PUT" => Self::Put,
            "PATCH" => Self::Patch,
            "DELETE" => Self::Delete,
            "OPTIONS" => Self::Options,
            "TRACE" => Self::Trace,
            "CONNECT" => Self::Connect,
            _ => Self::Other,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HistoryOutcome {
    Completed,
    Failed,
    TimedOut,
    Cancelled,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoryStep {
    pub chain_id: Uuid,
    pub step_id: Uuid,
    pub definition_index: usize,
    pub completion_index: usize,
    pub finalizer: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoryRecord {
    pub timestamp_ms: u64,
    pub project_id: Uuid,
    pub request_id: Uuid,
    pub step: Option<HistoryStep>,
    pub method: HistoryMethod,
    pub status: Option<u16>,
    pub elapsed_ms: u64,
    pub decoded_bytes: Option<usize>,
    pub outcome: HistoryOutcome,
    /// Local project file modification time; conservative change indicator.
    pub project_stamp: Option<u64>,
}

impl HistoryRecord {
    pub fn for_request(
        project_id: &str,
        request_id: &str,
        method: &str,
        elapsed: Duration,
    ) -> Option<Self> {
        Some(Self {
            timestamp_ms: now_ms(),
            project_id: canonical_id(project_id)?,
            request_id: canonical_id(request_id)?,
            step: None,
            method: method.into(),
            status: None,
            elapsed_ms: elapsed.as_millis().try_into().unwrap_or(u64::MAX),
            decoded_bytes: None,
            outcome: HistoryOutcome::Failed,
            project_stamp: None,
        })
    }
}

/// The store accepts legacy arbitrary IDs. Keep them out of history rather
/// than persisting user-controlled text or deriving an identifier from it.
pub fn canonical_id(id: &str) -> Option<Uuid> {
    let parsed = Uuid::parse_str(id).ok()?;
    (parsed.hyphenated().encode_lower(&mut Uuid::encode_buffer()) == id).then_some(parsed)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryStore(PathBuf);

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct HistoryTicket(Uuid);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HistoryFile {
    version: u32,
    generation: Uuid,
    enabled: bool,
    // Newest first, including across concurrent appends.
    records: Vec<HistoryRecord>,
}

pub struct HistorySnapshot {
    pub enabled: bool,
    pub records: Vec<HistoryRecord>,
}

impl ProjectStore {
    pub fn history(&self) -> HistoryStore {
        HistoryStore(self.root().join(".history"))
    }
}

fn now_ms() -> u64 {
    UNIX_EPOCH.elapsed().unwrap_or_default().as_millis() as u64
}

impl HistoryFile {
    fn empty() -> Self {
        Self {
            version: VERSION,
            generation: Uuid::new_v4(),
            enabled: true,
            records: Vec::new(),
        }
    }

    fn prune(&mut self, now: u64) {
        let cutoff = now.saturating_sub(MAX_AGE_MS);
        self.records.retain(|r| r.timestamp_ms >= cutoff);
        self.records
            .sort_by_key(|r| std::cmp::Reverse(r.timestamp_ms));
        self.records.truncate(MAX_HISTORY_ROWS);
    }

    fn encode(&mut self) -> Result<Vec<u8>> {
        let bytes = serde_json::to_vec(self)?;
        if bytes.len() <= MAX_HISTORY_BYTES {
            return Ok(bytes);
        }
        let mut size = bytes.len();
        while size > MAX_HISTORY_BYTES {
            let record = self.records.pop().expect("empty history fits");
            size -= serde_json::to_vec(&record)?.len() + usize::from(!self.records.is_empty());
        }
        Ok(serde_json::to_vec(self)?)
    }
}

impl HistoryStore {
    fn transaction<T>(&self, op: impl FnOnce(&mut HistoryFile) -> (T, bool)) -> Result<T> {
        if fs::symlink_metadata(&self.0).is_ok_and(|metadata| !metadata.is_dir()) {
            bail!("Workspace history path must be a directory");
        }
        ensure_private_dir(&self.0)?;
        let _lock = DirLockGuard::acquire(&self.0)?;
        let path = self.0.join("history.json");
        let (mut file, needs_replacement) = read_history(&path)?;
        let before = file.records.len();
        file.prune(now_ms());
        let pruned = before != file.records.len();
        let (result, changed) = op(&mut file);
        if needs_replacement || changed || pruned {
            let mut temp = tempfile::Builder::new()
                .prefix(".history-")
                .tempfile_in(&self.0)
                .context("Create temporary history")?;
            temp.write_all(&file.encode()?)?;
            temp.as_file().sync_all()?;
            temp.persist(&path).context("Replace workspace history")?;
            sync_directory(&self.0);
        }
        Ok(result)
    }

    pub fn begin(&self) -> Result<Option<HistoryTicket>> {
        self.transaction(|file| {
            (
                file.enabled.then_some(HistoryTicket(file.generation)),
                false,
            )
        })
    }

    pub fn append(&self, ticket: HistoryTicket, records: Vec<HistoryRecord>) -> Result<()> {
        if records.is_empty() {
            return Ok(());
        }
        self.transaction(|file| {
            if !file.enabled || ticket.0 != file.generation {
                return ((), false);
            }
            file.records
                .splice(..0, records.into_iter().rev().take(MAX_HISTORY_ROWS));
            file.prune(now_ms());
            ((), true)
        })
    }

    pub fn snapshot(&self) -> Result<HistorySnapshot> {
        self.transaction(|file| {
            (
                HistorySnapshot {
                    enabled: file.enabled,
                    records: file.records.clone(),
                },
                false,
            )
        })
    }

    pub fn clear(&self) -> Result<()> {
        self.transaction(|file| {
            // A crash during atomic replacement can leave a private staging file.
            let cleanup = (|| -> Result<()> {
                for entry in fs::read_dir(&self.0)? {
                    let entry = entry?;
                    if entry.file_name().to_string_lossy().starts_with(".history-")
                        && entry.file_type()?.is_file()
                    {
                        fs::remove_file(entry.path())?;
                    }
                }
                Ok(())
            })();
            file.records.clear();
            file.generation = Uuid::new_v4();
            (cleanup, true)
        })?
    }

    pub fn set_enabled(&self, enabled: bool) -> Result<()> {
        self.transaction(|file| {
            let changed = file.enabled != enabled;
            if changed {
                file.enabled = enabled;
                file.generation = Uuid::new_v4();
            }
            ((), changed)
        })
    }
}

fn read_history(path: &Path) -> Result<(HistoryFile, bool)> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if !metadata.is_file() => bail!("Workspace history must be a regular file"),
        Ok(_) => {}
        Err(error) if error.kind() == ErrorKind::NotFound => {
            return Ok((HistoryFile::empty(), true));
        }
        Err(error) => return Err(error).context("Inspect workspace history"),
    }
    let file = File::open(path).context("Open workspace history")?;
    if file.metadata()?.len() <= MAX_HISTORY_BYTES as u64 {
        let mut bytes = Vec::new();
        file.take((MAX_HISTORY_BYTES + 1) as u64)
            .read_to_end(&mut bytes)?;
        if bytes.len() <= MAX_HISTORY_BYTES
            && let Ok(history) = serde_json::from_slice::<HistoryFile>(&bytes)
            && history.version == VERSION
        {
            return Ok((history, false));
        }
    }
    // Corruption can erase the opt-out. Require an explicit opt-in to resume.
    Ok((
        HistoryFile {
            enabled: false,
            ..HistoryFile::empty()
        },
        true,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(timestamp_ms: u64) -> HistoryRecord {
        HistoryRecord {
            timestamp_ms,
            project_id: Uuid::new_v4(),
            request_id: Uuid::new_v4(),
            step: None,
            method: HistoryMethod::Get,
            status: None,
            elapsed_ms: 0,
            decoded_bytes: None,
            outcome: HistoryOutcome::Failed,
            project_stamp: None,
        }
    }

    #[test]
    fn count_retains_exact_boundary_and_newest_rows() {
        let now = now_ms();
        let mut file = HistoryFile::empty();
        for offset in 0..=MAX_HISTORY_ROWS as u64 {
            file.records.push(row(now - offset));
        }
        file.prune(now);
        assert_eq!(file.records.len(), MAX_HISTORY_ROWS);
        assert_eq!(file.records.last().unwrap().timestamp_ms, now - 999);
        assert!(serde_json::to_vec(&file).unwrap().len() <= MAX_HISTORY_BYTES);
    }

    #[test]
    fn age_keeps_boundary_and_expires_one_millisecond_earlier() {
        let now = now_ms();
        let cutoff = now - MAX_AGE_MS;
        let mut file = HistoryFile::empty();
        file.records = vec![row(cutoff - 1), row(cutoff), row(now)];
        file.prune(now);
        assert_eq!(file.records.len(), 2);
        assert_eq!(file.records[1].timestamp_ms, cutoff);
    }

    #[test]
    fn serialized_byte_cap_keeps_maximum_newest_rows() {
        let root = tempfile::tempdir().unwrap();
        let store = ProjectStore::at(root.path()).history();
        let ticket = store.begin().unwrap().unwrap();
        let now = now_ms();
        let records: Vec<_> = (0..MAX_HISTORY_ROWS)
            .map(|offset| {
                let mut row = row(now - offset as u64);
                row.step = Some(HistoryStep {
                    chain_id: Uuid::new_v4(),
                    step_id: Uuid::new_v4(),
                    definition_index: 127,
                    completion_index: 127,
                    finalizer: true,
                });
                row
            })
            .collect();
        store.append(ticket, records.clone()).unwrap();
        let saved = fs::read(store.0.join("history.json")).unwrap();
        assert!(saved.len() <= MAX_HISTORY_BYTES);
        let mut file: HistoryFile = serde_json::from_slice(&saved).unwrap();
        assert!(file.records.len() < MAX_HISTORY_ROWS);
        assert_eq!(file.records[0].request_id, records[0].request_id);
        assert_eq!(
            file.records.last().unwrap().timestamp_ms,
            now - (file.records.len() - 1) as u64
        );
        file.records.push(records[file.records.len()]);
        assert!(serde_json::to_vec(&file).unwrap().len() > MAX_HISTORY_BYTES);
    }

    #[test]
    fn clear_and_disable_invalidate_old_tickets_across_store_instances() {
        let root = tempfile::tempdir().unwrap();
        let store = ProjectStore::at(root.path()).history();
        let ticket = store.begin().unwrap().unwrap();
        store.append(ticket, vec![row(now_ms())]).unwrap();
        let staged = store.0.join(".history-interrupted");
        fs::copy(store.0.join("history.json"), &staged).unwrap();
        let reopened = ProjectStore::at(root.path()).history();
        reopened.clear().unwrap();
        assert!(!staged.exists());
        store.append(ticket, vec![row(now_ms())]).unwrap();
        assert!(reopened.snapshot().unwrap().records.is_empty());

        let ticket = reopened.begin().unwrap().unwrap();
        reopened.set_enabled(false).unwrap();
        let restarted = ProjectStore::at(root.path()).history();
        assert!(restarted.begin().unwrap().is_none());
        restarted.set_enabled(true).unwrap();
        store.append(ticket, vec![row(now_ms())]).unwrap();
        assert!(restarted.snapshot().unwrap().records.is_empty());
        restarted
            .append(restarted.begin().unwrap().unwrap(), vec![row(now_ms())])
            .unwrap();
        assert_eq!(restarted.snapshot().unwrap().records.len(), 1);
        restarted.set_enabled(false).unwrap();
        assert_eq!(restarted.snapshot().unwrap().records.len(), 1);
    }

    #[test]
    fn concurrent_appends_do_not_lose_rows_or_cross_workspaces() {
        let root = tempfile::tempdir().unwrap();
        let projects = ProjectStore::at(root.path());
        let workspace = projects.create_workspace("Other").unwrap();
        let other = projects.for_workspace(&workspace.id).unwrap().history();
        let store = projects.history();
        let ticket = store.begin().unwrap().unwrap();
        std::thread::scope(|scope| {
            for _ in 0..8 {
                let store = ProjectStore::at(root.path()).history();
                scope.spawn(move || {
                    for _ in 0..5 {
                        store.append(ticket, vec![row(now_ms())]).unwrap();
                    }
                });
            }
        });
        assert_eq!(store.snapshot().unwrap().records.len(), 40);
        assert!(other.snapshot().unwrap().records.is_empty());
        other.append(ticket, vec![row(now_ms())]).unwrap();
        assert!(other.snapshot().unwrap().records.is_empty());
    }

    #[test]
    fn malformed_unsupported_and_oversize_history_recover_disabled_without_touching_projects() {
        let root = tempfile::tempdir().unwrap();
        let projects = ProjectStore::at(root.path());
        let project = projects.create("Untouched").unwrap();
        let store = projects.history();
        let ticket = store.begin().unwrap().unwrap();
        let path = store.0.join("history.json");
        let unsupported = serde_json::to_vec(&HistoryFile {
            version: VERSION + 1,
            ..HistoryFile::empty()
        })
        .unwrap();
        for bytes in [
            b"broken".to_vec(),
            unsupported,
            vec![b' '; MAX_HISTORY_BYTES + 1],
        ] {
            fs::write(&path, bytes).unwrap();
            let recovered = store.snapshot().unwrap();
            assert!(!recovered.enabled);
            assert!(recovered.records.is_empty());
            assert!(fs::metadata(&path).unwrap().len() < MAX_HISTORY_BYTES as u64);
        }
        store.set_enabled(true).unwrap();
        store.append(ticket, vec![row(now_ms())]).unwrap();
        assert!(store.snapshot().unwrap().records.is_empty());
        assert_eq!(projects.load(&project.id).unwrap().name, "Untouched");
    }
}

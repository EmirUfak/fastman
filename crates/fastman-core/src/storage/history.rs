//! Workspace-local history. Only typed metadata crosses the persistence boundary.
use super::{
    DirLockGuard, LOCK_RETRY_INTERVAL, ProjectStore, enforce_private_file_perms,
    ensure_private_dir, sync_directory,
};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::{ErrorKind, Read, Write},
    path::{Path, PathBuf},
    thread,
    time::{Duration, UNIX_EPOCH},
};
use uuid::Uuid;

pub const MAX_HISTORY_ROWS: usize = 1_000;
const MAX_HISTORY_BYTES: usize = 256 * 1024;
const MAX_AGE_MS: u64 = 30 * 24 * 60 * 60 * 1_000;
const VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HistoryOutcome {
    Completed,
    Failed,
    TimedOut,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoryStep {
    pub chain_id: Uuid,
    pub step_id: Uuid,
    pub definition_index: usize,
    pub completion_index: usize,
    pub finalizer: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistorySnapshot {
    pub enabled: bool,
    pub records: Vec<HistoryRecord>,
    /// True when this read recovered from a malformed, oversized, or unsupported file.
    pub recovered: bool,
}

impl ProjectStore {
    pub fn history(&self) -> HistoryStore {
        HistoryStore(self.root().join(".history"))
    }
}

fn now_ms() -> u64 {
    UNIX_EPOCH
        .elapsed()
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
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
    fn transaction<T>(
        &self,
        strict_cleanup: bool,
        op: impl FnOnce(&mut HistoryFile, bool) -> (T, bool),
    ) -> Result<T> {
        if fs::symlink_metadata(&self.0).is_ok_and(|metadata| !metadata.is_dir()) {
            bail!("Workspace history path must be a directory");
        }
        ensure_private_dir(&self.0)?;
        let _lock = DirLockGuard::acquire(&self.0)?;
        // A crash during atomic replacement can leave a private staging file; sweep under lock.
        let cleanup = remove_staged_files(&self.0);
        let path = self.0.join("history.json");
        let (mut file, needs_replacement, recovered) = read_history(&path)?;
        let before = file.records.len();
        file.prune(now_ms());
        let pruned = before != file.records.len();
        let (result, changed) = op(&mut file, recovered);
        if needs_replacement || changed || pruned {
            let mut temp = tempfile::Builder::new()
                .prefix(".history-")
                .tempfile_in(&self.0)
                .context("Create temporary history")?;
            temp.write_all(&file.encode()?)?;
            temp.as_file().sync_data()?;
            persist_history(temp, &path)?;
            enforce_private_file_perms(&path);
            sync_directory(&self.0);
        }
        if strict_cleanup {
            cleanup?;
        }
        Ok(result)
    }

    pub fn begin(&self) -> Result<Option<HistoryTicket>> {
        self.transaction(false, |file, _| {
            (
                file.enabled.then_some(HistoryTicket(file.generation)),
                false,
            )
        })
    }

    /// Append attempted records in chronological (oldest-first) order.
    /// Newest records are retained first when enforcing retention limits.
    pub fn append(&self, ticket: HistoryTicket, mut records: Vec<HistoryRecord>) -> Result<()> {
        if records.is_empty() {
            return Ok(());
        }
        self.transaction(false, |file, _| {
            if !file.enabled || ticket.0 != file.generation {
                return ((), false);
            }
            records.reverse();
            if records.len() > MAX_HISTORY_ROWS {
                records.sort_by_key(|r| std::cmp::Reverse(r.timestamp_ms));
                records.truncate(MAX_HISTORY_ROWS);
            }
            file.records.splice(..0, records);
            file.prune(now_ms());
            ((), true)
        })
    }

    pub fn snapshot(&self) -> Result<HistorySnapshot> {
        self.transaction(false, |file, recovered| {
            (
                HistorySnapshot {
                    enabled: file.enabled,
                    records: file.records.clone(),
                    recovered,
                },
                false,
            )
        })
    }

    pub fn clear(&self) -> Result<()> {
        self.transaction(true, |file, _| {
            file.records.clear();
            file.generation = Uuid::new_v4();
            ((), true)
        })
    }

    pub fn set_enabled(&self, enabled: bool) -> Result<()> {
        self.transaction(false, |file, _| {
            let changed = file.enabled != enabled;
            if changed {
                file.enabled = enabled;
                file.generation = Uuid::new_v4();
            }
            ((), changed)
        })
    }
}

fn remove_staged_files(dir: &Path) -> Result<()> {
    let mut first_err = None;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_name().to_string_lossy().starts_with(".history-")
            && entry.file_type()?.is_file()
            && let Err(err) = fs::remove_file(entry.path())
            && first_err.is_none()
        {
            first_err = Some(err);
        }
    }
    match first_err {
        Some(err) => Err(err).context("Remove staged workspace history"),
        None => Ok(()),
    }
}

fn persist_history(mut temp: tempfile::NamedTempFile, path: &Path) -> Result<()> {
    for attempt in 0..5 {
        match temp.persist(path) {
            Ok(_) => return Ok(()),
            Err(err)
                if cfg!(windows)
                    && attempt < 4
                    && err.error.kind() == ErrorKind::PermissionDenied =>
            {
                temp = err.file;
                thread::sleep(LOCK_RETRY_INTERVAL);
            }
            Err(err) => return Err(err).context("Replace workspace history"),
        }
    }
    unreachable!("loop always returns on the final attempt")
}

fn read_history(path: &Path) -> Result<(HistoryFile, bool, bool)> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if !metadata.is_file() => bail!("Workspace history must be a regular file"),
        Ok(_) => {}
        Err(error) if error.kind() == ErrorKind::NotFound => {
            return Ok((HistoryFile::empty(), true, false));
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
            enforce_private_file_perms(path);
            return Ok((history, false, false));
        }
    }
    // Corruption can erase the opt-out. Require an explicit opt-in to resume.
    Ok((
        HistoryFile {
            enabled: false,
            ..HistoryFile::empty()
        },
        true,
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
        let mut unknown = serde_json::to_value(HistoryFile::empty()).unwrap();
        unknown["extra"] = serde_json::json!("unexpected");
        let unknown_bytes = serde_json::to_vec(&unknown).unwrap();
        for bytes in [
            b"broken".to_vec(),
            unsupported,
            unknown_bytes,
            vec![b' '; MAX_HISTORY_BYTES + 1],
        ] {
            fs::write(&path, bytes).unwrap();
            let recovered = store.snapshot().unwrap();
            assert!(!recovered.enabled);
            assert!(recovered.recovered);
            assert!(recovered.records.is_empty());
            assert!(fs::metadata(&path).unwrap().len() < MAX_HISTORY_BYTES as u64);
            let steady = store.snapshot().unwrap();
            assert!(!steady.recovered);
        }
        store.set_enabled(true).unwrap();
        store.append(ticket, vec![row(now_ms())]).unwrap();
        assert!(store.snapshot().unwrap().records.is_empty());
        assert_eq!(projects.load(&project.id).unwrap().name, "Untouched");
    }

    #[test]
    fn canonical_id_and_for_request_filter_noncanonical_ids_and_collapse_methods() {
        let id = Uuid::new_v4();
        let canonical = id.to_string();
        assert_eq!(canonical_id(&canonical), Some(id));
        assert_eq!(canonical_id(&canonical.to_ascii_uppercase()), None);
        assert_eq!(canonical_id(&id.simple().to_string()), None);
        assert_eq!(canonical_id(&format!("{{{canonical}}}")), None);
        assert_eq!(canonical_id("not-a-uuid"), None);

        let req_id = Uuid::new_v4().to_string();
        assert!(
            HistoryRecord::for_request(
                &canonical.to_ascii_uppercase(),
                &req_id,
                "GET",
                Duration::ZERO
            )
            .is_none()
        );
        assert!(
            HistoryRecord::for_request(&canonical, "legacy-id", "GET", Duration::ZERO).is_none()
        );
        let custom =
            HistoryRecord::for_request(&canonical, &req_id, "PURGE", Duration::from_millis(7))
                .unwrap();
        assert_eq!(custom.method, HistoryMethod::Other);
        assert_eq!(custom.elapsed_ms, 7);
        let lower = HistoryRecord::for_request(&canonical, &req_id, "get", Duration::ZERO).unwrap();
        assert_eq!(lower.method, HistoryMethod::Other);
    }

    #[test]
    fn append_over_cap_retains_newest_rows_regardless_of_input_order_and_preserves_ties() {
        let root = tempfile::tempdir().unwrap();
        let store = ProjectStore::at(root.path()).history();
        let ticket = store.begin().unwrap().unwrap();
        let now = now_ms();

        // Pass > MAX_HISTORY_ROWS in newest-first order; the newest row at index 0 must survive.
        let newest_first: Vec<_> = (0..=MAX_HISTORY_ROWS + 5)
            .map(|offset| row(now - offset as u64))
            .collect();
        store.append(ticket, newest_first.clone()).unwrap();
        let snap = store.snapshot().unwrap();
        assert_eq!(snap.records.len(), MAX_HISTORY_ROWS);
        assert_eq!(snap.records[0].request_id, newest_first[0].request_id);

        // Equal-timestamp rows passed oldest-first keep the latest row first.
        store.clear().unwrap();
        let ticket = store.begin().unwrap().unwrap();
        let first = row(now);
        let second = row(now);
        store.append(ticket, vec![first, second]).unwrap();
        let snap = store.snapshot().unwrap();
        assert_eq!(
            snap.records
                .iter()
                .map(|r| r.request_id)
                .collect::<Vec<_>>(),
            vec![second.request_id, first.request_id]
        );
    }

    #[test]
    fn snapshot_sweeps_orphaned_staging_files_and_rejects_non_regular_paths() {
        let root = tempfile::tempdir().unwrap();
        let store = ProjectStore::at(root.path()).history();
        store.begin().unwrap();
        let orphan = store.0.join(".history-orphaned");
        fs::write(&orphan, b"stale").unwrap();
        store.snapshot().unwrap();
        assert!(!orphan.exists());

        // Non-directory at `.history` is rejected.
        let file_root = tempfile::tempdir().unwrap();
        fs::write(file_root.path().join(".history"), b"not-a-dir").unwrap();
        assert!(
            ProjectStore::at(file_root.path())
                .history()
                .snapshot()
                .is_err()
        );

        // Directory at `history.json` is rejected.
        let dir_root = tempfile::tempdir().unwrap();
        let dir_store = ProjectStore::at(dir_root.path()).history();
        fs::create_dir_all(dir_store.0.join("history.json")).unwrap();
        assert!(dir_store.snapshot().is_err());
    }

    #[cfg(unix)]
    #[test]
    fn history_enforces_private_unix_permissions_and_rejects_symlinks() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let root = tempfile::tempdir().unwrap();
        let store = ProjectStore::at(root.path()).history();
        store.begin().unwrap();
        let file_path = store.0.join("history.json");
        assert_eq!(
            fs::metadata(&store.0).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&file_path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // Broad permissions on an existing valid history file are tightened on next read.
        fs::set_permissions(&file_path, fs::Permissions::from_mode(0o644)).unwrap();
        store.snapshot().unwrap();
        assert_eq!(
            fs::metadata(&file_path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // Symlink at `.history` is rejected.
        let target = tempfile::tempdir().unwrap();
        let link_root = tempfile::tempdir().unwrap();
        symlink(target.path(), link_root.path().join(".history")).unwrap();
        assert!(
            ProjectStore::at(link_root.path())
                .history()
                .snapshot()
                .is_err()
        );

        // Symlink at `history.json` is rejected.
        let link_file_root = tempfile::tempdir().unwrap();
        let link_store = ProjectStore::at(link_file_root.path()).history();
        fs::create_dir_all(&link_store.0).unwrap();
        let external = target.path().join("other.json");
        fs::write(&external, b"{}").unwrap();
        symlink(&external, link_store.0.join("history.json")).unwrap();
        assert!(link_store.snapshot().is_err());
    }
}

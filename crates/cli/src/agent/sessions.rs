use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions, TryLockError},
    io::Read,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Session {
    pub session_id: String,
    pub copilot_home: PathBuf,
    pub cwd: PathBuf,
}

#[derive(Default)]
pub(super) struct Sessions(BTreeMap<String, Session>);

impl Sessions {
    pub fn load(path: &Path) -> Result<Self> {
        let mut raw = Vec::new();
        File::open(path)?.take(65537).read_to_end(&mut raw)?;
        ensure!(raw.len() <= 65536, "session allowlist exceeds 64 KiB");
        let entries: Vec<Session> =
            serde_json::from_slice(&raw).context("reading session allowlist")?;
        ensure!(
            (1..=100).contains(&entries.len()),
            "expected 1..100 allowed sessions"
        );
        let mut sessions = BTreeMap::new();
        for mut session in entries {
            ensure!(
                atomik_worker::valid_session_id(&session.session_id),
                "expected a full canonical session UUID"
            );
            for path in [&mut session.copilot_home, &mut session.cwd] {
                ensure!(path.is_absolute(), "session paths must be absolute");
                *path = path
                    .canonicalize()
                    .context("locating allowed session directory")?;
                ensure!(path.is_dir(), "session path is not a directory");
            }
            ensure!(
                sessions
                    .insert(session.session_id.clone(), session)
                    .is_none(),
                "duplicate allowed session"
            );
        }
        Ok(Self(sessions))
    }

    pub fn get(&self, id: &str) -> Result<&Session> {
        self.0
            .get(id)
            .context("session is not in this host's operator allowlist")
    }
}

impl Session {
    pub fn lock(&self) -> Result<Option<File>> {
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(
                self.copilot_home
                    .join(format!(".atomik-{}.lock", self.session_id)),
            )?;
        match lock.try_lock() {
            Ok(()) => Ok(Some(lock)),
            Err(TryLockError::WouldBlock) => Ok(None),
            Err(TryLockError::Error(error)) => Err(error).context("locking the Copilot session"),
        }
    }

    pub fn require_local_history(&self) -> Result<PathBuf> {
        let expected = self
            .copilot_home
            .join("session-state")
            .join(&self.session_id)
            .join("events.jsonl");
        let history = expected
            .canonicalize()
            .context("bound session history is missing; refusing a fresh or remote fallback")?;
        ensure!(
            history == expected && history.is_file(),
            "session history must be the exact local file, not a redirected session"
        );
        Ok(history
            .parent()
            .context("missing session history directory")?
            .to_owned())
    }

    pub fn attach_history(&self, home: &Path) -> Result<()> {
        let history = self.require_local_history()?;
        let state = home.join(".copilot").join("session-state");
        std::fs::create_dir_all(&state)?;
        let link = state.join(&self.session_id);
        #[cfg(windows)]
        std::os::windows::fs::symlink_dir(&history, &link).context(
            "linking only the approved history; Windows directory symlink permission is required",
        )?;
        #[cfg(unix)]
        std::os::unix::fs::symlink(&history, &link)
            .context("linking only the approved session history")?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn explicit_sessions_share_locks_but_never_guess_missing_history() -> Result<()> {
        let root = tempfile::tempdir()?;
        let id = "f507f5ca-200f-40b5-8a6d-1ae55d9d6283";
        let file = root.path().join("sessions.json");
        let entry = json!({"session_id":id,"copilot_home":root.path(),"cwd":root.path()});
        std::fs::write(&file, serde_json::to_vec(&json!([entry]))?)?;
        let first = Sessions::load(&file)?;
        let second = Sessions::load(&file)?;
        assert!(first.get("f507f5ca").is_err());
        let session = first.get(id)?;
        assert!(session.require_local_history().is_err());
        let lock = session.lock()?.unwrap();
        assert!(second.get(id)?.lock()?.is_none());
        drop(lock);
        assert!(second.get(id)?.lock()?.is_some());
        std::fs::write(&file, serde_json::to_vec(&json!([entry, entry]))?)?;
        assert!(Sessions::load(&file).is_err());
        Ok(())
    }
}

use std::{
    io::ErrorKind,
    path::{Path, PathBuf},
    time::Duration,
};

use hmac::{Hmac, Mac};
use rusqlite::{Connection, OpenFlags};
use serde::Serialize;
use sha2::Sha256;

use crate::{MasterKey, SCHEMA_VERSION, crypto};

// Each wire message is two 32-byte fields: nonce + caller MAC, or file tag + gateway MAC.
pub const FRAME_LEN: usize = 64;
const REQUEST: &[u8] = b"atomik/doctor/request/v1\0";
const FILE: &[u8] = b"atomik/doctor/file/v1\0";
const REPLY: &[u8] = b"atomik/doctor/reply/v1\0";
type Mac256 = Hmac<Sha256>;

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistryIssue {
    Absent,
    Unreadable,
    UnsupportedSchema,
    WrongKey,
}

impl From<rusqlite::Error> for RegistryIssue {
    fn from(_: rusqlite::Error) -> Self {
        Self::Unreadable
    }
}

fn read_current<T>(
    path: &Path,
    key: &MasterKey,
    read: impl FnOnce(&Path, &Connection) -> rusqlite::Result<T>,
) -> Result<T, RegistryIssue> {
    // Registry::connect passes the original name to SQLite. Never attest a literal file
    // whose name SQLite would instead interpret as an in-memory database or a URI.
    let name = path.as_os_str().as_encoded_bytes();
    if name == b":memory:" || name.starts_with(b"file:") {
        return Err(RegistryIssue::Unreadable);
    }
    let path = path.canonicalize().map_err(|e| match e.kind() {
        ErrorKind::NotFound => RegistryIssue::Absent,
        _ => RegistryIssue::Unreadable,
    })?;
    if !path.is_file() {
        return Err(RegistryIssue::Unreadable);
    }
    let mut db = Connection::open_with_flags(
        &path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    db.busy_timeout(Duration::from_millis(500))?;
    let tx = db.transaction()?;
    let version: i64 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if version != i64::from(SCHEMA_VERSION) {
        return Err(RegistryIssue::UnsupportedSchema);
    }
    let matches: bool = tx.query_row(
        "SELECT tag = ?1 FROM registry_key",
        [key.registry_tag().as_slice()],
        |r| r.get(0),
    )?;
    if !matches {
        return Err(RegistryIssue::WrongKey);
    }
    Ok(read(&path, &tx)?)
}

/// Identity is the local canonical path, not an inode or a content hash. Symlinks resolve;
/// hard-link aliases can differ, and replacement at the same path is not distinguished.
/// Like deliveries, the gateway resolves its configured database afresh for each probe.
pub struct Inspection {
    path: PathBuf,
    key: MasterKey,
    pub accepted_signed_event: bool,
}

impl Inspection {
    pub fn read(
        path: &Path,
        key: MasterKey,
        listener_id: Option<&str>,
    ) -> Result<Self, RegistryIssue> {
        let (path, accepted_signed_event) = read_current(path, &key, |path, db| {
            // Only a verified, matched delivery commits an events row (not a received audit).
            let exists = match listener_id {
                Some(id) => db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM events WHERE listener_id=?1)",
                    [id],
                    |r| r.get(0),
                )?,
                None => db.query_row("SELECT EXISTS(SELECT 1 FROM events)", [], |r| r.get(0))?,
            };
            Ok((path.to_owned(), exists))
        })?;
        Ok(Self {
            path,
            key,
            accepted_signed_event,
        })
    }

    pub fn challenge(&self, port: u16) -> crate::Result<Challenge> {
        let nonce = crypto::random::<32>()?;
        Ok(Challenge {
            request: frame(&nonce, mac(&self.key, REQUEST, port, &nonce)),
            file: file_mac(&self.key, port, &nonce, &self.path),
            reply: mac(&self.key, REPLY, port, &nonce),
        })
    }
}

fn mac(key: &MasterKey, domain: &[u8], port: u16, nonce: &[u8]) -> Mac256 {
    let mut mac = key.mac(domain);
    mac.update(&port.to_be_bytes());
    mac.update(nonce);
    mac
}

fn file_mac(key: &MasterKey, port: u16, nonce: &[u8], path: &Path) -> Mac256 {
    let mut mac = mac(key, FILE, port, nonce);
    mac.update(path.as_os_str().as_encoded_bytes());
    mac
}

fn frame(first: &[u8], mac: Mac256) -> [u8; FRAME_LEN] {
    let mut bytes = [0; FRAME_LEN];
    bytes[..32].copy_from_slice(first);
    bytes[32..].copy_from_slice(&mac.finalize().into_bytes());
    bytes
}

pub struct Challenge {
    pub request: [u8; FRAME_LEN],
    file: Mac256,
    reply: Mac256,
}

impl Challenge {
    /// `Some(false)` is an authenticated different file, not just an invalid response.
    pub fn verify(self, response: &[u8; FRAME_LEN]) -> Option<bool> {
        let (file, signature) = response.split_at(32);
        let mut reply = self.reply;
        reply.update(file);
        reply.verify_slice(signature).ok()?;
        Some(self.file.verify_slice(file).is_ok())
    }
}

pub(crate) fn answer(
    path: &Path,
    key: &MasterKey,
    port: u16,
    request: &[u8; FRAME_LEN],
) -> Option<[u8; FRAME_LEN]> {
    let (nonce, signature) = request.split_at(32);
    mac(key, REQUEST, port, nonce)
        .verify_slice(signature)
        .ok()?;
    read_current(path, key, |path, _| {
        let file = file_mac(key, port, nonce, path).finalize().into_bytes();
        let mut reply = mac(key, REPLY, port, nonce);
        reply.update(&file);
        Ok(frame(&file, reply))
    })
    .ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Registry, generate_key};

    #[test]
    fn proof_rejects_replay_tampering_and_forwarding_and_rechecks_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("registry.db");
        let key = MasterKey::from_hex(&generate_key().unwrap()).unwrap();
        let registry = Registry::open(&path, key.clone()).unwrap();
        let inspection = Inspection::read(&path, key, None).unwrap();
        let first = inspection.challenge(8787).unwrap();
        let request = first.request;
        let proof = registry.answer_probe(8787, &request).unwrap();
        assert!(registry.answer_probe(8788, &request).is_none());
        assert_eq!(inspection.challenge(8787).unwrap().verify(&proof), None);
        let mut tampered = proof;
        tampered[0] ^= 1;
        assert_eq!(first.verify(&tampered), None);

        std::fs::remove_file(&path).unwrap();
        assert!(registry.answer_probe(8787, &request).is_none());
        assert!(!path.exists());
    }
}

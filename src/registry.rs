//! What exists and what runs, on disk (the daemon keeps no state):
//! `<state>/<project id>/sandbox.json` per project, `<state>/<project id>/sessions/<id>.json` per running session.
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{fsx, paths};

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Sandbox {
    pub project: PathBuf,
    /// "mount" | "clone"
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clone_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clone_name: Option<String>,
    pub first_start: u64,
    pub last_start: u64,
    pub last_backend: String,
    pub last_harness: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SessionEntry {
    pub id: String,
    pub pid: u32,
    pub socket: PathBuf,
    pub project: PathBuf,
    pub harness: String,
    pub backend: String,
    pub started: u64,
    pub detached: bool,
    /// a PTY session (attachable); else stdio
    pub tty: bool,
}

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn sup_dir() -> Result<PathBuf> {
    let d = paths::runtime_dir()?.join("sup");
    fsx::private_dir(&d)?;
    Ok(d)
}

/// Record a start in the project's sandbox.json.
pub fn touch_sandbox(key: &Path, project: &Path, backend: &str, harness: &str, clone: Option<(&str, &str)>) -> Result<()> {
    let f = key.join("sandbox.json");
    let mut s: Sandbox = std::fs::read(&f).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    let t = now();
    if s.first_start == 0 {
        s.first_start = t;
    }
    s.project = project.to_path_buf();
    if s.kind.is_empty() {
        s.kind = "mount".into();
    }
    if let Some((url, name)) = clone {
        s.kind = "clone".into();
        s.clone_url = Some(url.into());
        s.clone_name = Some(name.into());
    }
    s.last_start = t;
    s.last_backend = backend.into();
    s.last_harness = harness.into();
    std::fs::create_dir_all(key)?;
    fsx::write_atomic(&f, serde_json::to_string_pretty(&s)?.as_bytes())?;
    Ok(())
}

pub fn read_sandbox(key: &Path) -> Option<Sandbox> {
    serde_json::from_slice(&std::fs::read(key.join("sandbox.json")).ok()?).ok()
}

pub fn write_session(key: &Path, e: &SessionEntry) -> Result<()> {
    let d = key.join("sessions");
    std::fs::create_dir_all(&d)?;
    fsx::write_atomic(&d.join(format!("{}.json", e.id)), serde_json::to_vec(e)?.as_slice())?;
    Ok(())
}

pub fn remove_session(key: &Path, id: &str) {
    let _ = std::fs::remove_file(key.join("sessions").join(format!("{id}.json")));
}

/// Every project state dir (a 16-hex name under the state root).
pub fn keys() -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = std::fs::read_dir(paths::state_root())
        .map(|rd| {
            rd.flatten()
                .filter(|e| {
                    let n = e.file_name().to_string_lossy().into_owned();
                    n.len() == 16 && n.bytes().all(|b| b.is_ascii_hexdigit()) && e.file_type().is_ok_and(|t| t.is_dir())
                })
                .map(|e| e.path())
                .collect()
        })
        .unwrap_or_default();
    out.sort();
    out
}

fn alive(pid: u32) -> bool {
    pid > 0 && (unsafe { libc::kill(pid as i32, 0) } == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM))
}

/// Ask a supervisor something on its control socket.
pub fn ask(socket: &Path, op: Value, timeout: Duration) -> Result<Value> {
    let s = UnixStream::connect(socket)?;
    s.set_read_timeout(Some(timeout))?;
    let mut c = crate::rpc::Conn::new(s);
    c.send(&op)?;
    let line = c.read_line()?.ok_or_else(|| anyhow::anyhow!("no answer"))?;
    Ok(serde_json::from_str(&line)?)
}

/// Running: the supervisor lives and answers on its socket.
pub fn running(e: &SessionEntry) -> bool {
    alive(e.pid) && ask(&e.socket, json!({"op": "ping"}), Duration::from_secs(2)).is_ok_and(|v| v["id"] == e.id)
}

/// (key, entry, running) of every session entry.
pub fn sessions() -> Vec<(PathBuf, SessionEntry, bool)> {
    let mut out = Vec::new();
    for k in keys() {
        let Ok(rd) = std::fs::read_dir(k.join("sessions")) else { continue };
        for e in rd.flatten() {
            if e.path().extension().is_some_and(|x| x == "json") {
                if let Some(s) = std::fs::read(e.path()).ok().and_then(|b| serde_json::from_slice::<SessionEntry>(&b).ok()) {
                    let r = running(&s);
                    out.push((k.clone(), s, r));
                }
            }
        }
    }
    out.sort_by_key(|(_, s, _)| s.started);
    out
}

pub fn find_session(id: &str) -> Option<(PathBuf, SessionEntry)> {
    sessions().into_iter().find(|(_, s, r)| *r && s.id == id).map(|(k, s, _)| (k, s))
}

/// Bytes in a tree, not following symlinks.
pub fn du(p: &Path) -> u64 {
    let Ok(m) = std::fs::symlink_metadata(p) else { return 0 };
    if !m.is_dir() {
        return m.len();
    }
    std::fs::read_dir(p).map(|rd| rd.flatten().map(|e| du(&e.path())).sum::<u64>()).unwrap_or(0) + m.len()
}

//! `agentbox supervisor`: one per session, in its own process session, started by the daemon.
//! Holds the PTY (or the client's stdio), the guard, the proxy and the sandbox, a control socket and
//! its registry entry. A daemon restart does not touch it.
//!
//! Control socket (`<runtime>/sup/<id>.sock`), one JSON line per request:
//! `ping`, `wait` (answers `{"exit": code}` at the end; an open `wait` is a client),
//! `attach` (answers `{"ok":true}`, then the connection is a raw byte stream: scrollback, then live
//! output; input goes to the PTY), `resize {rows, cols}`, `detach`, `stop`.
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::fd::{AsFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::registry::{self, SessionEntry};
use crate::rpc;
use crate::start::{self, StartArgs};

/// How long a session waits for its first client before it stops (not detached).
pub const FIRST_CLIENT: Duration = Duration::from_secs(30);
const SCROLLBACK: usize = 256 << 10;

/// What the daemon hands a new supervisor (env `AGENTBOX_SUPERVISOR`).
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Params {
    pub args: StartArgs,
    pub tty: bool,
    pub rows: u16,
    pub cols: u16,
    pub detach: bool,
    /// clone this repo first (`run --repo`)
    pub repo: Option<String>,
    pub name: Option<String>,
    pub branch: Option<String>,
}

#[derive(Default)]
struct Shared {
    scrollback: Vec<u8>,
    streams: Vec<(u64, UnixStream)>,
    next_stream: u64,
    /// open `wait` connections and attach streams
    clients: usize,
    had_client: bool,
    detached: bool,
    exit: Option<i32>,
}

struct Sup {
    sh: Mutex<Shared>,
    cv: Condvar,
    master: Option<OwnedFd>,
    entry: Mutex<SessionEntry>,
    key: PathBuf,
}

impl Sup {
    fn client_left(&self) {
        let mut s = self.sh.lock().unwrap();
        s.clients -= 1;
        if s.clients == 0 && !s.detached && s.exit.is_none() {
            drop(s);
            crate::signals::stop(libc::SIGTERM); // a session that is not detached ends with its last client
        }
    }
    fn client_came(&self) {
        let mut s = self.sh.lock().unwrap();
        s.clients += 1;
        s.had_client = true;
        drop(s);
        self.cv.notify_all();
    }
    fn set_detached(&self) {
        self.sh.lock().unwrap().detached = true;
        let mut e = self.entry.lock().unwrap();
        e.detached = true;
        let _ = registry::write_session(&self.key, &e);
    }
}

fn result(fd3: &mut Option<std::fs::File>, v: Value) {
    if let Some(mut f) = fd3.take() {
        let _ = writeln!(f, "{v}");
    }
}

pub fn main() -> Result<i32> {
    crate::signals::install();
    let p: Params = serde_json::from_str(&std::env::var("AGENTBOX_SUPERVISOR").context("started by the daemon only")?)?;
    // fd 3: the daemon reads one result line from it
    let mut fd3 = Some(unsafe { std::fs::File::from_raw_fd(3) });
    match run(p, &mut fd3) {
        Ok(code) => Ok(code),
        Err(e) => {
            let data = match e.downcast_ref::<crate::approval::NotApproved>() {
                Some(n) => json!({"kind": rpc::NOT_APPROVED, "path": n.0}),
                None => json!({"kind": rpc::REFUSED}),
            };
            if fd3.is_some() {
                result(&mut fd3, json!({"error": start::err_text(&e), "data": data}));
                Ok(2)
            } else {
                Err(e)
            }
        }
    }
}

fn open_pty(rows: u16, cols: u16) -> Result<OwnedFd> {
    use rustix::pty::{grantpt, openpt, ptsname, unlockpt, OpenptFlags};
    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC)?;
    grantpt(&master)?;
    unlockpt(&master)?;
    let name = ptsname(&master, Vec::new())?;
    // no controlling terminal: the PTY's signals (^C) never reach the supervisor
    let slave = rustix::fs::open(name.as_c_str(), rustix::fs::OFlags::RDWR | rustix::fs::OFlags::NOCTTY, rustix::fs::Mode::empty())?;
    resize(&master, rows, cols);
    rustix::stdio::dup2_stdin(&slave)?;
    rustix::stdio::dup2_stdout(&slave)?;
    rustix::stdio::dup2_stderr(&slave)?;
    Ok(master)
}

fn resize(master: &impl AsFd, rows: u16, cols: u16) {
    if rows > 0 && cols > 0 {
        let _ = rustix::termios::tcsetwinsize(master, rustix::termios::Winsize { ws_row: rows, ws_col: cols, ws_xpixel: 0, ws_ypixel: 0 });
    }
}

fn run(p: Params, fd3: &mut Option<std::fs::File>) -> Result<i32> {
    let master = if p.tty { Some(open_pty(p.rows, p.cols)?) } else { None };
    let mut args = p.args.clone();
    let mut clone = None;
    if let Some(url) = &p.repo {
        let (dir, name) = crate::clone::ensure(url, p.name.as_deref(), p.branch.as_deref())?;
        args.dir = dir;
        clone = Some((crate::clone::https_url(url), name));
    }
    let prep = start::prepare(&args, false)?;
    let key = prep.s.key();
    if prep.s.backend == "seatbelt" && p.tty {
        let _ = rustix::process::ioctl_tiocsctty(std::io::stdin()); // job control as in a terminal
    }
    let id = crate::fsx::token_hex(6);
    let socket = registry::sup_dir()?.join(format!("{id}.sock"));
    let listener = rpc::bind(&socket)?;
    let entry = SessionEntry {
        id: id.clone(),
        pid: std::process::id(),
        socket: socket.clone(),
        project: prep.s.project.clone(),
        harness: prep.s.harness.name().into(),
        backend: prep.s.backend.clone(),
        started: registry::now(),
        detached: p.detach,
        tty: p.tty,
    };
    registry::touch_sandbox(&key, &prep.s.project, &prep.s.backend, prep.s.harness.name(), clone.as_ref().map(|(u, n)| (u.as_str(), n.as_str())))?;
    registry::write_session(&key, &entry)?;
    let sup = Arc::new(Sup {
        sh: Mutex::new(Shared { detached: p.detach, ..Default::default() }),
        cv: Condvar::new(),
        master,
        entry: Mutex::new(entry),
        key: key.clone(),
    });
    if let Some(m) = &sup.master {
        let m = m.try_clone()?;
        let s = sup.clone();
        std::thread::spawn(move || pump(m, s));
    }
    {
        let s = sup.clone();
        std::thread::spawn(move || {
            for c in listener.incoming().flatten() {
                if rpc::same_user(&c) {
                    let s = s.clone();
                    std::thread::spawn(move || control(c, s));
                }
            }
        });
    }
    result(fd3, json!({"id": id, "socket": socket}));
    // not detached: the sandbox starts once its client is there (no output or exit code is missed)
    let started = p.detach || {
        let sh = sup.sh.lock().unwrap();
        let (sh, _) = sup.cv.wait_timeout_while(sh, FIRST_CLIENT, |s| !s.had_client).unwrap();
        sh.had_client
    };
    let code = if !started {
        2
    } else {
        match start::run(&prep, &start::Stdio::default()) {
        Ok(c) => c,
            Err(e) => {
                eprintln!("agentbox: {}", start::err_text(&e));
                2
            }
        }
    };
    let code = crate::signals::signaled().map(|s| 128 + s).unwrap_or(code);
    std::thread::sleep(Duration::from_millis(150)); // the PTY's last output reaches the clients
    registry::remove_session(&key, &id);
    let _ = std::fs::remove_file(&socket);
    {
        let mut sh = sup.sh.lock().unwrap();
        sh.exit = Some(code);
        for (_, st) in sh.streams.drain(..) {
            let _ = st.shutdown(std::net::Shutdown::Both);
        }
    }
    sup.cv.notify_all();
    std::thread::sleep(Duration::from_millis(100)); // the waiters send the exit code
    Ok(code)
}

/// PTY output: into the scrollback and to every attached stream.
fn pump(master: OwnedFd, s: Arc<Sup>) {
    let mut f = std::fs::File::from(master);
    let mut buf = [0u8; 16384];
    loop {
        let n = match f.read(&mut buf) {
            Ok(0) | Err(_) => return,
            Ok(n) => n,
        };
        let mut sh = s.sh.lock().unwrap();
        sh.scrollback.extend_from_slice(&buf[..n]);
        let over = sh.scrollback.len().saturating_sub(SCROLLBACK);
        if over > 0 {
            sh.scrollback.drain(..over);
        }
        // a dead stream is dropped here; its reader thread counts the client as gone
        sh.streams.retain_mut(|(_, st)| st.write_all(&buf[..n]).is_ok());
    }
}

fn control(c: UnixStream, s: Arc<Sup>) {
    let mut conn = rpc::Conn::new(c);
    let Ok(Some(line)) = conn.read_line() else { return };
    let req: Value = serde_json::from_str(&line).unwrap_or(Value::Null);
    let id = s.entry.lock().unwrap().id.clone();
    match req["op"].as_str().unwrap_or("") {
        "ping" => {
            let e = s.entry.lock().unwrap().clone();
            let sh = s.sh.lock().unwrap();
            let _ = conn.send(&json!({"id": id, "detached": sh.detached, "clients": sh.clients, "tty": e.tty}));
        }
        "wait" => {
            s.client_came();
            // the client's end of the connection closing means it went away
            if let Ok(mut w) = conn.s.try_clone() {
                let s2 = s.clone();
                std::thread::spawn(move || {
                    let mut b = [0u8; 64];
                    while matches!(w.read(&mut b), Ok(n) if n > 0) {}
                    if s2.sh.lock().unwrap().exit.is_none() {
                        s2.client_left();
                    }
                });
            }
            let mut sh = s.sh.lock().unwrap();
            while sh.exit.is_none() {
                sh = s.cv.wait(sh).unwrap();
            }
            let code = sh.exit.unwrap();
            drop(sh);
            let _ = conn.send(&json!({"exit": code}));
        }
        "attach" => {
            let Some(m) = &s.master else {
                let _ = conn.send(&json!({"error": "a stdio session cannot be attached"}));
                return;
            };
            if let (Some(r), Some(c)) = (req["rows"].as_u64(), req["cols"].as_u64()) {
                resize(m, r as u16, c as u16);
            }
            let Ok(mut input) = m.try_clone().map(std::fs::File::from) else { return };
            let Ok(out) = conn.s.try_clone() else { return };
            let me = {
                let mut sh = s.sh.lock().unwrap();
                let mut o = &out;
                if o.write_all(b"{\"ok\":true}\n").is_err() || o.write_all(&sh.scrollback).is_err() {
                    return;
                }
                sh.next_stream += 1;
                let me = sh.next_stream;
                sh.streams.push((me, out));
                sh.clients += 1;
                sh.had_client = true;
                me
            };
            s.cv.notify_all();
            let _ = input.write_all(&conn.take_rest());
            let mut buf = [0u8; 4096];
            while let Ok(n) = conn.s.read(&mut buf) {
                if n == 0 || input.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
            s.sh.lock().unwrap().streams.retain(|(k, _)| *k != me);
            if s.sh.lock().unwrap().exit.is_none() {
                s.client_left();
            }
        }
        "resize" => {
            if let Some(m) = &s.master {
                resize(m, req["rows"].as_u64().unwrap_or(0) as u16, req["cols"].as_u64().unwrap_or(0) as u16);
            }
            let _ = conn.send(&json!({"ok": true}));
        }
        "detach" => {
            if s.master.is_none() {
                let _ = conn.send(&json!({"error": "a stdio session cannot be detached"}));
                return;
            }
            s.set_detached();
            let _ = conn.send(&json!({"ok": true}));
        }
        "stop" => {
            let _ = conn.send(&json!({"ok": true}));
            crate::signals::stop(libc::SIGTERM);
        }
        _ => {
            let _ = conn.send(&json!({"error": "unknown op"}));
        }
    }
}

/// The client environment a supervisor runs with (the CLI call's, as if it ran the session itself).
pub fn client_env() -> BTreeMap<String, String> {
    std::env::vars().collect()
}

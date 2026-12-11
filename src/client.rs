//! The CLI's side of sessions: everything goes through the daemon (started on demand).
use std::io::{IsTerminal, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{bail, Result};
use serde_json::{json, Value};

use crate::cli::fail;
use crate::rpc::{self, CallError, Conn};
use crate::start::{err_text, StartArgs};

/// Ctrl-] detaches an attached session.
pub const DETACH_KEY: u8 = 0x1d;

pub fn daemon_running() -> bool {
    crate::daemon::socket_path().is_ok_and(|p| UnixStream::connect(p).is_ok())
}

/// A connection to the daemon; the daemon is started if none answers.
pub fn connect() -> Result<Conn> {
    let sock = crate::daemon::socket_path()?;
    if let Ok(s) = UnixStream::connect(&sock) {
        return Ok(Conn::new(s));
    }
    let log = std::fs::OpenOptions::new().create(true).append(true).open(crate::paths::runtime_dir()?.join("agentboxd.log"))?;
    let mut c = std::process::Command::new(std::env::current_exe()?);
    c.arg("daemon").stdin(std::process::Stdio::null()).stdout(log.try_clone()?).stderr(log);
    use std::os::unix::process::CommandExt;
    unsafe {
        c.pre_exec(|| rustix::process::setsid().map(|_| ()).map_err(std::io::Error::from));
    }
    let mut child = c.spawn()?;
    std::thread::spawn(move || child.wait());
    let end = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(s) = UnixStream::connect(&sock) {
            return Ok(Conn::new(s));
        }
        if Instant::now() > end {
            bail!("the agentbox daemon did not start (see {})", crate::paths::runtime_dir()?.join("agentboxd.log").display());
        }
        std::thread::sleep(Duration::from_millis(30));
    }
}

pub fn call(method: &str, params: Value) -> Result<Value> {
    rpc::call(&mut connect()?, method, params, &[])
}

fn abs(dir: &str) -> PathBuf {
    let p = Path::new(dir);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_default().join(p)
    }
}

fn winsize() -> (u16, u16) {
    rustix::termios::tcgetwinsize(std::io::stdout()).map(|w| (w.ws_row, w.ws_col)).unwrap_or((24, 80))
}

/// Start a session through the daemon; a terminal user is asked to approve agentbox.nix.
fn create(a: &StartArgs, tty: bool, detach: bool, repo: Option<(&str, Option<&str>, Option<&str>)>) -> Result<Value> {
    let (rows, cols) = winsize();
    let mut params = json!({"args": a, "tty": tty, "detach": detach, "rows": rows, "cols": cols,
                           "env": crate::supervisor::client_env(), "cwd": std::env::current_dir().unwrap_or_default()});
    if let Some((url, name, branch)) = repo {
        params["repo"] = json!(url);
        params["name"] = json!(name);
        params["branch"] = json!(branch);
    }
    let stdin = std::io::stdin();
    let (o, e) = (std::io::stdout(), std::io::stderr());
    let fds = if tty { vec![] } else { vec![stdin.as_fd(), o.as_fd(), e.as_fd()] };
    let mut asked = false;
    loop {
        match rpc::call(&mut connect()?, "sessions.create", params.clone(), &fds) {
            Err(err) => {
                let not_approved = err.downcast_ref::<CallError>().filter(|c| c.kind() == rpc::NOT_APPROVED).map(|c| c.data["path"].clone());
                match not_approved {
                    Some(path) if !asked && crate::approval::interactive() => {
                        asked = true;
                        let dir = PathBuf::from(path.as_str().unwrap_or("."));
                        crate::start::approved_project(&dir, true)?; // asks; an approval makes the retry pass
                    }
                    _ => return Err(err),
                }
            }
            Ok(v) => return Ok(v),
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn run(
    harness: &Option<String>,
    backend: &Option<String>,
    mode: &Option<String>,
    model: &Option<String>,
    detach: bool,
    repo: Option<String>,
    name: Option<String>,
    branch: Option<String>,
    dir: Option<String>,
) -> Result<i32> {
    let a = StartArgs { dir: project_dir(&dir.unwrap_or_else(|| ".".into())), harness: harness.clone(), backend: backend.clone(), mode: mode.clone(), model: model.clone(), cmd: vec![] };
    let r = create(&a, true, detach, repo.as_deref().map(|u| (u, name.as_deref(), branch.as_deref())));
    let v = match r {
        Ok(v) => v,
        Err(e) => return Ok(fail(err_text(&e))),
    };
    let id = v["id"].as_str().unwrap_or("").to_string();
    if detach {
        println!("agentbox: session {id} runs detached; agentbox attach {id}");
        return Ok(0);
    }
    attach_socket(&id, Path::new(v["socket"].as_str().unwrap_or("")))
}

/// A project dir, or the name of a clone (`run <name>` reopens it).
fn project_dir(d: &str) -> PathBuf {
    match crate::clone::by_name(d) {
        Some(c) if !Path::new(d).exists() => c,
        _ => abs(d),
    }
}

pub fn shell(a: StartArgs) -> Result<i32> {
    let a = StartArgs { dir: project_dir(&a.dir.to_string_lossy()), ..a };
    let tty = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    let v = match create(&a, tty, false, None) {
        Ok(v) => v,
        Err(e) => return Ok(fail(err_text(&e))),
    };
    let sock = PathBuf::from(v["socket"].as_str().unwrap_or(""));
    if tty {
        return attach_socket(v["id"].as_str().unwrap_or(""), &sock);
    }
    // stdio: the sandbox has our descriptors; we only wait (and our going away ends it)
    wait(&sock)
}

fn wait(sock: &Path) -> Result<i32> {
    let mut c = Conn::new(UnixStream::connect(sock)?);
    c.send(&json!({"op": "wait"}))?;
    match c.read_line()? {
        Some(l) => Ok(serde_json::from_str::<Value>(&l)?["exit"].as_i64().unwrap_or(1) as i32),
        None => Ok(1),
    }
}

struct Raw(Option<rustix::termios::Termios>);
impl Raw {
    fn new() -> Raw {
        let stdin = std::io::stdin();
        let Ok(old) = rustix::termios::tcgetattr(&stdin) else { return Raw(None) };
        let mut t = old.clone();
        t.make_raw();
        let _ = rustix::termios::tcsetattr(&stdin, rustix::termios::OptionalActions::Now, &t);
        Raw(Some(old))
    }
}
impl Drop for Raw {
    fn drop(&mut self) {
        if let Some(o) = &self.0 {
            let _ = rustix::termios::tcsetattr(std::io::stdin(), rustix::termios::OptionalActions::Now, o);
        }
    }
}

/// Attach this terminal: scrollback, then live output; Ctrl-] detaches.
fn attach_socket(id: &str, sock: &Path) -> Result<i32> {
    // the `wait` connection makes us a client and brings the exit code
    let mut w = Conn::new(UnixStream::connect(sock)?);
    w.send(&json!({"op": "wait"}))?;
    let (rows, cols) = winsize();
    let s = UnixStream::connect(sock)?;
    let mut c = Conn::new(s.try_clone()?);
    c.send(&json!({"op": "attach", "rows": rows, "cols": cols}))?;
    match c.read_line()? {
        Some(l) if serde_json::from_str::<Value>(&l).is_ok_and(|v| v["ok"] == true) => {}
        Some(l) => bail!("{}", serde_json::from_str::<Value>(&l).map(|v| v["error"].as_str().unwrap_or("attach failed").to_string()).unwrap_or(l)),
        None => bail!("the session ended"),
    }
    let raw = if std::io::stdin().is_terminal() { Some(Raw::new()) } else { None };
    let early = c.take_rest();
    let _ = std::io::stdout().write_all(&early);
    let _ = std::io::stdout().flush();
    let sock2 = sock.to_path_buf();
    if let Ok(mut sig) = signal_hook::iterator::Signals::new([signal_hook::consts::SIGWINCH]) {
        std::thread::spawn(move || {
            for _ in sig.forever() {
                let (r, c) = winsize();
                let _ = crate::registry::ask(&sock2, json!({"op": "resize", "rows": r, "cols": c}), Duration::from_secs(2));
            }
        });
    }
    let (tx, rx) = std::sync::mpsc::channel::<bool>(); // true: detached
    {
        let mut out = s.try_clone()?;
        let tx = tx.clone();
        let sock3 = sock.to_path_buf();
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            let mut stdin = std::io::stdin();
            loop {
                let n = match stdin.read(&mut buf) {
                    Ok(0) | Err(_) => {
                        let _ = out.shutdown(std::net::Shutdown::Write);
                        return;
                    }
                    Ok(n) => n,
                };
                if let Some(i) = buf[..n].iter().position(|b| *b == DETACH_KEY) {
                    let _ = out.write_all(&buf[..i]);
                    if crate::registry::ask(&sock3, json!({"op": "detach"}), Duration::from_secs(2)).is_ok_and(|v| v["ok"] == true) {
                        let _ = tx.send(true);
                        return;
                    }
                    continue;
                }
                if out.write_all(&buf[..n]).is_err() {
                    return;
                }
            }
        });
    }
    {
        let mut inp = s.try_clone()?;
        std::thread::spawn(move || {
            let mut buf = [0u8; 16384];
            let mut o = std::io::stdout();
            while let Ok(n) = inp.read(&mut buf) {
                if n == 0 || o.write_all(&buf[..n]).is_err() {
                    break;
                }
                let _ = o.flush();
            }
            let _ = tx.send(false);
        });
    }
    let detached = rx.recv().unwrap_or(false);
    drop(raw);
    if detached {
        eprintln!("\r\nagentbox: detached; agentbox attach {id}");
        return Ok(0);
    }
    match w.read_line()? {
        Some(l) => Ok(serde_json::from_str::<Value>(&l)?["exit"].as_i64().unwrap_or(1) as i32),
        None => Ok(1),
    }
}

fn find_session(target: &str) -> Result<Value> {
    let list = call("sessions.list", json!({}))?;
    let all = list.as_array().cloned().unwrap_or_default();
    if let Some(s) = all.iter().find(|s| s["id"] == target) {
        return Ok(s.clone());
    }
    // a project path or clone name: its one attachable session
    let p = crate::clone::by_name(target).unwrap_or_else(|| crate::config::resolve_path(&abs(target)));
    let mine: Vec<&Value> = all.iter().filter(|s| s["project"] == json!(p) && s["tty"] == true).collect();
    match mine.as_slice() {
        [one] => Ok((*one).clone()),
        [] => bail!("no running session {target}"),
        _ => bail!("{} sessions run on {target}; give an id: {}", mine.len(), mine.iter().filter_map(|s| s["id"].as_str()).collect::<Vec<_>>().join(", ")),
    }
}

pub fn attach(target: &str) -> Result<i32> {
    let s = find_session(target)?;
    let id = s["id"].as_str().unwrap_or("").to_string();
    let v = call("sessions.attach", json!({"id": id}))?;
    attach_socket(&id, Path::new(v["socket"].as_str().unwrap_or("")))
}

pub fn detach(id: &str) -> Result<i32> {
    let s = find_session(id)?;
    call("sessions.detach", json!({"id": s["id"]}))?;
    println!("agentbox: session {} detached", s["id"].as_str().unwrap_or(""));
    Ok(0)
}

pub fn stop(id: &str) -> Result<i32> {
    let s = find_session(id)?;
    call("sessions.stop", json!({"id": s["id"]}))?;
    println!("agentbox: stopping session {}", s["id"].as_str().unwrap_or(""));
    Ok(0)
}

fn human_bytes(b: u64) -> String {
    let mut v = b as f64;
    for u in ["B", "KiB", "MiB", "GiB"] {
        if v < 1024.0 {
            return format!("{v:.0} {u}");
        }
        v /= 1024.0;
    }
    format!("{v:.1} TiB")
}

fn ago(t: u64) -> String {
    let d = crate::registry::now().saturating_sub(t);
    match d {
        0..=119 => "just now".into(),
        120..=7199 => format!("{} min ago", d / 60),
        7200..=172_799 => format!("{} h ago", d / 3600),
        _ => format!("{} days ago", d / 86400),
    }
}

pub fn list() -> Result<i32> {
    let v = call("sandboxes.list", json!({}))?;
    let all = v.as_array().cloned().unwrap_or_default();
    if all.is_empty() {
        println!("no sandboxes");
        return Ok(0);
    }
    for s in all {
        let what = match (s["kind"].as_str(), s["project"].as_str()) {
            (Some("clone"), _) => format!("clone {} ({})", s["clone_name"].as_str().unwrap_or("?"), s["clone_url"].as_str().unwrap_or("")),
            (_, Some(p)) => p.to_string(),
            _ => "project unknown".into(),
        };
        let mut flags = vec![];
        if s["orphaned"] == true {
            flags.push("orphaned".to_string());
        }
        if s["restore_failed"] == true {
            flags.push("restore failed".to_string());
        }
        let hs: Vec<&str> = s["harnesses"].as_array().map(|a| a.iter().filter_map(Value::as_str).collect()).unwrap_or_default();
        println!(
            "{}  {what}  [{}]  {}  {}{}",
            s["id"].as_str().unwrap_or(""),
            hs.join(", "),
            s["last_used"].as_u64().map(ago).unwrap_or_else(|| "never".into()),
            human_bytes(s["bytes"].as_u64().unwrap_or(0)),
            if flags.is_empty() { String::new() } else { format!("  ({})", flags.join(", ")) }
        );
        for se in s["sessions"].as_array().cloned().unwrap_or_default() {
            println!(
                "    session {}  {} on {}  started {}{}",
                se["id"].as_str().unwrap_or(""),
                se["harness"].as_str().unwrap_or(""),
                se["backend"].as_str().unwrap_or(""),
                se["started"].as_u64().map(ago).unwrap_or_default(),
                if se["detached"] == true { "  detached" } else if se["tty"] == false { "  stdio" } else { "" }
            );
        }
    }
    Ok(0)
}

pub fn rm(target: &str, harness: Option<String>, force: bool) -> Result<i32> {
    let t = if Path::new(target).exists() { abs(target).display().to_string() } else { target.to_string() };
    let v = call("sandboxes.remove", json!({"target": t, "harness": harness, "force": force}))?;
    for r in v["removed"].as_array().cloned().unwrap_or_default() {
        println!("agentbox: removed {}", r.as_str().unwrap_or(""));
    }
    Ok(0)
}

pub fn prune(dry_run: bool) -> Result<i32> {
    let v = call("sandboxes.prune", json!({"dry_run": dry_run}))?;
    let r = v["removed"].as_array().cloned().unwrap_or_default();
    if r.is_empty() {
        println!("agentbox: nothing to prune");
    }
    for x in r {
        println!("{}{}: {}", if dry_run { "would remove " } else { "removed " }, x["what"].as_str().unwrap_or(""), x["path"].as_str().unwrap_or(""));
    }
    Ok(0)
}

pub fn models(harness: Option<String>) -> Result<i32> {
    let v = call("models.list", json!({"harness": harness}))?;
    let all = v.as_array().cloned().unwrap_or_default();
    if all.is_empty() {
        println!("agentbox: no provider with a login (agentbox login <provider>)");
        return Ok(0);
    }
    for p in all {
        let prov = p["provider"].as_str().unwrap_or("");
        match p["error"].as_str() {
            Some(e) => println!("{prov}: unavailable ({e})"),
            None => {
                if let Some(n) = p["note"].as_str() {
                    println!("{prov}: ({n})");
                }
                for m in p["models"].as_array().cloned().unwrap_or_default() {
                    println!("{prov}/{}", m.as_str().unwrap_or(""));
                }
            }
        }
    }
    Ok(0)
}

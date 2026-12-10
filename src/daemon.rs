//! `agentbox daemon` (agentboxd): one per user, stateless, the API (see docs/architecture/api.md).
//! Sessions run in their own supervisors; a daemon restart or crash does not end one.
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Result};
use serde_json::{json, Value};

use crate::registry::{self, SessionEntry};
use crate::rpc::{self, Conn};
use crate::supervisor::Params;
use crate::{config, fsx, harness, paths, secrets};

pub fn socket_path() -> Result<PathBuf> {
    Ok(paths::runtime_dir()?.join("agentboxd.sock"))
}

fn idle_limit() -> Duration {
    Duration::from_secs(std::env::var("AGENTBOX_DAEMON_IDLE").ok().and_then(|v| v.parse().ok()).unwrap_or(600))
}

pub fn main() -> Result<i32> {
    let rt = paths::runtime_dir()?;
    let lock = std::fs::OpenOptions::new().create(true).write(true).truncate(false).open(rt.join("agentboxd.lock"))?;
    if fsx::flock(&lock, rustix::fs::FlockOperation::NonBlockingLockExclusive).is_err() {
        return Ok(0); // another daemon serves this user
    }
    let l = rpc::bind(&socket_path()?)?;
    l.set_nonblocking(true)?;
    let active = Arc::new(AtomicUsize::new(0));
    let last = Arc::new(AtomicU64::new(registry::now()));
    loop {
        match l.accept() {
            Ok((c, _)) => {
                let _ = c.set_nonblocking(false);
                if !rpc::same_user(&c) {
                    continue; // another UID: dropped without a word
                }
                let (a, t) = (active.clone(), last.clone());
                a.fetch_add(1, Ordering::SeqCst);
                std::thread::spawn(move || {
                    serve(c);
                    t.store(registry::now(), Ordering::SeqCst);
                    a.fetch_sub(1, Ordering::SeqCst);
                });
            }
            Err(_) => {
                std::thread::sleep(Duration::from_millis(50));
                if active.load(Ordering::SeqCst) == 0 && registry::now().saturating_sub(last.load(Ordering::SeqCst)) >= idle_limit().as_secs() {
                    let _ = std::fs::remove_file(socket_path()?);
                    return Ok(0);
                }
            }
        }
    }
}

fn serve(s: UnixStream) {
    let mut c = Conn::new(s);
    while let Ok(Some(line)) = c.read_line() {
        let fds = std::mem::take(&mut c.fds);
        let resp = match serde_json::from_str::<Value>(&line) {
            Err(_) => rpc::err(&Value::Null, -32700, "parse error", None),
            Ok(req) => {
                let id = req.get("id").cloned().unwrap_or(Value::Null);
                let m = req["method"].as_str().unwrap_or("");
                let params = req.get("params").cloned().unwrap_or(json!({}));
                match dispatch(m, &params, fds) {
                    Ok(v) => rpc::ok(&id, v),
                    Err(e) => match e.downcast_ref::<ApiError>() {
                        Some(a) => rpc::err(&id, a.code, &a.message, Some(a.data.clone())),
                        None => rpc::err(&id, 1, &crate::start::err_text(&e), Some(json!({"kind": rpc::REFUSED}))),
                    },
                }
            }
        };
        if c.send(&resp).is_err() {
            return;
        }
    }
}

#[derive(Debug)]
pub struct ApiError {
    pub code: i64,
    pub message: String,
    pub data: Value,
}
impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for ApiError {}

fn api_err(code: i64, kind: &str, message: impl Into<String>) -> anyhow::Error {
    ApiError { code, message: message.into(), data: json!({"kind": kind}) }.into()
}

fn param<'a>(p: &'a Value, k: &str) -> Result<&'a str> {
    p[k].as_str().ok_or_else(|| api_err(-32602, "invalid_params", format!("missing parameter {k}")))
}

fn dispatch(m: &str, p: &Value, fds: Vec<OwnedFd>) -> Result<Value> {
    match m {
        "hello" => Ok(json!({"api": rpc::API_VERSION, "version": env!("CARGO_PKG_VERSION")})),
        "harnesses.list" => harnesses_list(),
        "logins.status" => {
            let have = secrets::load_all();
            Ok(secrets::logins().iter().map(|l| (l.to_string(), json!(have.contains_key(*l)))).collect::<serde_json::Map<_, _>>().into())
        }
        "models.list" => Ok(json!(crate::models::list(p["harness"].as_str())?)),
        "sandboxes.list" => sandboxes_list(),
        "sandboxes.remove" => sandboxes_remove(param(p, "target")?, p["harness"].as_str(), p["force"].as_bool().unwrap_or(false)),
        "sandboxes.check" => {
            // read-only: is the dir's agentbox.nix approved? (approving stays in the CLI)
            let dir = PathBuf::from(param(p, "dir")?);
            match crate::start::approved_project(&dir, false) {
                Ok((f, _)) => Ok(json!({"approved": true, "file": f})),
                Err(e) => match e.downcast_ref::<crate::approval::NotApproved>() {
                    Some(n) => Err(ApiError { code: 1, message: n.to_string(), data: json!({"kind": rpc::NOT_APPROVED, "path": n.0}) }.into()),
                    None => Err(e),
                },
            }
        }
        "sandboxes.prune" => prune(p["dry_run"].as_bool().unwrap_or(false)),
        "sessions.list" => Ok(json!(registry::sessions().into_iter().filter(|(_, _, r)| *r).map(|(_, s, _)| session_json(&s)).collect::<Vec<_>>())),
        "sessions.create" => create(p, fds),
        "sessions.attach" => {
            let (_, s) = session(param(p, "id")?)?;
            if !s.tty {
                bail!(api_err(1, rpc::REFUSED, "a stdio session cannot be attached"));
            }
            Ok(json!({"socket": s.socket}))
        }
        "sessions.resize" => sup_op(param(p, "id")?, json!({"op": "resize", "rows": p["rows"], "cols": p["cols"]})),
        "sessions.detach" => sup_op(param(p, "id")?, json!({"op": "detach"})),
        "sessions.stop" => sup_op(param(p, "id")?, json!({"op": "stop"})),
        _ => Err(api_err(-32601, "method_not_found", format!("unknown method {m}"))),
    }
}

fn session_json(s: &SessionEntry) -> Value {
    json!({"id": s.id, "project": s.project, "harness": s.harness, "backend": s.backend, "started": s.started,
           "detached": s.detached, "tty": s.tty, "pid": s.pid})
}

fn session(id: &str) -> Result<(PathBuf, SessionEntry)> {
    registry::find_session(id).ok_or_else(|| api_err(1, rpc::NOT_FOUND, format!("no running session {id}")))
}

fn sup_op(id: &str, op: Value) -> Result<Value> {
    let (_, s) = session(id)?;
    let r = registry::ask(&s.socket, op, Duration::from_secs(5))?;
    if let Some(e) = r["error"].as_str() {
        bail!(api_err(1, rpc::REFUSED, e));
    }
    Ok(json!({"ok": true}))
}

fn harnesses_list() -> Result<Value> {
    let cfg = crate::start::load_host_config()?;
    let have = secrets::load_all();
    Ok(json!(cfg
        .harnesses
        .iter()
        .filter_map(|n| harness::get(n))
        .map(|h| {
            let ps = h.providers();
            let usable: Vec<&str> = ps.iter().copied().filter(|p| have.contains_key(*p) && (*p != "litellm" || cfg.litellm.is_some())).collect();
            let missing: Vec<String> = ps.iter().filter(|p| !have.contains_key(**p)).map(|p| format!("agentbox login {p}")).collect();
            json!({"name": h.name(), "default": h.name() == cfg.default_harness, "providers": ps, "usable": usable, "missing_logins": missing})
        })
        .collect::<Vec<_>>()))
}

// --- sandboxes ---------------------------------------------------------------------------

fn sandboxes_list() -> Result<Value> {
    let running = registry::sessions();
    let mut out = Vec::new();
    for k in registry::keys() {
        let id = k.file_name().unwrap().to_string_lossy().into_owned();
        let meta = registry::read_sandbox(&k);
        let harnesses: Vec<String> = std::fs::read_dir(&k)
            .map(|rd| {
                rd.flatten()
                    .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()) && harness::get(&e.file_name().to_string_lossy()).is_some())
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        let sessions: Vec<Value> = running.iter().filter(|(kk, _, r)| *r && kk == &k).map(|(_, s, _)| session_json(s)).collect();
        let orphaned = meta.as_ref().is_some_and(|m| m.kind != "clone" && !m.project.exists());
        out.push(json!({
            "id": id,
            "project": meta.as_ref().map(|m| m.project.clone()),
            "kind": meta.as_ref().map(|m| m.kind.clone()),
            "clone_name": meta.as_ref().and_then(|m| m.clone_name.clone()),
            "clone_url": meta.as_ref().and_then(|m| m.clone_url.clone()),
            "last_used": meta.as_ref().map(|m| m.last_start),
            "last_harness": meta.as_ref().map(|m| m.last_harness.clone()),
            "harnesses": harnesses,
            "bytes": registry::du(&k),
            "orphaned": orphaned,
            "restore_failed": k.join("restore-failed").exists(),
            "sessions": sessions,
        }));
    }
    Ok(json!(out))
}

/// The state dir a target names: a sandbox id, a clone name or a project path.
fn target_key(t: &str) -> Result<(PathBuf, Option<PathBuf>)> {
    let root = paths::state_root();
    if t.len() == 16 && t.bytes().all(|b| b.is_ascii_hexdigit()) && root.join(t).is_dir() {
        let clone = registry::read_sandbox(&root.join(t)).filter(|m| m.kind == "clone").map(|m| m.project);
        return Ok((root.join(t), clone));
    }
    if let Some(c) = crate::clone::by_name(t) {
        return Ok((root.join(config::project_id(&c)), Some(c)));
    }
    let p = config::resolve_path(Path::new(t));
    let key = root.join(config::project_id(&p));
    if !key.is_dir() {
        bail!(api_err(1, rpc::NOT_FOUND, format!("no sandbox for {t}")));
    }
    let clone = registry::read_sandbox(&key).filter(|m| m.kind == "clone").map(|m| m.project);
    Ok((key, clone))
}

fn sandboxes_remove(target: &str, harness: Option<&str>, force: bool) -> Result<Value> {
    let (key, clone) = target_key(target)?;
    if registry::sessions().iter().any(|(k, _, r)| *r && k == &key) {
        bail!(api_err(1, rpc::REFUSED, format!("a session of {target} is running; stop it first")));
    }
    let marker = key.join("restore-failed");
    if marker.exists() {
        let files = std::fs::read_to_string(&marker).unwrap_or_default();
        bail!(api_err(
            1,
            rpc::REFUSED,
            format!("an earlier session could not restore protected files: {}; check them, then delete {}", files.trim().replace('\n', ", "), marker.display())
        ));
    }
    let root = paths::state_root();
    let id = key.file_name().unwrap().to_string_lossy().into_owned();
    if let Some(h) = harness {
        if harness::get(h).is_none() {
            bail!(api_err(-32602, "invalid_params", format!("unknown harness {h}")));
        }
        fsx::remove_below(&root, &format!("{id}/{h}"))?;
        for f in [format!("{h}.lock"), format!("{h}.setup.lock")] {
            fsx::remove_below(&root, &format!("{id}/{f}"))?;
        }
        return Ok(json!({"removed": [format!("{id}/{h}")]}));
    }
    let mut removed = vec![];
    if let Some(c) = &clone {
        if c.exists() {
            if !force {
                let lost = crate::clone::unpushed(c)?;
                if !lost.is_empty() {
                    bail!(api_err(1, rpc::REFUSED, format!("clone {} has {}; push it or use --force", c.display(), lost.join(", "))));
                }
            }
            let name = c.file_name().unwrap().to_string_lossy().into_owned();
            fsx::remove_below(&crate::clone::clones_dir(), &name)?;
            removed.push(c.display().to_string());
        }
    }
    fsx::remove_below(&root, &id)?;
    removed.push(key.display().to_string());
    Ok(json!({"removed": removed}))
}

fn prune(dry_run: bool) -> Result<Value> {
    let sessions = registry::sessions();
    let mut out = vec![];
    for (k, s, running) in &sessions {
        if !*running {
            out.push(json!({"what": "dead session", "path": k.join("sessions").join(format!("{}.json", s.id))}));
            if !dry_run {
                registry::remove_session(k, &s.id);
                let _ = std::fs::remove_file(&s.socket);
            }
        }
    }
    let root = paths::state_root();
    for k in registry::keys() {
        let Some(m) = registry::read_sandbox(&k) else { continue }; // unknown project: only rm <id>
        if m.kind == "clone" || m.project.exists() || k.join("restore-failed").exists() {
            continue;
        }
        if sessions.iter().any(|(kk, _, r)| *r && kk == &k) {
            continue;
        }
        out.push(json!({"what": "orphaned sandbox", "path": k, "project": m.project}));
        if !dry_run {
            fsx::remove_below(&root, &k.file_name().unwrap().to_string_lossy())?;
        }
    }
    // supervisor sockets nobody answers on
    if let Ok(rd) = std::fs::read_dir(registry::sup_dir()?) {
        for e in rd.flatten() {
            let live = sessions.iter().any(|(_, s, r)| *r && s.socket == e.path());
            if !live && UnixStream::connect(e.path()).is_err() {
                out.push(json!({"what": "stale socket", "path": e.path()}));
                if !dry_run {
                    let _ = std::fs::remove_file(e.path());
                }
            }
        }
    }
    Ok(json!({"dry_run": dry_run, "removed": out}))
}

// --- sessions.create ---------------------------------------------------------------------

fn create(p: &Value, fds: Vec<OwnedFd>) -> Result<Value> {
    let tty = p["tty"].as_bool().unwrap_or(false);
    if !tty && fds.len() != 3 {
        bail!(api_err(-32602, "invalid_params", "a stdio session needs stdin, stdout and stderr (SCM_RIGHTS)"));
    }
    let args: crate::start::StartArgs = serde_json::from_value(p["args"].clone()).map_err(|e| api_err(-32602, "invalid_params", e.to_string()))?;
    if !args.dir.is_absolute() && p["repo"].is_null() {
        bail!(api_err(-32602, "invalid_params", "args.dir must be absolute"));
    }
    let params = Params {
        args,
        tty,
        rows: p["rows"].as_u64().unwrap_or(24) as u16,
        cols: p["cols"].as_u64().unwrap_or(80) as u16,
        detach: p["detach"].as_bool().unwrap_or(false),
        repo: p["repo"].as_str().map(String::from),
        name: p["name"].as_str().map(String::from),
        branch: p["branch"].as_str().map(String::from),
    };
    let env: Vec<(String, String)> = p["env"]
        .as_object()
        .map(|o| o.iter().filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), v.to_string()))).collect())
        .unwrap_or_else(|| std::env::vars().collect());
    let (rd, wr) = std::io::pipe()?; // both ends close-on-exec; fd 3 is dup2'd in the child
    let mut c = std::process::Command::new(std::env::current_exe()?);
    c.arg("supervisor").env_clear().envs(env).env("AGENTBOX_SUPERVISOR", serde_json::to_string(&params)?);
    if let Some(cwd) = p["cwd"].as_str().filter(|c| Path::new(c).is_dir()) {
        c.current_dir(cwd);
    }
    if tty {
        c.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
    } else {
        let mut it = fds.into_iter();
        c.stdin(it.next().unwrap()).stdout(it.next().unwrap()).stderr(it.next().unwrap());
    }
    let wr_raw = wr.as_fd().as_raw_fd();
    unsafe {
        c.pre_exec(move || {
            rustix::process::setsid().map_err(std::io::Error::from)?;
            if libc::dup2(wr_raw, 3) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = c.spawn()?;
    drop(wr);
    std::thread::spawn(move || child.wait()); // reaped while this daemon lives; init after
    let mut line = String::new();
    std::io::BufRead::read_line(&mut std::io::BufReader::new(rd), &mut line)?;
    let v: Value = serde_json::from_str(line.trim()).map_err(|_| anyhow!("the session did not start (supervisor died)"))?;
    if let Some(e) = v["error"].as_str() {
        return Err(ApiError { code: 1, message: e.into(), data: v["data"].clone() }.into());
    }
    Ok(v)
}

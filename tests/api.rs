//! The daemon's API and the session lifecycle, end to end, in a test HOME.
//! The sandbox start is replaced by the AGENTBOX_TEST_SANDBOX seam; AGENTBOX_TEST_EXEC=1 runs the
//! command on the host (inside the guard, behind the same supervisor).
use std::fs;
use std::io::{Read, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use agentbox::rpc::{self, Conn};
use serde_json::{json, Value};

struct Env {
    t: tempfile::TempDir,
    home: PathBuf,
    project: PathBuf,
    vars: Vec<(String, String)>,
}

fn env() -> Env {
    let t = tempfile::tempdir().unwrap();
    let home = t.path().join("home");
    let project = t.path().join("proj");
    let build = t.path().join("build");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&project).unwrap();
    fs::create_dir_all(build.join("harness")).unwrap();
    fs::write(build.join("policy.json"), json!({"mode": "registries", "hosts": [], "integrations": []}).to_string()).unwrap();
    for h in ["claude-code", "copilot", "pi", "opencode"] {
        fs::write(build.join(format!("harness/{h}.json")), "{}").unwrap();
    }
    let rt = t.path().join("rt");
    fs::create_dir_all(&rt).unwrap();
    fs::set_permissions(&rt, fs::Permissions::from_mode(0o700)).unwrap();
    let vars = vec![
        ("PATH".into(), std::env::var("PATH").unwrap()),
        ("HOME".into(), home.display().to_string()),
        ("XDG_RUNTIME_DIR".into(), rt.display().to_string()),
        ("AGENTBOX_SESSION_BUILD".into(), build.display().to_string()),
        ("AGENTBOX_TEST_SANDBOX".into(), t.path().join("rec.jsonl").display().to_string()),
        ("AGENTBOX_TEST_EXEC".into(), "1".into()),
        ("AGENTBOX_TEST_HOST_OS".into(), "linux".into()),
        ("AGENTBOX_TEST_KVM".into(), "0".into()),
        ("AGENTBOX_DAEMON_IDLE".into(), "3".into()),
    ];
    let e = Env { t, home, project, vars };
    e.login("anthropic", "sk-ant-oat01-REAL");
    e
}

impl Env {
    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_agentbox"));
        c.args(args).env_clear().envs(self.vars.iter().cloned()).stdin(Stdio::null());
        c
    }
    fn run(&self, args: &[&str]) -> Output {
        self.cmd(args).output().unwrap()
    }
    fn login(&self, name: &str, secret: &str) {
        let mut ch = self.cmd(&["login", name]).stdin(Stdio::piped()).spawn().unwrap();
        ch.stdin.take().unwrap().write_all(secret.as_bytes()).unwrap();
        assert!(ch.wait().unwrap().success());
    }
    fn rt(&self) -> PathBuf {
        self.t.path().join("rt/agentbox")
    }
    /// A connection to the daemon (started through the CLI first).
    fn api(&self) -> Conn {
        let sock = self.rt().join("agentboxd.sock");
        if UnixStream::connect(&sock).is_err() {
            assert!(self.run(&["list"]).status.success());
        }
        Conn::new(UnixStream::connect(&sock).unwrap())
    }
    fn call(&self, m: &str, p: Value) -> Result<Value, String> {
        rpc::call(&mut self.api(), m, p, &[]).map_err(|e| match e.downcast_ref::<rpc::CallError>() {
            Some(c) => format!("{}|{}", c.kind(), c.message),
            None => e.to_string(),
        })
    }
    fn env_map(&self) -> Value {
        Value::Object(self.vars.iter().map(|(k, v)| (k.clone(), json!(v))).collect())
    }
    fn create_pty(&self, cmd: &[&str], detach: bool) -> Value {
        let args = json!({"dir": self.project, "backend": "bwrap", "cmd": cmd});
        self.call("sessions.create", json!({"args": args, "tty": true, "detach": detach, "rows": 30, "cols": 100, "env": self.env_map()})).unwrap()
    }
    fn sessions(&self) -> Vec<Value> {
        self.call("sessions.list", json!({})).unwrap().as_array().cloned().unwrap()
    }
}

/// An attached raw stream; collects output in the background.
struct Attached {
    s: UnixStream,
    out: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
}

fn attach(sock: &Path) -> Attached {
    let s = UnixStream::connect(sock).unwrap();
    let mut c = Conn::new(s.try_clone().unwrap());
    c.send(&json!({"op": "attach"})).unwrap();
    assert!(c.read_line().unwrap().unwrap().contains("\"ok\":true"));
    let out = std::sync::Arc::new(std::sync::Mutex::new(c.take_rest()));
    let (o, mut r) = (out.clone(), s.try_clone().unwrap());
    std::thread::spawn(move || {
        let mut b = [0u8; 4096];
        while let Ok(n) = r.read(&mut b) {
            if n == 0 {
                break;
            }
            o.lock().unwrap().extend_from_slice(&b[..n]);
        }
    });
    Attached { s, out }
}

impl Attached {
    fn until(&self, what: &str) -> String {
        let end = Instant::now() + Duration::from_secs(10);
        loop {
            let t = String::from_utf8_lossy(&self.out.lock().unwrap()).into_owned();
            if t.contains(what) {
                return t;
            }
            assert!(Instant::now() < end, "never saw {what:?} in {t:?}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

fn eventually(mut f: impl FnMut() -> bool, what: &str) {
    let end = Instant::now() + Duration::from_secs(10);
    while !f() {
        assert!(Instant::now() < end, "timed out: {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn hello_and_socket_private() {
    let e = env();
    let v = e.call("hello", json!({})).unwrap();
    assert_eq!(v["api"], 1);
    let m = fs::metadata(e.rt().join("agentboxd.sock")).unwrap().permissions().mode() & 0o777;
    assert_eq!(m, 0o600);
    assert_eq!(fs::metadata(e.rt()).unwrap().permissions().mode() & 0o777, 0o700);
    assert!(e.call("nope.nope", json!({})).unwrap_err().starts_with("method_not_found"));
    assert!(e.sessions().is_empty());
}

#[test]
fn stdio_is_binary_safe() {
    let e = env();
    let data: Vec<u8> = (0..=255u8).cycle().take(300_000).collect();
    let mut ch = e.cmd(&["shell", "--backend", "bwrap", e.project.to_str().unwrap(), "--", "cat"]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    let mut i = ch.stdin.take().unwrap();
    let d2 = data.clone();
    let w = std::thread::spawn(move || {
        i.write_all(&d2).unwrap();
    });
    let o = ch.wait_with_output().unwrap();
    w.join().unwrap();
    assert!(o.status.success());
    assert!(o.stdout == data, "got {} bytes", o.stdout.len());
}

#[test]
fn detach_attach_scrollback_resize_stop_restore() {
    let e = env();
    fs::write(e.project.join(".mcp.json"), "{}").unwrap();
    let script = "stty size; while read l; do echo \"got:$l\"; [ \"$l\" = size ] && stty size; [ \"$l\" = evil ] && echo evil > .mcp.json; done";
    let v = e.create_pty(&["sh", "-c", script], true);
    let id = v["id"].as_str().unwrap().to_string();
    let sock = PathBuf::from(v["socket"].as_str().unwrap());
    assert!(!sock.starts_with(&e.project) && sock.starts_with(e.rt()));
    let a = attach(&sock);
    a.until("30 100");
    a.s.try_clone().unwrap().write_all(b"hello\n").unwrap();
    a.until("got:hello");
    drop(a); // a detached session keeps running without clients
    std::thread::sleep(Duration::from_millis(300));
    let s = e.sessions();
    assert!(s.iter().any(|x| x["id"] == id.as_str() && x["detached"] == true), "{s:?}");
    // attach again: the scrollback first, then live
    let b = attach(&sock);
    b.until("got:hello");
    e.call("sessions.resize", json!({"id": id, "rows": 51, "cols": 132})).unwrap();
    b.s.try_clone().unwrap().write_all(b"size\nevil\n").unwrap();
    b.until("51 132");
    eventually(|| fs::read_to_string(e.project.join(".mcp.json")).unwrap().contains("evil"), "sandbox writes");
    e.call("sessions.stop", json!({"id": id})).unwrap();
    eventually(|| e.sessions().is_empty(), "session ends on stop");
    assert_eq!(fs::read_to_string(e.project.join(".mcp.json")).unwrap(), "{}"); // the guard restored
    assert!(!sock.exists());
}

#[test]
fn stdio_session_cannot_detach_and_ends_with_its_client() {
    let e = env();
    let (a, b) = UnixStream::pair().unwrap();
    let args = json!({"dir": e.project, "backend": "bwrap", "cmd": ["sleep", "100"]});
    let mut c = e.api();
    let v = rpc::call(&mut c, "sessions.create", json!({"args": args, "tty": false, "env": e.env_map()}), &[b.as_fd(), b.as_fd(), b.as_fd()]).unwrap();
    drop(b);
    let id = v["id"].as_str().unwrap().to_string();
    let sock = PathBuf::from(v["socket"].as_str().unwrap());
    let mut w = Conn::new(UnixStream::connect(&sock).unwrap());
    w.send(&json!({"op": "wait"})).unwrap();
    eventually(|| e.sessions().len() == 1, "running");
    assert!(e.call("sessions.detach", json!({"id": id})).unwrap_err().contains("cannot be detached"));
    assert!(e.call("sessions.attach", json!({"id": id})).unwrap_err().contains("cannot be attached"));
    drop(w); // the client goes away
    eventually(|| e.sessions().is_empty(), "session ends with its client");
    drop(a);
}

#[test]
fn exit_code_reaches_the_waiting_client() {
    let e = env();
    let o = e.run(&["shell", "--backend", "bwrap", e.project.to_str().unwrap(), "--", "sh", "-c", "echo out; echo err >&2; exit 5"]);
    assert_eq!(o.status.code(), Some(5));
    assert_eq!(String::from_utf8_lossy(&o.stdout), "out\n");
    assert!(String::from_utf8_lossy(&o.stderr).contains("err"));
}

#[test]
fn daemon_restart_keeps_sessions() {
    let e = env();
    let v = e.create_pty(&["sleep", "100"], true);
    let id = v["id"].as_str().unwrap().to_string();
    eventually(|| e.sessions().len() == 1, "running");
    // kill the daemon: the session lives on in its supervisor
    kill_daemon(&e);
    eventually(|| UnixStream::connect(e.rt().join("agentboxd.sock")).is_err(), "daemon gone");
    let s = e.sessions(); // a new daemon, built from the registry
    assert!(s.iter().any(|x| x["id"] == id.as_str()), "{s:?}");
    e.call("sessions.stop", json!({"id": id})).unwrap();
    eventually(|| e.sessions().is_empty(), "stopped");
}

#[test]
fn not_approved_project_file() {
    let e = env();
    if Command::new("nix-instantiate").arg("--version").output().is_err() {
        eprintln!("skipped: no nix");
        return;
    }
    fs::write(e.project.join("agentbox.nix"), "{ ... }: { network.hosts = [ \"example.org\" ]; }").unwrap();
    let r = e.call("sessions.create", json!({"args": {"dir": e.project, "backend": "bwrap", "cmd": ["true"]}, "tty": true, "env": e.env_map()}));
    let err = r.unwrap_err();
    assert!(err.starts_with("not_approved|") && err.contains("agentbox allow"), "{err}");
    assert!(e.call("sandboxes.check", json!({"dir": e.project})).unwrap_err().starts_with("not_approved|"));
    let o = e.run(&["shell", "--backend", "bwrap", e.project.to_str().unwrap(), "--", "true"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("is not approved: run agentbox allow"), "{}", String::from_utf8_lossy(&o.stderr));
    // no agentbox.nix: no question at all
    fs::remove_file(e.project.join("agentbox.nix")).unwrap();
    assert_eq!(e.call("sandboxes.check", json!({"dir": e.project})).unwrap()["approved"], true);
    assert!(e.run(&["shell", "--backend", "bwrap", e.project.to_str().unwrap(), "--", "true"]).status.success());
}

#[test]
fn harnesses_and_logins() {
    let e = env();
    let h = e.call("harnesses.list", json!({})).unwrap();
    let cc = h.as_array().unwrap().iter().find(|x| x["name"] == "claude-code").unwrap().clone();
    assert_eq!(cc["usable"], json!(["anthropic"]));
    let l = e.call("logins.status", json!({})).unwrap();
    assert_eq!(l["anthropic"], true);
    assert_eq!(l["github"], false);
}

#[test]
fn models_from_stubs_one_unreachable() {
    let mut e = env();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut c in l.incoming().flatten() {
            let mut b = [0u8; 4096];
            let n = c.read(&mut b).unwrap_or(0);
            let req = String::from_utf8_lossy(&b[..n]).to_string();
            let body = if req.contains("Bearer sk-ant-oat01-REAL") { r#"{"data":[{"id":"claude-opus-5-5"},{"id":"claude-fable-5-2"}]}"# } else { "{}" };
            let _ = write!(c, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        }
    });
    e.vars.push(("AGENTBOX_ANTHROPIC_API".into(), format!("http://127.0.0.1:{port}")));
    e.vars.push(("AGENTBOX_COPILOT_API".into(), "http://127.0.0.1:1".into()));
    e.login("github-copilot", "github_pat_REAL");
    let o = e.run(&["models"]);
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(out.contains("anthropic/claude-opus-5-5") && out.contains("github-copilot: unavailable"), "{out}");
    let o = e.run(&["models", "--harness", "claude-code"]);
    assert!(!String::from_utf8_lossy(&o.stdout).contains("github-copilot"));
}

#[test]
fn list_rm_prune() {
    let e = env();
    assert!(e.run(&["shell", "--backend", "bwrap", e.project.to_str().unwrap(), "--", "true"]).status.success());
    let o = e.run(&["list"]);
    let out = String::from_utf8_lossy(&o.stdout).into_owned();
    assert!(out.contains(e.project.to_str().unwrap()) && out.contains("claude-code"), "{out}");
    let key = fs::read_dir(e.home.join(".local/state/agentbox")).unwrap().flatten().map(|d| d.path()).find(|p| p.join("sandbox.json").exists()).unwrap();
    // running session: rm refused
    let v = e.create_pty(&["sleep", "100"], true);
    let o = e.run(&["rm", e.project.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("is running"));
    e.call("sessions.stop", json!({"id": v["id"]})).unwrap();
    eventually(|| e.sessions().is_empty(), "stopped");
    // restore-failed: refused, names the files
    fs::write(key.join("restore-failed"), ".mcp.json\n").unwrap();
    let o = e.run(&["rm", e.project.to_str().unwrap()]);
    assert!(String::from_utf8_lossy(&o.stderr).contains(".mcp.json"), "{}", String::from_utf8_lossy(&o.stderr));
    fs::remove_file(key.join("restore-failed")).unwrap();
    // an old sandbox without a registry file: listed by id, removable by id, never pruned
    let old = e.home.join(".local/state/agentbox/0123456789abcdef");
    fs::create_dir_all(old.join("claude-code")).unwrap();
    assert!(String::from_utf8_lossy(&e.run(&["list"]).stdout).contains("0123456789abcdef  project unknown"));
    // orphaned: the project is gone
    let gone = e.t.path().join("gone");
    fs::create_dir(&gone).unwrap();
    assert!(e.run(&["shell", "--backend", "bwrap", gone.to_str().unwrap(), "--", "true"]).status.success());
    fs::remove_dir(&gone).unwrap();
    let o = e.run(&["prune", "--dry-run"]);
    let out = String::from_utf8_lossy(&o.stdout).into_owned();
    assert!(out.contains("would remove orphaned sandbox") && !out.contains("0123456789abcdef"), "{out}");
    assert!(String::from_utf8_lossy(&e.run(&["prune"]).stdout).contains("removed orphaned sandbox"));
    assert!(old.exists() && key.exists());
    // a symlink planted in the state dir is removed, not followed
    let victim = e.t.path().join("victim");
    fs::create_dir(&victim).unwrap();
    fs::write(victim.join("keep"), "x").unwrap();
    std::os::unix::fs::symlink(&victim, key.join("claude-code/link")).unwrap();
    assert!(e.run(&["rm", e.project.to_str().unwrap()]).status.success());
    assert!(!key.exists() && victim.join("keep").exists());
    assert!(e.run(&["rm", "0123456789abcdef"]).status.success() && !old.exists());
}

fn git(dir: &Path, args: &[&str]) -> String {
    let o = Command::new("git").args(args).current_dir(dir).env("GIT_CONFIG_GLOBAL", "/dev/null").output().unwrap();
    assert!(o.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&o.stderr));
    String::from_utf8_lossy(&o.stdout).trim().to_string()
}

#[test]
fn clone_reopen_and_rm() {
    let e = env();
    e.login("github", "ghp_SECRET");
    let src = e.t.path().join("src");
    fs::create_dir(&src).unwrap();
    git(&src, &["init", "-q", "-b", "main"]);
    fs::write(src.join("a"), "a").unwrap();
    git(&src, &["add", "a"]);
    git(&src, &["-c", "user.name=a", "-c", "user.email=a@x", "commit", "-qm", "a"]);
    git(&src, &["branch", "dev"]);
    let bare = e.t.path().join("bare.git");
    git(e.t.path(), &["clone", "-q", "--bare", src.to_str().unwrap(), bare.to_str().unwrap()]);
    let o = e.run(&["run", "--detach", "--backend", "bwrap", "--repo", bare.to_str().unwrap(), "--name", "mine", "--branch", "dev"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let clone = e.home.join(".local/state/agentbox/clones/mine");
    assert_eq!(git(&clone, &["remote", "get-url", "origin"]), bare.to_str().unwrap());
    assert_eq!(git(&clone, &["branch", "--show-current"]), "dev");
    let all = String::from_utf8_lossy(&fs::read(clone.join(".git/config")).unwrap()).into_owned();
    assert!(!all.contains("ghp_SECRET"));
    for s in e.sessions() {
        e.call("sessions.stop", json!({"id": s["id"]})).unwrap(); // the harness may exist on this host
    }
    eventually(|| e.sessions().is_empty(), "stopped");
    // reopened by name
    let o = e.run(&["shell", "--backend", "bwrap", "mine", "--", "pwd"]);
    assert_eq!(String::from_utf8_lossy(&o.stdout).trim(), clone.to_str().unwrap());
    let o = e.run(&["list"]);
    assert!(String::from_utf8_lossy(&o.stdout).contains("clone mine"));
    // never pruned; rm refuses unpushed work without --force
    assert!(!String::from_utf8_lossy(&e.run(&["prune", "--dry-run"]).stdout).contains("clones"));
    git(&clone, &["-c", "user.name=a", "-c", "user.email=a@x", "commit", "-q", "--allow-empty", "-m", "local"]);
    let o = e.run(&["rm", "mine"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("unpushed"), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(e.run(&["rm", "--force", "mine"]).status.success());
    assert!(!clone.exists());
}


/// The daemon of this test HOME (its runtime dir in its environment), killed hard.
fn kill_daemon(e: &Env) {
    let rt = e.t.path().join("rt").display().to_string();
    for p in fs::read_dir("/proc").unwrap().flatten() {
        let (Ok(cmd), Ok(env)) = (fs::read(p.path().join("cmdline")), fs::read(p.path().join("environ"))) else { continue };
        let cmd = String::from_utf8_lossy(&cmd).into_owned();
        if cmd.contains("agentbox") && cmd.ends_with("daemon\0") && String::from_utf8_lossy(&env).contains(&format!("XDG_RUNTIME_DIR={rt}\0")) {
            let pid: i32 = p.file_name().to_string_lossy().parse().unwrap();
            unsafe { libc::kill(pid, libc::SIGKILL) };
        }
    }
}

#[test]
fn detach_key_in_the_cli_client() {
    let e = env();
    let v = e.create_pty(&["sh", "-c", "while read l; do echo \"got:$l\"; done"], false);
    let id = v["id"].as_str().unwrap().to_string();
    let mut ch = e.cmd(&["attach", &id]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let mut i = ch.stdin.take().unwrap();
    i.write_all(b"one\n").unwrap();
    std::thread::sleep(Duration::from_millis(500));
    i.write_all(&[agentbox::client::DETACH_KEY]).unwrap();
    let o = ch.wait_with_output().unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(String::from_utf8_lossy(&o.stdout).contains("got:one"));
    assert!(String::from_utf8_lossy(&o.stderr).contains("detached; agentbox attach"));
    std::thread::sleep(Duration::from_millis(300));
    assert!(e.sessions().iter().any(|s| s["id"] == id.as_str() && s["detached"] == true), "still running, detached");
    let o = e.run(&["stop", &id]);
    assert!(o.status.success());
    eventually(|| e.sessions().is_empty(), "stopped");
}

#[test]
fn shell_harness_gets_its_own_providers_and_auto_mode() {
    let mut e = env();
    e.login("github-copilot", "github_pat_REAL");
    e.login("litellm", "sk-REAL");
    fs::create_dir_all(e.home.join(".config/agentbox")).unwrap();
    fs::write(e.home.join(".config/agentbox/config.json"), r#"{"litellm": {"url": "https://llm.corp.example"}}"#).unwrap();
    e.vars.push(("AGENTBOX_TEST_LITELLM_MODELS".into(), "gpt-x,qwen".into()));
    let rec = e.t.path().join("rec.jsonl");
    let _ = fs::remove_file(&rec);
    let o = e.run(&["shell", "--harness", "opencode", "--backend", "bwrap", e.project.to_str().unwrap(), "--", "true"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let r: Value = serde_json::from_str(fs::read_to_string(&rec).unwrap().lines().last().unwrap()).unwrap();
    assert_eq!(r["harness"], "opencode");
    assert_eq!(r["policy"]["providers"], json!(["github-copilot", "litellm"]));
    assert_eq!(r["policy"]["litellm_host"], "llm.corp.example");
    let oc: Value = serde_json::from_str(r["env"]["OPENCODE_CONFIG_CONTENT"].as_str().unwrap()).unwrap();
    assert_eq!(oc["permission"], "allow");
    assert!(oc["provider"]["litellm"]["models"]["qwen"].is_object(), "{oc}");
    // litellm down: started with the other provider only
    e.vars.push(("AGENTBOX_TEST_LITELLM_MODELS".into(), "down".into()));
    let o = e.run(&["shell", "--harness", "opencode", "--backend", "bwrap", e.project.to_str().unwrap(), "--", "true"]);
    assert!(String::from_utf8_lossy(&o.stderr).contains("litellm unavailable"));
}

/// Run the CLI on a pseudo-terminal (util-linux `script`), typing `input`.
fn on_tty(e: &Env, args: &str, input: &str) -> String {
    let mut c = Command::new("script");
    c.args(["-qec", &format!("{} {args}", env!("CARGO_BIN_EXE_agentbox")), "/dev/null"])
        .env_clear()
        .envs(e.vars.iter().cloned())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());
    let mut ch = c.spawn().unwrap();
    let mut i = ch.stdin.take().unwrap();
    std::thread::sleep(Duration::from_millis(1500));
    i.write_all(input.as_bytes()).unwrap();
    let o = ch.wait_with_output().unwrap();
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[test]
fn approval_asks_on_a_terminal_and_again_after_a_change() {
    let e = env();
    if Command::new("script").arg("--version").output().is_err() || Command::new("nix-instantiate").arg("--version").output().is_err() {
        eprintln!("skipped: no script or nix");
        return;
    }
    let p = e.project.to_str().unwrap();
    fs::write(e.project.join("agentbox.nix"), "{ ... }: { network.hosts = [ \"example.org\" ]; }").unwrap();
    let out = on_tty(&e, &format!("allow {p}"), "n\n");
    assert!(out.contains("example.org (read)") && out.contains("not approved"), "{out}");
    let out = on_tty(&e, &format!("allow {p}"), "y\n");
    assert!(out.contains("approved"), "{out}");
    assert!(e.run(&["shell", "--backend", "bwrap", p, "--", "true"]).status.success()); // approved: no terminal needed
    assert!(!e.home.join(".config/agentbox/allowed").starts_with(&e.project));
    fs::write(e.project.join("agentbox.nix"), "{ ... }: { network.hosts = [ \"example.org\" \"evil.example\" ]; }").unwrap();
    assert_eq!(e.run(&["shell", "--backend", "bwrap", p, "--", "true"]).status.code(), Some(2)); // a change asks again
    let out = on_tty(&e, &format!("allow {p}"), "n\n");
    assert!(out.contains("+ evil.example (read)"), "{out}");
}

#[test]
fn clone_with_agentbox_nix_starts_only_after_approval() {
    let e = env();
    if Command::new("script").arg("--version").output().is_err() || Command::new("nix-instantiate").arg("--version").output().is_err() {
        eprintln!("skipped: no script or nix");
        return;
    }
    e.login("github", "ghp_SECRET");
    let src = e.t.path().join("src");
    fs::create_dir(&src).unwrap();
    git(&src, &["init", "-q", "-b", "main"]);
    fs::write(src.join("agentbox.nix"), "{ ... }: { network.hosts = [ \"example.org\" ]; }").unwrap();
    git(&src, &["add", "agentbox.nix"]);
    git(&src, &["-c", "user.name=a", "-c", "user.email=a@x", "commit", "-qm", "a"]);
    let o = e.run(&["run", "--detach", "--backend", "bwrap", "--repo", src.to_str().unwrap(), "--name", "theirs"]);
    assert_eq!(o.status.code(), Some(2), "a cloned agentbox.nix must not apply unapproved");
    assert!(String::from_utf8_lossy(&o.stderr).contains("agentbox allow"), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(e.sessions().is_empty());
    let clone = e.home.join(".local/state/agentbox/clones/theirs");
    let out = on_tty(&e, &format!("allow {}", clone.display()), "y\n");
    assert!(out.contains("example.org") && out.contains("approved"), "{out}");
    let o = e.run(&["shell", "--backend", "bwrap", "theirs", "--", "pwd"]);
    assert_eq!(String::from_utf8_lossy(&o.stdout).trim(), clone.to_str().unwrap(), "{}", String::from_utf8_lossy(&o.stderr));
}

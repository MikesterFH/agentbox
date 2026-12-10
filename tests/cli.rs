//! The CLI end to end, with the sandbox start replaced by the AGENTBOX_TEST_SANDBOX seam.
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::{json, Value};

struct Env {
    _t: tempfile::TempDir,
    home: PathBuf,
    project: PathBuf,
    build: PathBuf,
    rec: PathBuf,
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
    let rec = t.path().join("rec.jsonl");
    Env { home, project, build, rec, _t: t }
}

impl Env {
    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_agentbox"));
        c.args(args)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("HOME", &self.home)
            .env("XDG_RUNTIME_DIR", self.home.join("run"))
            .env("AGENTBOX_SESSION_BUILD", &self.build)
            .env("AGENTBOX_TEST_SANDBOX", &self.rec)
            .env("AGENTBOX_TEST_HOST_OS", "linux")
            .env("AGENTBOX_TEST_KVM", "0")
            .env("AGENTBOX_DAEMON_IDLE", "3")
            .stdin(Stdio::null());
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
    fn records(&self) -> Vec<Value> {
        fs::read_to_string(&self.rec).unwrap_or_default().lines().map(|l| serde_json::from_str(l).unwrap()).collect()
    }
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn p(x: &Path) -> &str {
    x.to_str().unwrap()
}

#[test]
fn run_without_login_names_the_logins() {
    let e = env();
    let o = e.run(&["run", "--backend", "bwrap", p(&e.project)]);
    assert_eq!(o.status.code(), Some(2), "{}", err(&o));
    assert!(err(&o).contains("agentbox login anthropic"), "{}", err(&o));
}

#[test]
fn run_records_placeholder_only_env() {
    let e = env();
    e.login("anthropic", "sk-ant-oat01-REALSECRET\n");
    let o = e.run(&["run", "--backend", "bwrap", p(&e.project)]);
    assert!(o.status.success(), "{}", err(&o));
    let r = &e.records()[0];
    assert_eq!(r["harness"], "claude-code");
    assert_eq!(r["backend"], "bwrap");
    assert_eq!(r["cmd"], json!(["claude", "--dangerously-skip-permissions"]));
    assert!(!r.to_string().contains("REALSECRET"));
    assert_eq!(r["env"]["CLAUDE_CODE_OAUTH_TOKEN"], "sk-ant-oat01-agentbox-placeholder");
    assert_eq!(r["policy"]["providers"], json!(["anthropic"]));
    let stored = fs::read_to_string(e.home.join(".config/agentbox/secrets/anthropic")).unwrap();
    assert_eq!(stored.trim(), "sk-ant-oat01-REALSECRET");
}

#[test]
fn shell_runs_the_command_in_the_project() {
    let e = env();
    e.login("anthropic", "k");
    let o = e.cmd(&["shell", "--backend", "bwrap", p(&e.project), "--", "pwd"]).env("AGENTBOX_TEST_EXEC", "1").output().unwrap();
    assert!(o.status.success(), "{}", err(&o));
    assert_eq!(String::from_utf8_lossy(&o.stdout).trim(), fs::canonicalize(&e.project).unwrap().to_str().unwrap());
}

#[test]
fn exit_code_of_the_command_is_kept() {
    let e = env();
    e.login("anthropic", "k");
    let o = e.cmd(&["shell", "--backend", "bwrap", p(&e.project), "--", "sh", "-c", "exit 7"]).env("AGENTBOX_TEST_EXEC", "1").output().unwrap();
    assert_eq!(o.status.code(), Some(7), "{}", err(&o));
}

#[test]
fn backend_platform_and_kvm_checks() {
    let e = env();
    e.login("anthropic", "k");
    let o = e.run(&["run", "--backend", "seatbelt", p(&e.project)]);
    assert_eq!(o.status.code(), Some(2));
    assert!(err(&o).contains("backend seatbelt does not run on linux; use --backend bwrap"), "{}", err(&o));
    let o = e.run(&["run", "--backend", "microvm", p(&e.project)]);
    assert!(err(&o).contains("needs /dev/kvm"), "{}", err(&o));
}

#[test]
fn model_is_checked_and_passed() {
    let e = env();
    e.login("anthropic", "k");
    let o = e.run(&["run", "--backend", "bwrap", "--model", "litellm/x", p(&e.project)]);
    assert_eq!(o.status.code(), Some(2));
    assert!(err(&o).contains("harness claude-code has no provider litellm"), "{}", err(&o));
    let o = e.run(&["run", "--backend", "bwrap", "--model", "anthropic/claude-opus-5-5", p(&e.project)]);
    assert!(o.status.success(), "{}", err(&o));
    assert_eq!(e.records()[0]["cmd"], json!(["claude", "--dangerously-skip-permissions", "--model", "claude-opus-5-5"]));
}

#[test]
fn unknown_login_and_empty_credential() {
    let e = env();
    let o = e.run(&["login", "nope", p(&e.project)]);
    assert_eq!(o.status.code(), Some(2));
    assert!(err(&o).contains("unknown login 'nope'"), "{}", err(&o));
    let o = e.run(&["login", "anthropic"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(err(&o).contains("empty credential"), "{}", err(&o));
}

#[test]
fn init_writes_once_and_never_through_a_symlink() {
    let e = env();
    let o = e.run(&["init", p(&e.project)]);
    assert!(o.status.success(), "{}", err(&o));
    assert!(e.project.join("agentbox.nix").is_file());
    let o = e.run(&["init", p(&e.project)]);
    assert!(err(&o).contains("exists, not overwritten"));
    let q = e.project.join("q");
    fs::create_dir(&q).unwrap();
    std::os::unix::fs::symlink(e.home.join("victim"), q.join("agentbox.nix")).unwrap();
    let o = e.run(&["init", p(&q)]);
    assert_eq!(o.status.code(), Some(2));
    assert!(!e.home.join("victim").exists());
}

#[test]
fn restore_marker_blocks_the_start() {
    let e = env();
    e.login("anthropic", "k");
    assert!(e.run(&["run", "--backend", "bwrap", p(&e.project)]).status.success());
    let state_dir = PathBuf::from(e.records()[0]["state_dir"].as_str().unwrap());
    let st = state_dir.parent().unwrap(); // the project's key dir
    fs::write(st.join("restore-failed"), "agentbox.nix").unwrap();
    let o = e.run(&["run", "--backend", "bwrap", p(&e.project)]);
    assert_eq!(o.status.code(), Some(2));
    assert!(err(&o).contains("could not restore protected files"), "{}", err(&o));
}

#[test]
fn help_lists_the_commands() {
    let e = env();
    let out = String::from_utf8_lossy(&e.run(&["--help"]).stdout).into_owned();
    for c in ["run", "shell", "build", "prefetch", "login", "init", "allow", "models", "doctor", "list", "stop", "rm", "prune", "attach", "detach"] {
        assert!(out.contains(&format!("\n  {c} ")), "{c} missing: {out}");
    }
}

#[test]
fn login_stores_from_stdin_private_and_doctor_shows_it() {
    use std::os::unix::fs::PermissionsExt;
    let e = env();
    e.login("anthropic", "sk-ant-REAL\n");
    let f = e.home.join(".config/agentbox/secrets/anthropic");
    assert_eq!(fs::read_to_string(&f).unwrap(), "sk-ant-REAL");
    assert_eq!(fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(fs::metadata(f.parent().unwrap()).unwrap().permissions().mode() & 0o777, 0o700);
    let o = e.run(&["doctor"]);
    let out = String::from_utf8_lossy(&o.stdout).into_owned();
    assert!(out.contains("login anthropic: stored") && out.contains("login github-copilot: missing"), "{out}");
    assert!(out.contains("backend microvm: no /dev/kvm") && out.contains("backend seatbelt: macOS only"), "{out}");
    assert!(!out.contains("sk-ant-REAL"));
}

#[test]
fn strict_microvm_refused_before_any_build_and_seatbelt_strict_too() {
    let e = env();
    e.login("anthropic", "k");
    let mut c = e.cmd(&["run", "--backend", "microvm", "--mode", "strict", p(&e.project)]);
    c.env("AGENTBOX_TEST_KVM", "1").env("AGENTBOX_SESSION_BUILD", e.home.join("no-build"));
    let o = c.output().unwrap();
    assert_eq!(o.status.code(), Some(2));
    assert!(err(&o).contains("strict mode is not supported by the microvm backend"), "{}", err(&o));
    let mut c = e.cmd(&["run", "--backend", "seatbelt", "--mode", "strict", p(&e.project)]);
    c.env("AGENTBOX_TEST_HOST_OS", "darwin");
    let o = c.output().unwrap();
    assert_eq!(o.status.code(), Some(2));
    assert!(err(&o).contains("strict"), "{}", err(&o));
    assert!(e.records().is_empty());
}

#[test]
fn init_global_writes_into_the_config_dir() {
    let e = env();
    let o = e.run(&["init", "--global"]);
    assert!(o.status.success(), "{}", err(&o));
    assert!(fs::read_to_string(e.home.join(".config/agentbox/config.nix")).unwrap().contains("pkgs"));
}

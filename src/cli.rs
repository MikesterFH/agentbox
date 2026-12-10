//! agentbox command line: for people. Programs use the daemon's API (no JSON output here).
use std::io::{IsTerminal, Read};
use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};
use serde_json::Value;

use crate::start::{self, err_text, StartArgs};
use crate::{approval, config, nixeval, oauth, paths, secrets};

#[derive(Parser)]
#[command(name = "agentbox", about = "Run an AI agent isolated behind a credential proxy.", version)]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(clap::Args, Clone)]
struct SessionFlags {
    #[arg(long)]
    harness: Option<String>,
    #[arg(long, value_parser = ["microvm", "bwrap", "seatbelt"])]
    backend: Option<String>,
    #[arg(long, value_parser = ["registries", "strict"])]
    mode: Option<String>,
    /// start with this model: <provider>/<id>
    #[arg(long)]
    model: Option<String>,
}

#[derive(Subcommand)]
enum Cmd {
    /// start the harness on DIR
    Run {
        #[command(flatten)]
        f: SessionFlags,
        /// keep running in the background (agentbox attach)
        #[arg(long)]
        detach: bool,
        /// clone this repo (on the host, with the GitHub login) and start on the clone
        #[arg(long)]
        repo: Option<String>,
        /// the clone's name (default: the repo's)
        #[arg(long)]
        name: Option<String>,
        /// the branch to clone
        #[arg(long)]
        branch: Option<String>,
        /// a project dir or a clone's name
        dir: Option<String>,
    },
    /// a shell (or CMD after --) with the same isolation
    Shell {
        #[command(flatten)]
        f: SessionFlags,
        /// DIR, then CMD (after --)
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        rest: Vec<String>,
    },
    /// only build DIR's session image (no session), e.g. to warm the store
    Build {
        #[command(flatten)]
        f: SessionFlags,
        #[arg(default_value = ".")]
        dir: String,
    },
    /// strict mode: fill DIR's dependency cache
    Prefetch {
        #[arg(default_value = ".")]
        dir: String,
    },
    /// store a real credential on this host (read from stdin)
    Login {
        #[arg(value_name = "NAME")]
        provider: String,
        #[arg(default_value = ".")]
        dir: String,
    },
    /// write a commented config template (DIR/agentbox.nix, or the global one)
    Init {
        #[arg(long = "global")]
        global: bool,
        #[arg(default_value = ".")]
        dir: String,
    },
    /// approve DIR's agentbox.nix (shows what it adds)
    Allow {
        #[arg(default_value = ".")]
        dir: String,
    },
    /// the models of the logged-in providers
    Models {
        #[arg(long)]
        harness: Option<String>,
    },
    /// backends and credentials available here
    Doctor,
    /// sandboxes and their running sessions
    List,
    /// stop a session
    Stop { id: String },
    /// remove a sandbox's state (home, logs, cache, guard state)
    Rm {
        /// a project path, clone name or sandbox id
        target: String,
        #[arg(long)]
        harness: Option<String>,
        /// also a clone with unpushed work
        #[arg(long)]
        force: bool,
    },
    /// remove orphaned sandboxes and what crashed sessions left behind
    Prune {
        #[arg(long)]
        dry_run: bool,
    },
    /// reopen a detached session
    Attach { target: String },
    /// detach a session (it keeps running)
    Detach { id: String },
    #[command(hide = true)]
    Proxy,
    #[command(hide = true)]
    Daemon,
    #[command(hide = true)]
    Supervisor,
}

pub fn fail(msg: impl std::fmt::Display) -> i32 {
    eprintln!("agentbox: {msg}");
    2
}

fn flags_args(f: &SessionFlags, dir: &str, cmd: Vec<String>) -> StartArgs {
    StartArgs { dir: PathBuf::from(dir), harness: f.harness.clone(), backend: f.backend.clone(), mode: f.mode.clone(), model: f.model.clone(), cmd }
}

/// shell's DIR and CMD: `shell [DIR] [--] CMD...`
fn split_shell(rest: &[String]) -> (String, Vec<String>) {
    match rest.split_first() {
        None => (".".into(), vec![]),
        Some((first, tail)) if first == "--" => (".".into(), tail.to_vec()),
        Some((first, tail)) => {
            let cmd = if tail.first().map(String::as_str) == Some("--") { tail[1..].to_vec() } else { tail.to_vec() };
            (first.clone(), cmd)
        }
    }
}

pub fn main() -> i32 {
    crate::signals::install();
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            let _ = e.print();
            return if e.use_stderr() { 2 } else { 0 };
        }
    };
    let r = match cli.command {
        Cmd::Run { f, detach, repo, name, branch, dir } => crate::client::run(&f.harness, &f.backend, &f.mode, &f.model, detach, repo, name, branch, dir),
        Cmd::Shell { f, rest } => {
            let (dir, mut cmd) = split_shell(&rest);
            if cmd.is_empty() {
                cmd = vec!["bash".into()];
            }
            crate::client::shell(flags_args(&f, &dir, cmd))
        }
        Cmd::Build { f, dir } => match start::build_only(&flags_args(&f, &dir, vec![])) {
            Ok(p) => {
                println!("{}", p.display());
                Ok(0)
            }
            Err(e) => Ok(fail(err_text(&e))),
        },
        Cmd::Prefetch { dir } => start::prefetch(Path::new(&dir)),
        Cmd::Login { provider, dir } => Ok(login(&provider, &dir)),
        Cmd::Init { global, dir } => Ok(init(global, &dir)),
        Cmd::Allow { dir } => Ok(allow(&dir)),
        Cmd::Models { harness } => crate::client::models(harness),
        Cmd::Doctor => Ok(doctor()),
        Cmd::List => crate::client::list(),
        Cmd::Stop { id } => crate::client::stop(&id),
        Cmd::Rm { target, harness, force } => crate::client::rm(&target, harness, force),
        Cmd::Prune { dry_run } => crate::client::prune(dry_run),
        Cmd::Attach { target } => crate::client::attach(&target),
        Cmd::Detach { id } => crate::client::detach(&id),
        Cmd::Proxy => crate::proxy::main(),
        Cmd::Daemon => crate::daemon::main(),
        Cmd::Supervisor => crate::supervisor::main(),
    };
    let code = match r {
        Ok(c) => c,
        Err(e) => fail(err_text(&e)),
    };
    match crate::signals::signaled() {
        Some(sig) => 128 + sig,
        _ => code,
    }
}

fn show_binding(i: &Value, project_integrations: &[String], project_file: Option<&Path>) {
    let c = &i["credential"];
    let name = i["name"].as_str().unwrap_or("");
    let src = match project_file {
        Some(f) if project_integrations.iter().any(|n| n == name) => format!("{} (project file)", f.display()),
        _ => "the global config".into(),
    };
    let hosts: Vec<String> = i["hosts"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .map(|h| match h {
            Value::String(s) => format!("{s} (read)"),
            o => format!("{} ({})", o["host"].as_str().unwrap_or(""), o["methods"].as_str().unwrap_or("read")),
        })
        .collect();
    let scheme = c["scheme"].as_str().map(|s| format!(", scheme {s}")).unwrap_or_default();
    eprintln!(
        "agentbox: the {name} token will be sent only to: {}\n  header {}{scheme}; defined in {src}",
        hosts.join(", "),
        c["header"].as_str().unwrap_or("authorization")
    );
}

/// Read a secret without echo on a terminal, else from stdin.
fn read_secret(prompt: &str) -> String {
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        use rustix::termios::{tcgetattr, tcsetattr, LocalModes, OptionalActions};
        eprint!("{prompt}");
        let old = tcgetattr(&stdin).ok();
        if let Some(o) = &old {
            let mut t = o.clone();
            t.local_modes.remove(LocalModes::ECHO);
            let _ = tcsetattr(&stdin, OptionalActions::Now, &t);
        }
        let mut line = String::new();
        let _ = stdin.read_line(&mut line);
        if let Some(o) = &old {
            let _ = tcsetattr(&stdin, OptionalActions::Now, o);
        }
        eprintln!();
        line
    } else {
        let mut s = String::new();
        let _ = stdin.lock().read_to_string(&mut s);
        s
    }
}

fn login(name: &str, dir: &str) -> i32 {
    if !secrets::logins().contains(&name) {
        // an integration of the project's or the global config
        let b = match start::approved_project(Path::new(dir), approval::interactive())
            .and_then(|(pf, c)| nixeval::build_from(pf, c, "bwrap", "registries", None))
        {
            Ok(b) => b,
            Err(e) => return fail(err_text(&e)),
        };
        let found = match b.policy() {
            Ok(p) => p["integrations"].as_array().cloned().unwrap_or_default(),
            Err(e) => return fail(e),
        };
        let Some(i) = found.iter().find(|i| i["name"] == name).cloned() else {
            let mut names: Vec<&str> = found.iter().filter_map(|i| i["name"].as_str()).collect();
            names.sort();
            return fail(format!(
                "unknown login '{name}'; providers: {}; integrations: {}",
                secrets::logins().join(", "),
                if names.is_empty() { "none".into() } else { names.join(", ") }
            ));
        };
        if !i["credential"].is_object() {
            return fail(format!("integration {name} has no credential"));
        }
        let pints: Vec<String> = b.project.as_ref().and_then(|p| p.get("integrations")).and_then(Value::as_object).map(|o| o.keys().cloned().collect()).unwrap_or_default();
        show_binding(&i, &pints, b.project_file.as_deref());
        if i["credential"]["type"] == "oauth" {
            let Some(res) = i["resource"].as_str() else { return fail(format!("integration {name} has no mcp.url to log in to")) };
            let open = |u: &str| {
                let opener = if cfg!(target_os = "macos") { "open" } else { "xdg-open" };
                let _ = std::process::Command::new(opener).arg(u).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn();
            };
            return match oauth::login(name, res, &open, secrets::now()).map_err(anyhow::Error::from).and_then(|rec| oauth::store_login(&i, &rec)) {
                Ok(()) => 0,
                Err(e) => fail(e),
            };
        }
        let v = read_secret(&format!("{name} credential: "));
        return match secrets::store_integration(&i, &v) {
            Ok(()) => 0,
            Err(e) => fail(e),
        };
    }
    let v = read_secret(&format!("{name} credential: "));
    match secrets::store(name, &v) {
        Ok(()) => 0,
        Err(e) => fail(e),
    }
}

const TPL_PROJECT: &str = include_str!("agentbox/templates/agentbox.nix");
const TPL_GLOBAL: &str = include_str!("agentbox/templates/config.nix");

fn init(global: bool, dir: &str) -> i32 {
    let (target, text) = if global { (nixeval::global_config_path(), TPL_GLOBAL) } else { (Path::new(dir).join(nixeval::PROJECT_FILE), TPL_PROJECT) };
    if let Some(p) = target.parent() {
        if let Err(e) = std::fs::create_dir_all(p) {
            return fail(format!("{}: {e}", target.display()));
        }
    }
    // O_EXCL refuses an existing file and, even a dangling, symlink.
    let parent = target.parent().unwrap_or(Path::new("."));
    let r = crate::fsx::open_dir(&std::fs::canonicalize(parent).unwrap_or(parent.to_path_buf()))
        .and_then(|d| crate::fsx::create_excl_at(std::os::fd::AsFd::as_fd(&d), target.file_name().unwrap(), 0o644, text.as_bytes()));
    match r {
        Ok(()) => {
            println!("agentbox: wrote {}", target.display());
            0
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => fail(format!("{} exists, not overwritten", target.display())),
        Err(e) => fail(format!("{}: {e}", target.display())),
    }
}

fn allow(dir: &str) -> i32 {
    let p = config::resolve_path(Path::new(dir));
    let (f, data) = match nixeval::read_nearest(&p) {
        Ok(Some(x)) => x,
        Ok(None) => return fail(format!("no agentbox.nix in {} or above", p.display())),
        Err(e) => return fail(err_text(&e)),
    };
    let cfg = match nixeval::eval_bytes(&data) {
        Ok(c) => c,
        Err(e) => return fail(err_text(&e)),
    };
    if approval::is_approved(&f, &cfg) {
        println!("agentbox: {} is approved", f.display());
        return 0;
    }
    eprint!("agentbox: {}", approval::describe(&f, &cfg));
    if !std::io::stdin().is_terminal() {
        return fail("allow asks on a terminal");
    }
    if approval::ask("Allow this agentbox.nix?") {
        match approval::approve(&f, &cfg) {
            Ok(()) => {
                println!("agentbox: approved {}", f.display());
                0
            }
            Err(e) => fail(e),
        }
    } else {
        fail("not approved")
    }
}

fn which(n: &str) -> bool {
    std::env::var_os("PATH").is_some_and(|p| std::env::split_paths(&p).any(|d| d.join(n).is_file()))
}

fn doctor() -> i32 {
    let have = secrets::load_all();
    println!("config: {}", paths::config_json().display());
    println!("backend microvm: {}", if start::kvm_available() { "available" } else { "no /dev/kvm" });
    println!("backend bwrap: {}", if which("bwrap") { "available" } else { "bwrap not found" });
    println!("backend seatbelt: {}", if Path::new("/usr/bin/sandbox-exec").exists() { "available" } else { "macOS only" });
    for p in secrets::logins() {
        println!("login {p}: {}", if have.contains_key(p) { "stored" } else { "missing" });
    }
    let cfg = start::load_host_config().unwrap_or_default();
    if let Some(l) = &cfg.litellm {
        println!("litellm: {}", l.url);
    }
    let g = nixeval::global_config_path();
    let p = std::env::current_dir().unwrap_or_default().join(nixeval::PROJECT_FILE);
    for (kind, f) in [("global", &g), ("project", &p)] {
        println!("config {kind}: {} ({})", f.display(), if f.is_file() { "found" } else { "missing" });
    }
    println!("daemon: {}", if crate::client::daemon_running() { "running" } else { "not running (starts on demand)" });
    if !which("nix-build") {
        println!("integrations: skipped (nix not found)");
        return 0;
    }
    let found = start::approved_project(Path::new("."), false)
        .and_then(|(pf, c)| nixeval::build_from(pf, c, "bwrap", &cfg.default_mode, None))
        .and_then(|b| b.policy());
    let found = match found {
        Ok(p) => p["integrations"].as_array().cloned().unwrap_or_default(),
        Err(e) => {
            let t = err_text(&e);
            println!("integrations: cannot evaluate the config ({})", t.lines().next().unwrap_or(""));
            return 0;
        }
    };
    for i in found {
        let n = i["name"].as_str().unwrap_or("");
        if !i["credential"].is_object() {
            println!("integration {n}: no credential");
            continue;
        }
        let st = match secrets::integration_status(&i, secrets::now()) {
            secrets::Status::Ok => "login stored".to_string(),
            secrets::Status::Changed => format!("login binding changed (run agentbox login {n})"),
            secrets::Status::Expired => format!("login expired (run agentbox login {n})"),
            secrets::Status::Missing => "login missing".into(),
        };
        println!("integration {n}: {st}");
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_dir_and_cmd() {
        let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(split_shell(&v(&["proj", "--", "bash", "x.sh"])), ("proj".into(), v(&["bash", "x.sh"])));
        assert_eq!(split_shell(&v(&["proj", "cat"])), ("proj".into(), v(&["cat"])));
        assert_eq!(split_shell(&v(&["--", "pwd"])), (".".into(), v(&["pwd"])));
        assert_eq!(split_shell(&v(&[])), (".".into(), v(&[])));
    }
}

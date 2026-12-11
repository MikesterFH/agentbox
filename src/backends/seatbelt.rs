//! macOS Seatbelt backend (sandbox-exec): deny by default, network only to the proxy.
//!
//! There is no mount namespace: the agent sees host paths. Its home is the session's state dir, the
//! rest of the real home is unreadable, and the only writable places are the project, that state dir
//! and rw mounts. Weaker than microvm: the agent shares the host kernel and the host's loopback, where
//! a per-session socat port leads to the proxy.
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use anyhow::{bail, Result};

use crate::config::{resolve_path, Session};
use crate::guard::{plain_file, protected_parents, read_only_paths};
use crate::harness::LaunchSpec;
use crate::worktree::checkout_read_only;

pub const SANDBOX_EXEC: &str = "/usr/bin/sandbox-exec";

/// An SBPL string literal.
fn q(p: impl AsRef<Path>) -> String {
    format!("\"{}\"", p.as_ref().display().to_string().replace('\\', "\\\\").replace('"', "\\\""))
}

/// p as a literal in an SBPL #"..." regex, which cannot hold a quote: that one matches any char.
fn re(p: &Path) -> String {
    p.display()
        .to_string()
        .chars()
        .map(|c| match c {
            '.' | '[' | ']' | '(' | ')' | '*' | '+' | '?' | '{' | '}' | '|' | '^' | '$' | '\\' => format!("\\{c}"),
            '"' => ".".into(),
            c => c.to_string(),
        })
        .collect()
}

/// opencode's TUI talks to a local server; on the shared loopback it gets a fixed port, so the
/// profile can open exactly that one. A per-session password keeps the host's other processes off it.
pub fn opencode_cmd(port: u16) -> Vec<String> {
    vec![
        "bash".into(),
        "-c".into(),
        format!(
            "export OPENCODE_SERVER_PASSWORD=$(od -An -tx1 -N16 /dev/urandom | tr -d ' \\n'); \
             export OPENCODE_PASSWORD=$OPENCODE_SERVER_PASSWORD; \
             opencode serve --hostname 127.0.0.1 --port {port} >/dev/null 2>&1 & trap 'kill $!' EXIT; \
             for _ in $(seq 100); do (exec 3<>/dev/tcp/127.0.0.1/{port}) 2>/dev/null && break; sleep 0.1; done; \
             opencode --server http://127.0.0.1:{port} \"$@\""
        ),
        "_".into(),
    ]
}

/// The deny rules that keep a repo's protected files as they are.
fn repo_denies(root: &Path) -> Result<Vec<String>> {
    let mut v = Vec::new();
    for p in checkout_read_only(root)? {
        // first: creates commondir
        v.push(format!("(deny file-write* (subpath {}))", q(&p)));
    }
    for rel in read_only_paths() {
        if plain_file(root, &rel) {
            v.push(format!("(deny file-write* (literal {}))", q(root.join(&rel))));
        }
    }
    // their dirs: renamed away and replaced, the file in the new one would not match the literal above
    for d in protected_parents(root) {
        v.push(format!("(deny file-write* (literal {}))", q(&d)));
    }
    // .git itself: renamed away and replaced by a symlink, host git would read a config the denies above miss
    if root.join(".git").exists() {
        v.push(format!("(deny file-write* (literal {}))", q(root.join(".git"))));
    }
    // a nested repo host git would run: no .git entry below the top, nor its config.worktree, commondir or
    // hooks, even ones that do not exist yet (.git/config of the top repo is writable and restored)
    v.push(format!(
        "(deny file-write* (regex #\"^{}/(.+/)?\\.git(/(config\\.worktree|commondir|hooks(/.*)?))?$\"))",
        re(root)
    ));
    v.push(format!("(deny file-write* (regex #\"^{}/.+/\\.git/config$\"))", re(root)));
    Ok(v)
}

/// All paths real (resolved): Seatbelt matches /private/var, never the /var symlink.
/// mounts: (host path, writable).
pub fn profile(home: &Path, project: &Path, state: &Path, ca: &Path, port: u16, local_ports: &[u16], mounts: &[(PathBuf, bool)]) -> Result<String> {
    // stat on each ancestor of project and state: realpath() in node and python walks them.
    let mut anc: Vec<String> = [project, state]
        .iter()
        .flat_map(|p| p.ancestors().skip(1).filter(|a| a.starts_with(home)).map(|a| a.display().to_string()).collect::<Vec<_>>())
        .collect();
    anc.sort();
    anc.dedup();
    let mut l: Vec<String> = vec![
        "(version 1)".into(),
        "(deny default)".into(),
        "(allow process-exec process-fork)".into(),
        "(allow signal (target same-sandbox))".into(),
        "(allow process-info* (target same-sandbox))".into(),
        "(allow user-preference-read sysctl-read ipc-posix-sem ipc-posix-shm pseudo-tty)".into(),
        // getpwuid; every other mach service (Keychain, LaunchServices' `open`, pasteboard) stays denied
        "(allow mach-lookup (global-name \"com.apple.system.opendirectoryd.libinfo\"))".into(),
        "(allow file-read*)".into(),
        format!("(deny file-read* (subpath {}) (subpath \"/private/var/folders\") (subpath \"/Volumes\"))", q(home)),
        if anc.is_empty() { String::new() } else { format!("(allow file-read-metadata {})", anc.iter().map(|a| format!("(literal {})", q(a))).collect::<Vec<_>>().join(" ")) },
        format!("(allow file-read* file-write* (subpath {}) (subpath {}))", q(project), q(state)),
        format!("(allow file-read* (literal {}))", q(ca)),
    ];
    for (m, rw) in mounts {
        l.push(if *rw { format!("(allow file-read* file-write* (subpath {}))", q(m)) } else { format!("(allow file-read* (subpath {}))", q(m)) });
    }
    l.push("(allow file-read* file-write* file-ioctl (literal \"/dev/null\") (literal \"/dev/zero\") (literal \"/dev/tty\") (literal \"/dev/ptmx\") (regex #\"^/dev/ttys[0-9]+$\") (subpath \"/dev/fd\"))".into());
    l.push(format!("(allow network-outbound (remote ip \"localhost:{port}\"))"));
    // a server the agent runs for itself (opencode): only this port, never the host's other services
    for p in local_ports {
        l.push(format!("(allow network-bind network-inbound (local ip \"localhost:{p}\"))\n(allow network-outbound (remote ip \"localhost:{p}\"))"));
    }
    l.extend(repo_denies(project)?);
    for (m, rw) in mounts {
        if *rw {
            for r in crate::mounts::repos_in(m) {
                l.extend(repo_denies(&r)?);
            }
        }
    }
    Ok(l.join("\n") + "\n")
}

/// argv and the complete (cleared) environment for one sandboxed command.
pub fn seatbelt_argv(s: &Session, spec: &LaunchSpec, ca_cert: &Path, port: u16, cmd: &[String], local_ports: &[u16]) -> Result<(Vec<String>, BTreeMap<String, String>)> {
    let (home, project, state) = (resolve_path(&crate::paths::home()), resolve_path(&s.project), resolve_path(&s.state_dir));
    let ca = resolve_path(ca_cert);
    let mut env = super::sandbox_env(spec, &state.display().to_string(), &ca.display().to_string(), port);
    env.insert("PATH".into(), super::sandbox_path(s.build.as_ref()));
    env.insert("TMPDIR".into(), state.join(".tmp").display().to_string());
    let mounts: Vec<(PathBuf, bool)> = s.mounts.iter().map(|m| (resolve_path(&m.host), m.rw)).collect();
    let mut argv = vec![SANDBOX_EXEC.to_string(), "-p".into(), profile(&home, &project, &state, &ca, port, local_ports, &mounts)?];
    argv.extend(cmd.iter().cloned());
    Ok((argv, env))
}

/// Hand the terminal to pgid (no-op without a tty). SIGTTOU is ignored while doing it.
fn foreground(pgid: i32) {
    unsafe {
        if libc::isatty(0) == 0 {
            return;
        }
        let old = libc::signal(libc::SIGTTOU, libc::SIG_IGN);
        libc::tcsetpgrp(0, pgid);
        libc::signal(libc::SIGTTOU, old);
    }
}

/// Stops this process (Ctrl-Z of the child's group); a test replaces it.
pub static SUSPEND: std::sync::Mutex<fn()> = std::sync::Mutex::new(|| unsafe {
    libc::kill(libc::getpid(), libc::SIGSTOP);
});

/// Run in its own process group (made the terminal's foreground group), then kill the whole group:
/// a daemonized child must not outlive the session and write after the guard ran. Ctrl-Z stops the
/// child's group, not us: we stop too, and continue the group when resumed.
/// shortcut: a child that calls setsid() escapes the group; the guard's fingerprint warning at the next start catches it.
pub fn run_group(argv: &[String], env: &BTreeMap<String, String>, cwd: &Path, grace: Duration) -> Result<i32> {
    use std::os::unix::process::CommandExt;
    let mut c = Command::new(&argv[0]);
    c.args(&argv[1..]).env_clear().envs(env).current_dir(cwd).process_group(0);
    let child = c.spawn()?;
    let pid = child.id() as i32;
    let _t = crate::signals::track(child.id());
    let code;
    foreground(pid);
    loop {
        let mut st = 0;
        let r = unsafe { libc::waitpid(pid, &mut st, libc::WUNTRACED) };
        if r < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            code = 1;
            break;
        }
        if !libc::WIFSTOPPED(st) {
            code = if libc::WIFEXITED(st) { libc::WEXITSTATUS(st) } else { 128 + libc::WTERMSIG(st) };
            break;
        }
        if libc::WSTOPSIG(st) == libc::SIGTSTP {
            // Ctrl-Z: stop with it; TTIN/TTOU only mean "not foreground yet"
            foreground(unsafe { libc::getpgrp() });
            (SUSPEND.lock().unwrap())();
        }
        foreground(pid);
        unsafe { libc::killpg(pid, libc::SIGCONT) };
    }
    for (sig, wait) in [(libc::SIGTERM, grace), (libc::SIGKILL, Duration::ZERO)] {
        if unsafe { libc::killpg(pid, sig) } != 0 {
            break;
        }
        std::thread::sleep(wait);
    }
    foreground(unsafe { libc::getpgrp() });
    Ok(code)
}

pub fn launch(s: &Session, spec: &LaunchSpec, proxy_sock: &Path, ca_cert: &Path, cmd: &[String]) -> Result<i32> {
    use crate::session::{free_port, listening, socat_log, wait_for};
    if s.mode == "strict" {
        // shortcut: no offline cache overlay without a mount namespace; add a read-only cache path + npm/uv offline.
        bail!("strict mode is not supported by the seatbelt backend yet");
    }
    let port = free_port()?;
    std::fs::create_dir_all(s.state_dir.join(".tmp"))?;
    let log = std::fs::OpenOptions::new().append(true).create(true).open(socat_log(s))?;
    let mut bridge = Command::new("socat")
        .arg(format!("TCP-LISTEN:{port},bind=127.0.0.1,fork,reuseaddr"))
        .arg(format!("UNIX-CONNECT:{}", proxy_sock.display()))
        .stderr(log)
        .spawn()?;
    let r = (|| {
        wait_for(|| listening(port), &mut bridge, &format!("socat on port {port}"), Duration::from_secs(60))?;
        let mut local = vec![];
        let mut cmd = cmd.to_vec();
        if s.harness.name() == "opencode" && cmd.first().map(String::as_str) == Some("opencode") && cmd == spec.argv {
            local.push(free_port()?);
            let rest = cmd.split_off(1);
            cmd = opencode_cmd(local[0]);
            cmd.extend(rest);
        }
        let (argv, env) = seatbelt_argv(s, spec, ca_cert, port, &cmd, &local)?;
        run_group(&argv, &env, &s.project, Duration::from_secs(1))
    })();
    let _ = bridge.kill();
    let _ = bridge.wait();
    r
}

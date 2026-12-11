//! microVM backend (microvm.nix guest, cloud-hypervisor).
//!
//! The guest image is built per session configuration (Build.vm); all share sources and sockets are
//! relative paths, resolved in a per-session runtime dir the runner starts in.
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{bail, Result};

use crate::config::Session;
use crate::harness::LaunchSpec;

pub fn runtime_dir(s: &Session) -> PathBuf {
    crate::paths::runtime_base().join(format!("{}-{}-vm", s.key().file_name().unwrap().to_string_lossy(), s.harness.name()))
}

pub struct Cmds {
    pub virtiofsd: Vec<Vec<String>>,
    pub runner: Vec<String>,
}

/// The virtiofsd daemons and the VM runner for one session (all started with cwd = run).
pub fn microvm_cmd(s: &Session) -> Result<Cmds> {
    if s.worktree.is_some() {
        // shortcut: no share for a worktree's shared git dir (a third virtiofsd never connected in CI);
        // add one, with hooks/ and config read-only, once the microvm backend is in use.
        bail!("git worktrees are not supported by the microvm backend yet; use --backend bwrap");
    }
    if !s.mounts.is_empty() {
        // shortcut: cloud-hypervisor never connected a third virtiofsd in CI; mounts need one share each.
        bail!("project mounts are not supported by the microvm backend yet; use --backend bwrap");
    }
    let runner = std::env::var_os("AGENTBOX_VM_RUNNER")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| s.build.as_ref().and_then(|b| b.vm.clone())); // the env var is a test override
    let Some(runner) = runner else { bail!("no microVM image was built for this session") };
    if s.mode == "strict" {
        // shortcut: no dependency cache share in the guest yet; add a read-only cache share + overlay.
        bail!("strict mode is not supported by the microvm backend yet; use --backend bwrap");
    }
    let virtiofsd = std::env::var("AGENTBOX_VIRTIOFSD").unwrap_or_else(|_| "virtiofsd".into());
    let level = std::env::var("AGENTBOX_VIRTIOFSD_LOG").unwrap_or_else(|_| "info".into());
    // Two shares only: cloud-hypervisor never connected a third virtiofsd in CI. The session files
    // (CA cert, env, start script) live in the home share under .agentbox/.
    let shares = [("work", &s.project), ("home", &s.state_dir)];
    Ok(Cmds {
        virtiofsd: shares
            .iter()
            .map(|(tag, src)| {
                vec![
                    virtiofsd.clone(),
                    format!("--socket-path={tag}.sock"),
                    format!("--shared-dir={}", src.display()),
                    "--sandbox=namespace".into(),
                    "--cache=auto".into(),
                    format!("--log-level={level}"),
                ]
            })
            .collect(),
        runner: vec![runner.join("bin/microvm-run").display().to_string()],
    })
}

/// POSIX shell quoting (Python's shlex.quote).
pub fn shquote(s: &str) -> String {
    if !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || "@%+=:,./-_".contains(c)) {
        return s.into();
    }
    format!("'{}'", s.replace('\'', "'\"'\"'"))
}

/// Fill the runtime dir: CA, environment and start script for the guest, the vsock bridge.
pub fn prepare(s: &Session, spec: &LaunchSpec, run: &Path, proxy_sock: &Path, ca_cert: &Path, cmd: &[String]) -> Result<()> {
    crate::fsx::private_dir(run)?;
    for e in std::fs::read_dir(run)?.flatten() {
        // from a crashed session; would satisfy the readiness wait
        if e.path().extension().is_some_and(|x| x == "sock") {
            let _ = std::fs::remove_file(e.path());
        }
    }
    let env: String = super::sandbox_env(spec, "/home/agent", "/run/agentbox/ca.pem", 8080).iter().map(|(k, v)| format!("export {k}={}\n", shquote(v))).collect();
    let w = shquote(&s.project.display().to_string());
    std::fs::create_dir_all(&s.state_dir)?;
    let start = format!(
        ". /run/agentbox/env\nmkdir -p {w}\n/run/current-system/sw/bin/mount --bind /work {w}\ncd {w}\n{}\necho $? > /home/agent/.agentbox-exit\n",
        cmd.iter().map(|c| shquote(c)).collect::<Vec<_>>().join(" ")
    );
    // The home share is guest-writable: write without following anything the guest planted.
    crate::fsx::write_files_below(
        &s.state_dir,
        &[(".agentbox/ca.pem".into(), std::fs::read(ca_cert)?), (".agentbox/env".into(), env.into_bytes()), (".agentbox/start".into(), start.into_bytes())],
    )?;
    // cloud-hypervisor maps the guest's connect to host port 8080 onto <vsock socket>_8080.
    let link = run.join("notify.vsock_8080");
    let _ = std::fs::remove_file(&link);
    std::os::unix::fs::symlink(proxy_sock, &link)?;
    Ok(())
}

fn stop_all(daemons: &mut [Child]) {
    for d in daemons.iter_mut().rev() {
        if d.try_wait().ok().flatten().is_none() {
            unsafe { libc::kill(d.id() as i32, libc::SIGTERM) };
        }
    }
    for d in daemons.iter_mut() {
        if crate::nixeval::wait_timeout(d, Duration::from_secs(10)).ok().flatten().is_none() {
            let _ = d.kill();
            let _ = d.wait();
        }
    }
}

// shortcut: protected project files are guarded by the guard only; the guest session runs as root.
// So are .git/config and the hooks: host git running during the session sees what the guest wrote until
// the session ends; .git/modules is not covered. A read-only share would close both.
pub fn launch(s: &Session, spec: &LaunchSpec, proxy_sock: &Path, ca_cert: &Path, cmd: &[String]) -> Result<i32> {
    let run = runtime_dir(s);
    let cmds = microvm_cmd(s)?;
    prepare(s, spec, &run, proxy_sock, ca_cert, cmd)?;
    let exit_file = s.state_dir.join(".agentbox-exit");
    let _ = std::fs::remove_file(&exit_file);
    // One log per share (<tag>-virtiofsd.log in the runtime dir), for diagnosing a VM that does not boot.
    let mut daemons: Vec<Child> = Vec::new();
    let r = (|| -> Result<i32> {
        for (c, tag) in cmds.virtiofsd.iter().zip(["work", "home"]) {
            let log = std::fs::File::create(run.join(format!("{tag}-virtiofsd.log")))?;
            let log2 = log.try_clone()?;
            daemons.push(Command::new(&c[0]).args(&c[1..]).current_dir(&run).stdin(Stdio::null()).stdout(log).stderr(log2).spawn()?);
        }
        let end = Instant::now() + Duration::from_secs(30);
        while !["work", "home"].iter().all(|t| run.join(format!("{t}.sock")).exists()) {
            let dead = daemons.iter_mut().any(|d| d.try_wait().ok().flatten().is_some());
            if Instant::now() > end || dead || crate::signals::signaled().is_some() {
                bail!(
                    "virtiofsd did not start (its sandbox needs unprivileged user namespaces; on Ubuntu: sysctl \
                     kernel.apparmor_restrict_unprivileged_userns=0)"
                );
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        daemons.push(Command::new(&cmds.runner[0]).current_dir(&run).spawn()?);
        let n = daemons.len() - 1;
        let vm = crate::signals::wait(&mut daemons[n])?;
        // guest-written: never follow a symlink, never trust the content
        let code = crate::fsx::read_at(rustix::fs::CWD, exit_file.as_os_str())
            .ok()
            .and_then(|b| String::from_utf8_lossy(&b[..b.len().min(8)]).trim().parse::<i32>().ok());
        Ok(code.unwrap_or(if vm == 0 { 1 } else { vm }))
    })();
    stop_all(&mut daemons);
    r
}

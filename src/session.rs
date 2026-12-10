//! One session: prepare the home, start the proxy, run the sandbox, tear both down.
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use rustix::fs::FlockOperation;
use serde_json::{json, Value};

use crate::config::Session;
use crate::contract::ProxySpec;
use crate::harness::LaunchSpec;
use crate::{fsx, paths, secrets};

/// One per session (pid): bwrap and seatbelt sessions run side by side on one project.
pub fn socket_path(s: &Session) -> Result<PathBuf> {
    Ok(paths::runtime_dir()?.join(format!("{}-{}-{}.sock", project_key_name(s), s.harness.name(), std::process::id())))
}

fn project_key_name(s: &Session) -> String {
    s.key().file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
}

pub fn socat_log(s: &Session) -> PathBuf {
    s.key().join("socat.log")
}

/// Every regular file under the host's seed dir (agent config: skills, instructions), by relative path.
/// Copied, never mounted, so the sandbox cannot change the host's copy. Symlinks are skipped.
/// shortcut: modes are not kept (written 0600); keep them if a skill ever needs an executable script.
pub fn seed_files(seed: Option<&Path>) -> Vec<(String, Vec<u8>)> {
    let Some(seed) = seed.filter(|s| s.is_dir()) else { return vec![] };
    let mut out = Vec::new();
    fn walk(root: &Path, d: &Path, out: &mut Vec<(String, Vec<u8>)>) {
        let Ok(rd) = std::fs::read_dir(d) else { return };
        let mut es: Vec<_> = rd.flatten().collect();
        es.sort_by_key(|e| e.file_name());
        for e in es {
            let Ok(t) = e.file_type() else { continue };
            if t.is_dir() {
                walk(root, &e.path(), out);
            } else if t.is_file() {
                if let Ok(b) = std::fs::read(e.path()) {
                    out.push((e.path().strip_prefix(root).unwrap().to_string_lossy().into_owned(), b));
                }
            }
        }
    }
    walk(seed, seed, &mut out);
    out
}

/// Remove what the sandbox may have installed, without following anything it planted.
pub fn neutralise(state: &Path, paths: &[&str]) -> io::Result<()> {
    for rel in paths {
        fsx::remove_below(state, rel)?;
    }
    Ok(())
}

/// Drop the given keys from JSON files in the home. A symlink, unparsable or non-object file is removed;
/// the rewrite goes through a new file renamed into place, so nothing the sandbox planted is followed.
pub fn neutralise_keys(state: &Path, files: &[(&str, &[&str])]) -> io::Result<()> {
    use std::os::fd::AsFd;
    for (rel, keys) in files {
        let ps = fsx::parts(rel)?;
        let (name, parents) = ps.split_last().unwrap();
        let mut d = fsx::open_dir(state)?;
        let mut ok = true;
        for p in parents {
            match fsx::open_dir_at(d.as_fd(), p) {
                Ok(nd) => d = nd,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    ok = false;
                    break;
                }
                Err(_) => {
                    // a symlink (or a non-directory parent): remove the link itself
                    let _ = fsx::unlink_at(d.as_fd(), p);
                    ok = false;
                    break;
                }
            }
        }
        if !ok {
            continue;
        }
        let data = match fsx::read_at(d.as_fd(), name) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => {
                let _ = fsx::unlink_at(d.as_fd(), name);
                continue;
            }
        };
        let parsed: Option<serde_json::Map<String, Value>> = serde_json::from_slice(&data).ok();
        let Some(mut obj) = parsed else {
            fsx::unlink_at(d.as_fd(), name)?;
            continue;
        };
        if keys.iter().any(|k| obj.contains_key(*k)) {
            for k in *keys {
                obj.remove(*k);
            }
            let tmp = std::ffi::OsString::from(format!(".{}.agentbox-tmp", name.to_string_lossy()));
            let _ = fsx::unlink_at(d.as_fd(), &tmp);
            fsx::create_excl_at(d.as_fd(), &tmp, 0o600, &serde_json::to_vec(&obj)?)?;
            fsx::rename_at(d.as_fd(), &tmp, name)?;
        }
    }
    Ok(())
}

/// Several bwrap/seatbelt sessions may share a project (an orchestrator opens agents and terminals
/// side by side); a microvm session (its runtime dir is per project) or prefetch runs alone.
pub fn session_lock(s: &Session, exclusive: Option<bool>) -> Result<File> {
    let exclusive = exclusive.unwrap_or(s.backend == "microvm");
    std::fs::create_dir_all(s.key())?;
    let f = OpenOptions::new().write(true).create(true).truncate(false).open(s.key().join(format!("{}.lock", s.harness.name())))?;
    let op = if exclusive { FlockOperation::NonBlockingLockExclusive } else { FlockOperation::NonBlockingLockShared };
    if fsx::flock(&f, op).is_err() {
        bail!("an agentbox session for {} ({}) is already running", s.project.display(), s.harness.name());
    }
    Ok(f)
}

pub fn free_port() -> io::Result<u16> {
    Ok(std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?.port())
}

pub fn listening(port: u16) -> bool {
    std::net::TcpStream::connect_timeout(&([127, 0, 0, 1], port).into(), Duration::from_millis(200)).is_ok()
}

pub fn wait_for(mut ready: impl FnMut() -> bool, proc_: &mut Child, what: &str, timeout: Duration) -> Result<()> {
    let end = Instant::now() + timeout;
    while !ready() {
        if proc_.try_wait()?.is_some() || Instant::now() > end {
            bail!("proxy did not start ({what})");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(())
}

/// The proxy's policy for this session.
pub fn proxy_policy(s: &Session, providers: &[String], mode: &str, git: Option<Value>) -> Result<Value> {
    let built = match &s.build {
        Some(b) => b.policy()?,
        None => json!({}),
    };
    let litellm_host = s.litellm.as_ref().and_then(|l| host_of(&l.url));
    let integrations = match &s.build {
        Some(b) => Value::Array(b.active(s.harness.name())?),
        None => json!([]),
    };
    let mut p = json!({"providers": providers, "mode": mode, "litellm_host": litellm_host,
                       "hosts": built.get("hosts").cloned().unwrap_or(json!([])), "integrations": integrations});
    if let Some(g) = git {
        p["git"] = g;
    }
    Ok(p)
}

pub fn host_of(url: &str) -> Option<String> {
    let rest = url.split_once("://").map(|x| x.1).unwrap_or(url);
    let hostport = rest.split(['/', '?', '#']).next()?;
    let hostport = hostport.rsplit_once('@').map(|x| x.1).unwrap_or(hostport);
    let host = if let Some(h) = hostport.strip_prefix('[') { h.split(']').next()? } else { hostport.split(':').next()? };
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

/// The system's public CAs (PEM).
pub fn public_cas() -> Result<String> {
    for v in ["AGENTBOX_CACERT", "NIX_SSL_CERT_FILE", "SSL_CERT_FILE"] {
        if let Some(p) = std::env::var_os(v).filter(|p| !p.is_empty()) {
            if let Ok(t) = std::fs::read_to_string(&p) {
                return Ok(t);
            }
        }
    }
    for p in ["/etc/ssl/certs/ca-certificates.crt", "/etc/ssl/cert.pem", "/etc/pki/tls/certs/ca-bundle.crt"] {
        if let Ok(t) = std::fs::read_to_string(p) {
            return Ok(t);
        }
    }
    bail!("no CA bundle found (set SSL_CERT_FILE)")
}

/// The public CAs plus extra ones (a company CA), for verifying upstream servers.
pub fn ca_bundle(extra: &[String], dest: &Path) -> Result<PathBuf> {
    let mut all = public_cas()?;
    for e in extra {
        all.push_str(&std::fs::read_to_string(e).with_context(|| e.clone())?);
    }
    std::fs::write(dest, all)?;
    Ok(dest.to_path_buf())
}

/// What runs the sandbox: (session, proxy socket, CA cert, command) -> exit code.
pub type Launch<'a> = Box<dyn FnOnce(&Session, &Path, &Path, &[String]) -> Result<i32> + 'a>;

pub struct RunOpts {
    pub providers: Vec<String>,
    pub mode: String,
    pub exclusive: Option<bool>,
    pub git: Option<Value>,
}

/// Prepare the home: neutralise, then the seed and the harness's own files (they win over the seed).
pub fn prepare_home(s: &Session, spec: &LaunchSpec) -> Result<Option<PathBuf>> {
    std::fs::create_dir_all(&s.state_dir)?;
    // Sessions starting side by side rewrite the shared home (and the CA bundle) one at a time.
    // shortcut: a starting session still rewrites the home a running one uses (drops its plugins,
    // MCP servers); give each concurrent session its own home if that bites.
    let setup = OpenOptions::new().write(true).create(true).truncate(false).open(s.key().join(format!("{}.setup.lock", s.harness.name())))?;
    fsx::flock(&setup, FlockOperation::LockExclusive)?;
    // A company CA (LiteLLM's caFile) and, in tests, a stub upstream's CA: added to the public ones.
    let extra: Vec<String> = s
        .litellm
        .as_ref()
        .and_then(|l| l.ca_file.clone())
        .into_iter()
        .chain(std::env::var("AGENTBOX_UPSTREAM_CA").ok().filter(|v| !v.is_empty()))
        .collect();
    let bundle = if extra.is_empty() { None } else { Some(ca_bundle(&extra, &s.key().join("upstream-ca.pem"))?) };
    neutralise(&s.state_dir, s.harness.neutralise())?;
    neutralise_keys(&s.state_dir, s.harness.neutralise_keys())?;
    let mut files: BTreeMap<String, Vec<u8>> = seed_files(s.home_seed.as_deref()).into_iter().collect();
    for (k, v) in &spec.home_files {
        files.insert(k.clone(), v.clone().into_bytes());
    }
    fsx::write_files_below(&s.state_dir, &files.into_iter().collect::<Vec<_>>())?;
    Ok(bundle)
}

/// The running proxy and its socket bridge; stopped on drop.
pub struct Proxy {
    procs: Vec<Child>,
    pub sock: PathBuf,
    ready: PathBuf,
    pub port: u16,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        for p in &mut self.procs {
            unsafe { libc::kill(p.id() as i32, libc::SIGTERM) };
        }
        for p in &mut self.procs {
            let _ = p.wait();
        }
        let _ = std::fs::remove_file(&self.sock);
        let _ = std::fs::remove_file(&self.ready);
    }
}

pub fn start_proxy(s: &Session, policy: Value, bundle: Option<PathBuf>) -> Result<Proxy> {
    secrets::ensure_ca()?;
    let sock = socket_path(s)?;
    let _ = std::fs::remove_file(&sock);
    let port = free_port()?;
    let ready = s.key().join(format!("{}-{}.ready", s.harness.name(), std::process::id()));
    let _ = std::fs::remove_file(&ready);
    let spec = ProxySpec {
        port,
        policy,
        log: s.key().join("proxy.log"),
        ready: ready.clone(),
        ca_dir: paths::config_dir().join("ca"),
        upstream_ca: bundle,
    };
    let mut p = Proxy { procs: vec![spec.command().stdin(Stdio::null()).spawn().context("starting the proxy")?], sock: sock.clone(), ready: ready.clone(), port };
    // Our own proxy must report running: another session's proxy on a raced port does not count.
    wait_for(|| ready.exists() && listening(port), &mut p.procs[0], &format!("proxy on port {port}"), Duration::from_secs(60))?;
    // A reset from the proxy (every blocked request) and the exit on SIGTERM are not the user's concern.
    let log = OpenOptions::new().append(true).create(true).open(socat_log(s))?;
    p.procs.push(
        Command::new("socat")
            .arg(format!("UNIX-LISTEN:{},fork,mode=600", sock.display()))
            .arg(format!("TCP:127.0.0.1:{port}"))
            .stdin(Stdio::null())
            .stderr(log)
            .spawn()
            .context("socat")?,
    );
    let s2 = sock.clone();
    wait_for(|| s2.exists(), &mut p.procs[1], &format!("socket {}", sock.display()), Duration::from_secs(60))?;
    Ok(p)
}

/// Run one session: lock, prepare the home, start the proxy, launch the sandbox, stop the proxy.
pub fn run_session(s: &Session, spec: &LaunchSpec, cmd: &[String], launch: Launch, o: RunOpts) -> Result<i32> {
    let _lock = session_lock(s, o.exclusive)?;
    let bundle = prepare_home(s, spec)?;
    let policy = proxy_policy(s, &o.providers, &o.mode, o.git)?;
    if let Some(f) = std::env::var_os("AGENTBOX_TEST_SANDBOX").filter(|f| !f.is_empty()) {
        return test_sandbox(s, spec, cmd, &policy, Path::new(&f));
    }
    let proxy = start_proxy(s, policy, bundle)?;
    let ca = paths::config_dir().join("ca/mitmproxy-ca-cert.pem");
    let r = launch(s, &proxy.sock, &ca, cmd);
    drop(proxy);
    r
}

/// Test seam (the sandbox start replaced): record what would run; with AGENTBOX_TEST_EXEC=1 run the
/// command on the host with the session's environment.
fn test_sandbox(s: &Session, spec: &LaunchSpec, cmd: &[String], policy: &Value, out: &Path) -> Result<i32> {
    let env = crate::backends::sandbox_env(spec, "/home/agent", "/run/agentbox/ca.pem", 8080);
    let rec = json!({"project": s.project, "harness": s.harness.name(), "backend": s.backend, "mode": s.mode,
                     "cmd": cmd, "env": env, "policy": policy, "state_dir": s.state_dir});
    let mut f = OpenOptions::new().append(true).create(true).open(out)?;
    use std::io::Write;
    writeln!(f, "{rec}")?;
    if std::env::var("AGENTBOX_TEST_EXEC").as_deref() == Ok("1") {
        let (prog, args) = cmd.split_first().ok_or_else(|| anyhow!("empty command"))?;
        let mut c = Command::new(prog);
        c.args(args).current_dir(&s.project);
        let mut ch = c.spawn()?;
        return Ok(crate::signals::wait(&mut ch)?);
    }
    Ok(0)
}

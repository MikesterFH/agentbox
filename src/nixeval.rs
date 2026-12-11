//! Loads the global and project config by evaluating them with Nix.
use std::io::Read;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use rustix::fs::{FileType, Mode, OFlags};
use serde_json::Value;

use crate::harness::BuildPart;
use crate::{guard, paths};

pub const PROJECT_FILE: &str = "agentbox.nix";
pub const EVAL_TIMEOUT: Duration = Duration::from_secs(60);
const MEM_LIMIT: u64 = 2 << 30;
/// Only plain data may come out: no paths, functions, derivations or store-path strings.
const EXPR: &str = r#"
let
  walk = x:
    if builtins.isPath x || builtins.isFunction x then throw "paths and functions are not allowed"
    else if builtins.isString x then (if builtins.hasContext x then throw "store paths and derivations are not allowed" else x)
    else if builtins.isList x then map walk x
    else if builtins.isAttrs x then
      (if (x.type or "") == "derivation" then throw "derivations are not allowed" else builtins.mapAttrs (_: walk) x)
    else x;
in walk ((import <cfg/agentbox.nix>) { placeholder = n: "agentbox-${n}-placeholder"; })
"#;

/// A config error: shown as `agentbox: <msg>`.
#[derive(Debug)]
pub struct ConfigError(pub String);
impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for ConfigError {}

fn cerr(m: impl Into<String>) -> anyhow::Error {
    ConfigError(m.into()).into()
}

pub fn global_config_path() -> PathBuf {
    paths::config_dir().join("config.nix")
}

/// The raw bytes of the nearest agentbox.nix in `project` or its ancestors (a strict tree stays strict in
/// its subdirectories), checked: a regular file, not a symlink, owned by you or root.
pub fn read_nearest(project: &Path) -> Result<Option<(PathBuf, Vec<u8>)>> {
    for d in project.ancestors() {
        let f = d.join(PROJECT_FILE);
        // O_NOFOLLOW + fstat on the opened fd: no gap between check and read
        let fd = match rustix::fs::open(&f, OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC, Mode::empty()) {
            Ok(fd) => fd,
            Err(e) if e == rustix::io::Errno::NOENT || e == rustix::io::Errno::NOTDIR => continue,
            Err(e) => bail!(cerr(format!(
                "{} must be a regular file, not a symlink ({})",
                f.display(),
                std::io::Error::from(e).to_string().split(" (os error").next().unwrap_or("")
            ))),
        };
        let st = rustix::fs::fstat(&fd)?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
            bail!(cerr(format!("{} must be a regular file", f.display())));
        }
        let uid = rustix::process::getuid().as_raw();
        if st.st_uid != uid && st.st_uid != 0 {
            // e.g. a file another user dropped into /tmp
            bail!(cerr(format!("{} is owned by uid {}, not by you or root", f.display(), st.st_uid)));
        }
        let mut data = Vec::new();
        std::fs::File::from(fd).read_to_end(&mut data)?;
        if let Some(running) = guard::untrusted(&f, &data, crate::config::project_state) {
            bail!(cerr(format!(
                "{} was changed while a sandbox session on {} ran, which has not checked it yet: wait for that \
                 session to end, or start agentbox in {} once if it died",
                f.display(),
                running.display(),
                running.display()
            )));
        }
        return Ok(Some((f, data)));
    }
    Ok(None)
}

/// The nearest agentbox.nix and its evaluation.
pub fn eval_nearest(project: &Path) -> Result<(Option<PathBuf>, Option<Value>)> {
    match read_nearest(project)? {
        Some((f, data)) => Ok((Some(f), Some(eval_bytes(&data)?))),
        None => Ok((None, None)),
    }
}

/// Wait for a child with a timeout; killed when it runs over.
pub fn wait_timeout(child: &mut std::process::Child, t: Duration) -> Result<Option<std::process::ExitStatus>> {
    let end = Instant::now() + t;
    loop {
        if let Some(s) = child.try_wait()? {
            return Ok(Some(s));
        }
        if Instant::now() > end {
            let _ = child.kill();
            let _ = child.wait();
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

pub fn eval_bytes(data: &[u8]) -> Result<Value> {
    // Only a private copy of the file is visible to the restricted evaluation.
    let d = tempfile::Builder::new().prefix("agentbox-cfg-").tempdir()?;
    std::fs::write(d.path().join(PROJECT_FILE), data)?;
    let mut cmd = Command::new("nix-instantiate");
    cmd.args(["--eval", "--strict", "--json", "--option", "restrict-eval", "true", "--option", "allowed-uris", "", "--option", "nix-path", ""])
        .arg("-I")
        .arg(format!("cfg={}", d.path().display()))
        .args(["--expr", EXPR])
        .env("NIX_PATH", "")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    unsafe {
        cmd.pre_exec(|| {
            // shortcut: no memory cap where RLIMIT_AS is unsupported (macOS), rely on the timeout
            let _ = rustix::process::setrlimit(
                rustix::process::Resource::As,
                rustix::process::Rlimit { current: Some(MEM_LIMIT), maximum: Some(MEM_LIMIT) },
            );
            Ok(())
        });
    }
    let mut child = cmd.spawn().context("nix-instantiate")?;
    let (mut out, mut err) = (child.stdout.take().unwrap(), child.stderr.take().unwrap());
    let to = std::thread::spawn(move || {
        let mut b = Vec::new();
        let _ = out.read_to_end(&mut b);
        b
    });
    let te = std::thread::spawn(move || {
        let mut b = Vec::new();
        let _ = err.read_to_end(&mut b);
        b
    });
    let status = wait_timeout(&mut child, EVAL_TIMEOUT)?;
    let (out, err) = (to.join().unwrap(), te.join().unwrap());
    let Some(status) = status else {
        bail!(cerr(format!("{PROJECT_FILE}: evaluation took longer than {}s", EVAL_TIMEOUT.as_secs())));
    };
    if !status.success() {
        let e = String::from_utf8_lossy(&err).trim().replace(&d.path().display().to_string(), ".");
        bail!(cerr(format!("{PROJECT_FILE}: {e}")));
    }
    let v: Value = serde_json::from_slice(&out)?;
    if !v.is_object() {
        bail!(cerr(format!("{PROJECT_FILE} must evaluate to an attribute set")));
    }
    Ok(v)
}

/// A session build: the store dir with bin/, policy.json and harness/<name>.json.
#[derive(Clone, Debug)]
pub struct Build {
    pub out: PathBuf,
    pub vm: Option<PathBuf>,
    /// the project config as evaluated
    pub project: Option<Value>,
    /// the agentbox.nix `project` came from (maybe an ancestor's)
    pub project_file: Option<PathBuf>,
}

impl Build {
    pub fn policy(&self) -> Result<Value> {
        Ok(serde_json::from_slice(&std::fs::read(self.out.join("policy.json"))?)?)
    }

    pub fn harness(&self, name: &str) -> Result<BuildPart> {
        Ok(serde_json::from_slice(&std::fs::read(self.out.join("harness").join(format!("{name}.json")))?)?)
    }

    /// The integrations this harness uses: enabled for it and not skipped by its build.
    pub fn active(&self, harness: &str) -> Result<Vec<Value>> {
        let skipped = self.harness(harness)?.skipped;
        let p = self.policy()?;
        Ok(p["integrations"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(|i| {
                let n = i["name"].as_str().unwrap_or("");
                let hs = i.get("harnesses").and_then(Value::as_array);
                !skipped.iter().any(|s| s == n) && hs.map_or(true, |hs| hs.iter().any(|h| h == harness))
            })
            .collect())
    }
}

fn system() -> String {
    let arch = std::env::consts::ARCH; // x86_64, aarch64
    let os = if cfg!(target_os = "macos") { "darwin" } else { "linux" };
    format!("{arch}-{os}")
}

fn nix_env(name: &str) -> Result<String> {
    std::env::var(name).map_err(|_| cerr(format!("{name} is not set (run agentbox from its Nix package)")))
}

fn nix_build(attr: &str, args: &[String], root: Option<&Path>) -> Result<PathBuf> {
    let mut c = Command::new("nix-build");
    match root {
        Some(r) => c.arg("--out-link").arg(r.join(format!("session-{attr}"))),
        None => c.arg("--no-out-link"),
    };
    c.arg(format!("{}/session.nix", nix_env("AGENTBOX_NIX")?)).args(args).args(["-A", attr]);
    let o = c.stderr(Stdio::piped()).stdout(Stdio::piped()).output().context("nix-build")?;
    if !o.status.success() {
        let e = String::from_utf8_lossy(&o.stderr).trim().to_string();
        bail!(cerr(if e.is_empty() { format!("nix-build {attr} failed") } else { e }));
    }
    let s = String::from_utf8_lossy(&o.stdout);
    Ok(PathBuf::from(s.trim().lines().last().unwrap_or("")))
}

/// `root`: where the out-links go, so the last build stays a GC root (None: unrooted).
pub fn build(project: &Path, backend: &str, default_mode: &str, root: Option<&Path>) -> Result<Build> {
    let (pf, cfg) = eval_nearest(project)?;
    build_from(pf, cfg, backend, default_mode, root)
}

/// Build from an already evaluated project config (the approval step evaluates it first).
pub fn build_from(pf: Option<PathBuf>, cfg: Option<Value>, backend: &str, default_mode: &str, root: Option<&Path>) -> Result<Build> {
    if let Some(seam) = std::env::var_os("AGENTBOX_SESSION_BUILD").filter(|s| !s.is_empty()) {
        return Ok(Build { out: PathBuf::from(seam), vm: None, project: cfg, project_file: pf });
    }
    let g = global_config_path();
    let gc = if g.is_file() { crate::config::resolve_path(&g).display().to_string() } else { "null".into() };
    let args: Vec<String> = vec![
        "--arg".into(),
        "nixpkgs".into(),
        nix_env("AGENTBOX_NIXPKGS")?,
        "--argstr".into(),
        "system".into(),
        system(),
        "--arg".into(),
        "globalConfig".into(),
        gc,
        "--argstr".into(),
        "projectJson".into(),
        serde_json::to_string(&cfg.clone().unwrap_or(Value::Null))?,
        "--argstr".into(),
        "defaultMode".into(),
        default_mode.into(),
    ];
    if let Some(r) = root {
        std::fs::create_dir_all(r)?;
    }
    let out = nix_build("env", &args, root)?;
    let vm = if backend == "microvm" {
        let mut a = args.clone();
        a.extend(["--arg".into(), "microvm".into(), nix_env("AGENTBOX_MICROVM")?]);
        Some(nix_build("vm", &a, root)?)
    } else {
        None
    };
    Ok(Build { out, vm, project: cfg, project_file: pf })
}

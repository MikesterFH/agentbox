//! Host config (config.json, written by Nix, never by a project) and session resolution.
use std::path::{Path, PathBuf};

use anyhow::{bail, Result};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::harness::{self, Harness};
use crate::{paths, worktree};

pub const BACKENDS: &[&str] = &["microvm", "bwrap", "seatbelt"];
pub const MODES: &[&str] = &["registries", "strict"];
/// Where the sandboxes mount their own things; the project, mounted at its host path, may not sit there.
pub const RESERVED: &[&str] = &["/nix", "/proc", "/dev", "/run/agentbox", "/home/agent", "/work"];

#[derive(Clone, Debug, PartialEq)]
pub struct Litellm {
    /// base URL without a trailing /v1, which agentbox appends itself
    pub url: String,
    pub ca_file: Option<String>,
}

#[derive(Clone, Debug)]
pub struct HostConfig {
    pub harnesses: Vec<String>,
    pub default_harness: String,
    pub default_backend: String,
    pub default_mode: String,
    pub litellm: Option<Litellm>,
    /// host dir copied into every sandbox home at start
    pub home_seed: Option<PathBuf>,
}

impl Default for HostConfig {
    fn default() -> Self {
        HostConfig {
            harnesses: harness::names().into_iter().map(String::from).collect(),
            default_harness: "claude-code".into(),
            default_backend: "microvm".into(),
            default_mode: "registries".into(),
            litellm: None,
            home_seed: None,
        }
    }
}

pub fn load_config(path: &Path) -> Result<HostConfig> {
    let base = HostConfig::default();
    let Ok(text) = std::fs::read(path) else { return Ok(base) };
    let d: Value = serde_json::from_slice(&text)?;
    let s = |k: &str, dflt: &str| d.get(k).and_then(Value::as_str).unwrap_or(dflt).to_string();
    let litellm = d.get("litellm").filter(|v| v.is_object() && !v.as_object().unwrap().is_empty()).map(|ll| {
        let url = ll.get("url").and_then(Value::as_str).unwrap_or("").trim_end_matches('/');
        Litellm {
            url: url.strip_suffix("/v1").unwrap_or(url).to_string(),
            ca_file: ll.get("caFile").and_then(Value::as_str).map(String::from),
        }
    });
    Ok(HostConfig {
        harnesses: d
            .get("harnesses")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).map(String::from).collect())
            .unwrap_or(base.harnesses),
        default_harness: s("defaultHarness", &base.default_harness),
        default_backend: s("defaultBackend", &base.default_backend),
        default_mode: s("defaultMode", &base.default_mode),
        litellm,
        home_seed: d.get("homeSeed").and_then(Value::as_str).filter(|s| !s.is_empty()).map(PathBuf::from),
    })
}

#[derive(Clone)]
pub struct Session {
    pub project: PathBuf,
    pub harness: &'static dyn Harness,
    pub backend: String,
    pub mode: String,
    /// `<state root>/<project id>/<harness>`: the sandbox home
    pub state_dir: PathBuf,
    /// host LiteLLM config when the harness supports it
    pub litellm: Option<Litellm>,
    pub home_seed: Option<PathBuf>,
    pub build: Option<crate::nixeval::Build>,
    pub worktree: Option<worktree::Worktree>,
    /// project mounts (checked against the blocklist)
    pub mounts: Vec<crate::mounts::Mount>,
}

impl Session {
    /// The host-only state of the project, shared by its harnesses.
    pub fn key(&self) -> PathBuf {
        self.state_dir.parent().expect("state dir has a parent").to_path_buf()
    }
    pub fn restore_marker(&self) -> PathBuf {
        self.key().join("restore-failed")
    }
}

pub fn project_id(project: &Path) -> String {
    hex::encode(Sha256::digest(project.as_os_str().as_encoded_bytes()))[..16].to_string()
}

pub fn project_state(project: &Path) -> PathBuf {
    paths::state_root().join(project_id(project))
}

fn pick(name: &str, value: &str, allowed: &[&str]) -> Result<String> {
    if !allowed.contains(&value) {
        bail!("unknown {name} '{value}'; allowed: {}", allowed.join(", "));
    }
    Ok(value.to_string())
}

/// Python's Path.resolve(strict=False): the real path of the longest existing prefix, the rest appended.
pub fn resolve_path(p: &Path) -> PathBuf {
    let abs = if p.is_absolute() { p.to_path_buf() } else { std::env::current_dir().unwrap_or_default().join(p) };
    if let Ok(r) = std::fs::canonicalize(&abs) {
        return r;
    }
    let mut rest = Vec::new();
    let mut cur = abs.as_path();
    while let Some(parent) = cur.parent() {
        rest.push(cur.file_name().map(|s| s.to_owned()).unwrap_or_default());
        if let Ok(r) = std::fs::canonicalize(parent) {
            let mut out = r;
            for c in rest.iter().rev() {
                out.push(c);
            }
            return out;
        }
        cur = parent;
    }
    abs
}

pub fn reserved_check(project: &Path) -> Result<()> {
    if project == Path::new("/") || RESERVED.iter().any(|r| project.starts_with(r)) {
        bail!(
            "{} cannot be mounted at its host path in a sandbox; move it out of {}",
            project.display(),
            RESERVED.join(", ")
        );
    }
    Ok(())
}

pub fn resolve(
    cfg: &HostConfig,
    project: &Path,
    harness: Option<&str>,
    backend: Option<&str>,
    mode: Option<&str>,
) -> Result<Session> {
    let project = resolve_path(project); // the config key and the mount use the same real path
    reserved_check(&project)?;
    for private in [paths::config_dir(), paths::state_root()] {
        if resolve_path(&private).starts_with(&project) {
            bail!("{} contains {}, which must never be mounted into a sandbox", project.display(), private.display());
        }
    }
    let names = harness::names();
    let h = pick("harness", harness.unwrap_or(&cfg.default_harness), &names)?;
    if !cfg.harnesses.contains(&h) {
        bail!("harness '{h}' is not enabled on this host; enabled: {}", cfg.harnesses.join(", "));
    }
    let b = pick("backend", backend.unwrap_or(&cfg.default_backend), BACKENDS)?;
    let m = pick("mode", mode.unwrap_or(&cfg.default_mode), MODES)?;
    let hh = harness::get(&h).expect("picked");
    let state = project_state(&project).join(&h);
    worktree::checkout_read_only(&project)?; // a symlink in .git is refused here, before anything starts
    let wt = worktree::detect(&project)?;
    Ok(Session {
        litellm: cfg.litellm.clone().filter(|_| hh.providers().contains(&"litellm")),
        project,
        harness: hh,
        backend: b,
        mode: m,
        state_dir: state,
        home_seed: cfg.home_seed.clone(),
        build: None,
        worktree: wt,
        mounts: vec![],
    })
}

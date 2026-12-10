//! Project mounts from config.nix and agentbox.nix: host path, sandbox path, ro (default) or rw.
//! Every mount is checked against a fixed blocklist after all symlinks are resolved.
use std::path::{Path, PathBuf};

use anyhow::{bail, Result};
use serde_json::Value;

use crate::config::{resolve_path, RESERVED};
use crate::paths;

#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct Mount {
    /// host path, symlinks resolved
    pub host: PathBuf,
    /// where it appears in the sandbox
    pub target: PathBuf,
    pub rw: bool,
}

/// Credential stores and agentbox's own dirs, relative to $HOME. Never mounted, nor anything above or below.
pub const BLOCKED_IN_HOME: &[&str] = &[
    ".ssh", ".gnupg", ".config/gh", ".aws", ".netrc", ".git-credentials", ".config/git/credentials", ".docker", ".kube",
    ".config/gcloud", ".azure", ".password-store", ".local/share/keyrings", ".npmrc", ".pypirc", ".cargo/credentials",
    ".cargo/credentials.toml", ".config/hub", ".terraform.d", ".vault-token", ".config/op", ".1password",
    ".config/agentbox", ".local/state/agentbox", "Library/Keychains",
];

pub fn blocked() -> Vec<PathBuf> {
    let h = paths::home();
    let mut v: Vec<PathBuf> = BLOCKED_IN_HOME.iter().map(|r| h.join(r)).collect();
    v.extend([paths::config_dir(), paths::state_root(), paths::runtime_base()]);
    if let Some(x) = std::env::var_os("XDG_RUNTIME_DIR").filter(|x| !x.is_empty()) {
        v.push(PathBuf::from(x));
    }
    // compare against both the literal and the resolved form
    let mut out = Vec::new();
    for b in v {
        out.push(resolve_path(&b));
        out.push(b);
    }
    out
}

fn expand(p: &str) -> PathBuf {
    match p.strip_prefix("~/") {
        Some(rest) => paths::home().join(rest),
        None if p == "~" => paths::home(),
        None => PathBuf::from(p),
    }
}

/// Validate one mount entry: `"<path>"` (same path, ro) or `{ source; target ? source; mode ? "ro"; }`.
pub fn check(entry: &Value, project: &Path) -> Result<Mount> {
    let (src, tgt, mode) = match entry {
        Value::String(s) => (s.clone(), None, "ro".to_string()),
        Value::Object(o) => (
            o.get("source").and_then(Value::as_str).unwrap_or("").to_string(),
            o.get("target").and_then(Value::as_str).map(String::from),
            o.get("mode").and_then(Value::as_str).unwrap_or("ro").to_string(),
        ),
        _ => bail!("bad mount entry {entry}"),
    };
    if mode != "ro" && mode != "rw" {
        bail!("mount {src}: mode must be ro or rw");
    }
    let lit = expand(&src);
    if !lit.is_absolute() {
        bail!("mount {src}: the host path must be absolute (or start with ~/)");
    }
    let host = std::fs::canonicalize(&lit).map_err(|_| anyhow::anyhow!("mount {src}: {} cannot be resolved", lit.display()))?;
    let home = resolve_path(&paths::home());
    if host == Path::new("/") || host == home {
        bail!("mount {src}: {} itself is never mounted", host.display());
    }
    for b in blocked() {
        if host == b || host.starts_with(&b) || b.starts_with(&host) {
            bail!("mount {src}: {} is or holds {}, which is never mounted into a sandbox", host.display(), b.display());
        }
    }
    let target = match tgt {
        Some(t) => expand(&t),
        None => host.clone(),
    };
    if !target.is_absolute() {
        bail!("mount {src}: the sandbox path must be absolute");
    }
    if target == Path::new("/") || RESERVED.iter().any(|r| target.starts_with(r)) {
        bail!("mount {src}: {} is reserved in the sandbox ({})", target.display(), RESERVED.join(", "));
    }
    if target.starts_with(project) || project.starts_with(&target) {
        bail!("mount {src}: {} overlaps the project {}", target.display(), project.display());
    }
    Ok(Mount { host, target, rw: mode == "rw" })
}

/// The mounts of a session build (`mounts.json`, global and project merged), checked.
pub fn from_build(b: &crate::nixeval::Build, project: &Path) -> Result<Vec<Mount>> {
    let f = b.out.join("mounts.json");
    let Ok(text) = std::fs::read(&f) else { return Ok(vec![]) };
    let v: Value = serde_json::from_slice(&text)?;
    v.as_array().cloned().unwrap_or_default().iter().map(|e| check(e, project)).collect()
}

/// The git repos in a rw mount: the mount itself and repos up to three levels below it.
/// shortcut: deeper repos are not guarded; walk further if mounts of whole workspaces show up.
pub fn repos_in(root: &Path) -> Vec<PathBuf> {
    fn walk(d: &Path, depth: u32, out: &mut Vec<PathBuf>) {
        if std::fs::symlink_metadata(d.join(".git")).is_ok() {
            out.push(d.to_path_buf());
        }
        if depth == 0 {
            return;
        }
        let Ok(rd) = std::fs::read_dir(d) else { return };
        for e in rd.flatten() {
            let n = e.file_name();
            if n == ".git" || n == "node_modules" || !e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                continue;
            }
            walk(&e.path(), depth - 1, out);
        }
    }
    let mut out = Vec::new();
    walk(root, 3, &mut out);
    out.sort();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn with_home(f: impl FnOnce(&Path)) {
        let _l = crate::testlock();
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("home");
        std::fs::create_dir_all(home.join(".ssh")).unwrap();
        std::fs::create_dir_all(home.join("data/sub")).unwrap();
        std::fs::create_dir_all(home.join("proj")).unwrap();
        let (oh, oc) = (std::env::var_os("HOME"), std::env::var_os("AGENTBOX_CONFIG_DIR"));
        std::env::set_var("HOME", &home);
        std::env::remove_var("AGENTBOX_CONFIG_DIR");
        f(&std::fs::canonicalize(&home).unwrap());
        if let Some(h) = oh {
            std::env::set_var("HOME", h);
        }
        if let Some(c) = oc {
            std::env::set_var("AGENTBOX_CONFIG_DIR", c);
        }
    }

    #[test]
    fn blocklist() {
        with_home(|h| {
            let p = h.join("proj");
            let e = |v: Value| check(&v, &p).map_err(|e| e.to_string());
            assert!(e(json!("~/.ssh")).unwrap_err().contains("never mounted"));
            std::fs::create_dir_all(h.join(".ssh/keys")).unwrap();
            assert!(e(json!("~/.ssh/keys")).is_err()); // below
            assert!(e(json!("~")).unwrap_err().contains("itself")); // above: $HOME
            assert!(e(json!("/")).is_err());
            std::os::unix::fs::symlink(h.join(".ssh"), h.join("innocent")).unwrap();
            assert!(e(json!("~/innocent")).is_err()); // symlink to ~/.ssh
            assert!(e(json!("~/missing")).unwrap_err().contains("cannot be resolved"));
            let m = check(&json!("~/data"), &p).unwrap();
            assert_eq!((m.host.clone(), m.target.clone(), m.rw), (h.join("data"), h.join("data"), false)); // ro by default
            let m = check(&json!({"source": "~/data/sub", "target": "/data", "mode": "rw"}), &p).unwrap();
            assert!(m.rw && m.target == Path::new("/data"));
            assert!(e(json!({"source": "~/data", "target": "/home/agent/x"})).is_err());
            assert!(e(json!({"source": "~/data", "target": p.join("x").display().to_string()})).is_err());
            assert!(e(json!({"source": "~/data", "mode": "rwx"})).is_err());
        })
    }

    #[test]
    fn config_dir_holding_mount_refused() {
        with_home(|h| {
            std::fs::create_dir_all(h.join(".config/agentbox")).unwrap();
            assert!(check(&json!("~/.config"), &h.join("proj")).is_err()); // holds ~/.config/agentbox and gh
        })
    }
}

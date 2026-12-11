//! `run --repo`: the host clones into the clone area with the GitHub login (a one-time credential
//! helper; nothing is stored), then the clone is a project like any other.
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Result};

use crate::{git, paths, secrets};

pub fn clones_dir() -> PathBuf {
    paths::state_root().join("clones")
}

/// SSH forms of a GitHub URL become HTTPS (the host clones over HTTPS); others stay as they are.
pub fn https_url(url: &str) -> String {
    match git::github_repo(url) {
        Some(r) if !url.starts_with("https://github.com/") => format!("https://github.com/{r}.git"),
        _ => url.to_string(),
    }
}

pub fn default_name(url: &str) -> String {
    let u = url.trim_end_matches('/');
    let last = u.rsplit(['/', ':']).next().unwrap_or(u);
    last.strip_suffix(".git").unwrap_or(last).to_string()
}

fn valid_name(n: &str) -> bool {
    !n.is_empty() && !n.starts_with('.') && n.len() <= 100 && n.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
}

pub fn by_name(name: &str) -> Option<PathBuf> {
    let p = clones_dir().join(name);
    (valid_name(name) && p.join(".git").is_dir()).then_some(p)
}

fn git(dir: Option<&Path>) -> Command {
    let mut c = Command::new("git");
    if let Some(d) = dir {
        c.arg("-C").arg(d);
    }
    // the user's git config may hold helpers or rewrites that would see the token
    c.env("GIT_CONFIG_GLOBAL", "/dev/null").env("GIT_CONFIG_NOSYSTEM", "1").env("GIT_TERMINAL_PROMPT", "0");
    c
}

/// Clone `url` (once) and return (dir, name). An existing clone of the same name is reused when it
/// has the same origin.
pub fn ensure(url: &str, name: Option<&str>, branch: Option<&str>) -> Result<(PathBuf, String)> {
    let https = https_url(url);
    let name = name.map(String::from).unwrap_or_else(|| default_name(&https));
    if !valid_name(&name) {
        bail!("clone name {name:?}: letters, digits, - _ . only");
    }
    let dest = clones_dir().join(&name);
    if dest.exists() {
        let o = git(Some(&dest)).args(["remote", "get-url", "origin"]).output()?;
        if String::from_utf8_lossy(&o.stdout).trim() == https {
            return Ok((dest, name));
        }
        bail!("a clone named {name} already exists for another repo; pick one with --name");
    }
    crate::fsx::private_dir(&paths::state_root())?;
    std::fs::create_dir_all(clones_dir())?;
    let mut c = git(None);
    if https.starts_with("https://github.com/") {
        if let Some(pat) = secrets::load_all().get("github") {
            // the token lives in this git process's environment only
            c.args(["-c", "credential.helper=", "-c"])
                .arg("credential.helper=!f() { test \"$1\" = get && echo username=x-access-token && echo \"password=$AGENTBOX_GIT_PAT\"; }; f")
                .env("AGENTBOX_GIT_PAT", pat);
        }
    }
    c.arg("clone");
    if let Some(b) = branch {
        c.args(["--branch", b]);
    }
    c.arg("--").arg(&https).arg(&dest);
    let st = c.status()?;
    if !st.success() {
        let _ = std::fs::remove_dir_all(&dest);
        bail!("git clone {https} failed");
    }
    Ok((dest, name))
}

/// What would be lost by removing the clone: uncommitted changes, commits on no remote.
pub fn unpushed(dir: &Path) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let st = git(Some(dir)).args(["status", "--porcelain"]).output()?;
    if !st.status.success() {
        bail!("git status failed in {}", dir.display());
    }
    if !st.stdout.is_empty() {
        out.push("uncommitted changes".into());
    }
    let log = git(Some(dir)).args(["log", "--branches", "--not", "--remotes", "--oneline"]).output()?;
    let n = String::from_utf8_lossy(&log.stdout).lines().count();
    if n > 0 {
        out.push(format!("{n} unpushed commit(s)"));
    }
    if !git(Some(dir)).args(["stash", "list"]).output()?.stdout.is_empty() {
        out.push("stashed changes".into());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_and_names() {
        assert_eq!(https_url("git@github.com:o/r.git"), "https://github.com/o/r.git");
        assert_eq!(https_url("ssh://git@github.com/O/R"), "https://github.com/o/r.git");
        assert_eq!(https_url("https://github.com/o/r"), "https://github.com/o/r");
        assert_eq!(https_url("/srv/x.git"), "/srv/x.git");
        assert_eq!(default_name("https://github.com/o/r.git"), "r");
        assert_eq!(default_name("/srv/bare/x.git/"), "x");
        assert!(!valid_name("../x") && !valid_name(".x") && valid_name("my-repo_2"));
    }
}

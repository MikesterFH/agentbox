//! The project's `origin`, read on the host at session start, and git in the sandbox home.
use std::path::Path;

use crate::provider;

/// `owner/repo` of a GitHub URL (https, ssh, scp-like), lowercased; None for anything else.
pub fn github_repo(url: &str) -> Option<String> {
    let u = url.trim();
    let rest = u
        .strip_prefix("https://github.com/")
        .or_else(|| u.strip_prefix("http://github.com/"))
        .or_else(|| u.strip_prefix("git@github.com:"))
        .or_else(|| u.strip_prefix("ssh://git@github.com/"))
        .or_else(|| u.strip_prefix("ssh://git@github.com:22/"))
        .or_else(|| u.strip_prefix("https://www.github.com/"))
        .or_else(|| {
            // https://user@github.com/o/r
            let r = u.strip_prefix("https://")?;
            let (cred, path) = r.split_once('@')?;
            (!cred.contains('/')).then_some(path)?.strip_prefix("github.com/")
        })?;
    let rest = rest.trim_end_matches('/');
    let rest = rest.strip_suffix(".git").unwrap_or(rest);
    let (o, r) = rest.split_once('/')?;
    let ok = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)) && s != "." && s != "..";
    (ok(o) && ok(r)).then(|| format!("{o}/{r}").to_ascii_lowercase())
}

/// The URL of `remote "origin"` in a git config file.
pub fn origin_url(config: &str) -> Option<String> {
    let mut in_origin = false;
    for line in config.lines() {
        let l = line.trim();
        if l.starts_with('[') {
            let h: String = l.chars().filter(|c| !c.is_whitespace()).collect();
            in_origin = h == "[remote\"origin\"]";
            continue;
        }
        if in_origin {
            if let Some((k, v)) = l.split_once('=') {
                if k.trim().eq_ignore_ascii_case("url") {
                    return Some(v.trim().trim_matches('"').to_string());
                }
            }
        }
    }
    None
}

/// The project's git config file (a worktree's lives in the common dir).
pub fn config_file(project: &Path, wt: Option<&crate::worktree::Worktree>) -> std::path::PathBuf {
    match wt {
        Some(w) => w.common.join("config"),
        None => project.join(".git/config"),
    }
}

/// `owner/repo` of the project's origin, as the host sees it now.
pub fn origin(project: &Path, wt: Option<&crate::worktree::Worktree>) -> Result<String, String> {
    let f = config_file(project, wt);
    let text = crate::fsx::read_at(rustix::fs::CWD, f.as_os_str()).map_err(|_| "the project is not a git checkout".to_string())?;
    let url = origin_url(&String::from_utf8_lossy(&text)).ok_or_else(|| "the project has no origin remote".to_string())?;
    github_repo(&url).ok_or_else(|| format!("origin {url} is not a GitHub repo"))
}

pub fn placeholder() -> String {
    provider::placeholder("github")
}

/// The sandbox home's git config: SSH remotes on github.com go over HTTPS (through the proxy), and
/// the only credential git ever gets is the placeholder.
pub fn home_gitconfig() -> String {
    format!(
        "[url \"https://github.com/\"]\n\tinsteadOf = git@github.com:\n\tinsteadOf = ssh://git@github.com/\n\
         [credential \"https://github.com\"]\n\thelper =\n\thelper = \"!f() {{ test \\\"$1\\\" = get && echo username=x-access-token && echo password={}; }}; f\"\n\
         [user]\n\tname = agentbox\n\temail = agentbox@localhost\n",
        placeholder()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn github_forms() {
        for u in [
            "https://github.com/Owner/Repo.git",
            "https://github.com/owner/repo",
            "git@github.com:owner/repo.git",
            "ssh://git@github.com/owner/repo.git",
            "https://x-access-token@github.com/owner/repo.git",
            "https://github.com/owner/repo/",
        ] {
            assert_eq!(github_repo(u).as_deref(), Some("owner/repo"), "{u}");
        }
        for u in ["https://gitlab.com/o/r.git", "https://github.com.evil/o/r", "git@github.com:o", "https://github.com/o/r/x", "/srv/o/r.git", "https://github.com/../r"] {
            assert_eq!(github_repo(u), None, "{u}");
        }
    }

    #[test]
    fn origin_from_config() {
        let c = "[core]\n\tbare = false\n[remote \"upstream\"]\n\turl = https://github.com/a/b\n[remote \"origin\"]\n\turl = git@github.com:o/r.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n";
        assert_eq!(origin_url(c).as_deref(), Some("git@github.com:o/r.git"));
        assert_eq!(origin_url("[core]\n"), None);
    }
}

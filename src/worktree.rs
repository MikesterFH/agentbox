//! Linked git worktrees: the main repo's git dir, which git in the sandbox needs too.
use std::path::{Path, PathBuf};

use anyhow::{bail, Result};

use crate::fsx;

#[derive(Clone, Debug, PartialEq)]
pub struct Worktree {
    /// the main repo's git dir, shared by all its worktrees
    pub common: PathBuf,
    /// this worktree's own: <common>/worktrees/<name>
    pub gitdir: PathBuf,
}

fn realpath(p: &Path) -> PathBuf {
    crate::config::resolve_path(p)
}

/// A regular file (no symlink, no FIFO a sandbox may have made, which would block the read).
fn plain_file(p: &Path) -> bool {
    fsx::lstat(p).map(|s| fsx::file_type(&s) == rustix::fs::FileType::RegularFile).unwrap_or(false)
}

fn read_trimmed(p: &Path) -> Option<String> {
    if !plain_file(p) {
        return None;
    }
    std::fs::read(p).ok().map(|b| String::from_utf8_lossy(&b).trim().to_string())
}

/// The git dirs a .git file names when git itself laid them out (<common>/worktrees/<name>, whose
/// gitdir file points back at dotgit), else None.
pub fn linked(dotgit: &Path) -> Option<Worktree> {
    let text = read_trimmed(dotgit)?;
    let rest = text.strip_prefix("gitdir:")?;
    let parent = dotgit.parent()?;
    let gitdir = realpath(&parent.join(rest.trim()));
    if !(plain_file(&gitdir.join("commondir")) && plain_file(&gitdir.join("gitdir"))) {
        return None;
    }
    let common = realpath(&gitdir.join(read_trimmed(&gitdir.join("commondir"))?));
    let back = realpath(&gitdir.join(read_trimmed(&gitdir.join("gitdir"))?)); // may be relative to gitdir
    if gitdir.parent() != Some(common.join("worktrees").as_path()) || back != realpath(dotgit) {
        return None;
    }
    Some(Worktree { common, gitdir })
}

/// The worktree's git dirs when project is one made by `git worktree add`, else None.
/// The .git file is project content (a sandbox may have written it), so only the layout git itself
/// leaves counts: <common>/worktrees/<name> with a back-pointer to this .git file, a common dir with
/// HEAD and objects/, and the common dir apart from the project (else a sandbox could build it there
/// and have its next session bind the project read-write over the read-only protected files).
/// Prepares the paths read_only() names; fails if one is a symlink.
pub fn detect(project: &Path) -> Result<Option<Worktree>> {
    let Some(wt) = linked(&project.join(".git")) else { return Ok(None) };
    if wt.common.starts_with(project) || project.starts_with(&wt.common) {
        return Ok(None);
    }
    if !wt.common.join("HEAD").is_file() || !wt.common.join("objects").is_dir() {
        return Ok(None);
    }
    no_symlinks(&wt)?;
    // Absent: created empty (git ignores all three then), so the sandbox cannot add them either.
    let _ = std::fs::create_dir(wt.common.join("hooks"));
    pin_commondir(&wt.common)?; // host git in the main checkout reads it
    for f in [wt.common.join("config.worktree"), wt.gitdir.join("config.worktree")] {
        if !f.exists() && !fsx::is_symlink(&f) {
            std::fs::write(&f, b"")?;
        }
    }
    no_symlinks(&wt)?; // one planted between the check and the mkdir/touch
    Ok(Some(wt))
}

/// What host git runs or reads config from: the sandbox must not change these. Mounted in order:
/// the first list over the writable common dir, then the own gitdir writable again (it lies in
/// worktrees/, which holds the other worktrees' state), then the second list over that.
/// shortcut: submodules of this worktree (<gitdir>/modules) stay writable, like .git/ of a normal
/// checkout; mount them read-only once agents work in submodules.
pub fn read_only(wt: &Worktree) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let c = &wt.common;
    let mut first = vec![c.join("hooks"), c.join("config"), c.join("config.worktree"), c.join("commondir")];
    if c.join("modules").exists() {
        first.push(c.join("modules"));
    }
    first.push(c.join("worktrees"));
    (first, vec![wt.gitdir.join("config.worktree"), wt.gitdir.join("commondir")])
}

/// Git reads <gitdir>/commondir if present and takes config and hooks from there. "./" keeps them in g
/// (git behaves as without it) and gives a file to mount read-only, so the sandbox cannot plant one.
/// Not ".": libgit2 (Nix flakes) then finds no repository; "." from an older agentbox is rewritten.
fn pin_commondir(g: &Path) -> Result<()> {
    let cd = g.join("commondir");
    let exists = fsx::lstat(&cd).is_ok();
    if exists {
        let ok = plain_file(&cd) && matches!(read_trimmed(&cd).as_deref(), Some(".") | Some("./"));
        if !ok {
            bail!("{} points git at another dir's config and hooks; remove it if you did not add it", cd.display());
        }
    }
    if !exists || std::fs::read(&cd)? != b"./\n" {
        std::fs::write(&cd, "./\n")?;
    }
    Ok(())
}

fn no_symlinks(wt: &Worktree) -> Result<()> {
    let (a, b) = read_only(wt);
    for p in a.iter().chain(b.iter()) {
        if fsx::is_symlink(p) {
            bail!("{} is a symlink; a worktree's git paths must be plain to mount them read-only", p.display());
        }
    }
    Ok(())
}

/// A normal checkout's git dirs host git runs or reads config from, besides the protected files:
/// hooks/ (created if absent, so the sandbox cannot add it; commondir likewise), and modules/
/// (submodules) and worktrees/ (the other worktrees' config) when present. Fails if one is a symlink.
/// shortcut: a submodule with its own .git dir in the work tree (pre-1.7.8 layout) is not covered.
pub fn checkout_read_only(project: &Path) -> Result<Vec<PathBuf>> {
    let g = project.join(".git");
    if fsx::is_symlink(&g) || !g.is_dir() {
        return Ok(vec![]);
    }
    if fsx::lstat(&g.join("hooks")).is_err() {
        std::fs::create_dir(g.join("hooks"))?;
    }
    pin_commondir(&g)?;
    let out: Vec<PathBuf> =
        ["hooks", "modules", "worktrees"].iter().map(|n| g.join(n)).filter(|p| fsx::lstat(p).is_ok()).collect();
    for p in &out {
        if fsx::is_symlink(p) {
            bail!("{} is a symlink; a checkout's git paths must be plain to mount them read-only", p.display());
        }
    }
    Ok(out)
}

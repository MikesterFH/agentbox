//! bubblewrap backend: no network namespace exit except the proxy socket.
use std::path::{Path, PathBuf};

use anyhow::Result;

use crate::config::Session;
use crate::guard::{plain_file, protected_parents, read_only_paths};
use crate::harness::LaunchSpec;
use crate::worktree;

pub const INNER: &str = "socat TCP-LISTEN:8080,bind=127.0.0.1,fork,reuseaddr UNIX-CONNECT:/run/agentbox/proxy.sock 2>/dev/null & \
for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/8080) 2>/dev/null && break; sleep 0.1; done; exec \"$@\"";

#[derive(Default)]
pub struct Opts<'a> {
    /// mount only these project files (prefetch) instead of the project
    pub work_files: Option<&'a [PathBuf]>,
    /// the dependency cache; writable for prefetch, an offline overlay for strict runs
    pub cache: Option<&'a Path>,
    pub cache_writable: bool,
}

fn s(p: &Path) -> String {
    p.display().to_string()
}

/// The read-only binds that keep a repo's protected files (and what host git runs) as they are,
/// mounted over the writable repo. `inside`: where the repo at host path `root` appears in the sandbox.
pub fn repo_binds(root: &Path, inside: &Path, a: &mut Vec<String>) -> Result<()> {
    let at = |p: &Path| s(&inside.join(p.strip_prefix(root).unwrap_or(p)));
    let checkout_dirs = worktree::checkout_read_only(root)?; // first: it creates .git/commondir, protected below
    let g = root.join(".git");
    if g.is_dir() && !crate::fsx::is_symlink(&g) {
        // a mount point: the sandbox cannot rename it and put a .git of its own there
        a.extend(["--bind".into(), s(&g), at(&g)]);
    }
    for d in protected_parents(root) {
        // likewise .claude/, .github/, .pi/
        a.extend(["--bind".into(), s(&d), at(&d)]);
    }
    for rel in read_only_paths() {
        // a missing file is covered by the guard: a placeholder would be created on the host
        if plain_file(root, &rel) {
            let p = root.join(&rel);
            a.extend(["--ro-bind".into(), s(&p), at(&p)]);
        }
    }
    for p in checkout_dirs {
        // host git runs hooks and submodules' config from these
        a.extend(["--ro-bind".into(), s(&p), at(&p)]);
    }
    Ok(())
}

pub fn bwrap_argv(sess: &Session, spec: &LaunchSpec, proxy_sock: &Path, ca_cert: &Path, store_paths: &[String], cmd: &[String], o: Opts) -> Result<Vec<String>> {
    let mut a: Vec<String> = ["bwrap", "--unshare-all", "--die-with-parent", "--new-session", "--clearenv"].map(String::from).to_vec();
    let store = if store_paths.is_empty() { vec!["/nix/store".to_string()] } else { store_paths.to_vec() };
    for p in store {
        a.extend(["--ro-bind".into(), p.clone(), p]);
    }
    a.extend(
        ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--dir", "/run/agentbox", "--ro-bind"].map(String::from),
    );
    a.extend([s(proxy_sock), "/run/agentbox/proxy.sock".into(), "--ro-bind".into(), s(ca_cert), "/run/agentbox/ca.pem".into()]);
    a.extend(["--bind".into(), s(&sess.state_dir), "/home/agent".into()]);
    let w;
    match o.work_files {
        None => {
            // At its host path, so a host orchestrator's cwd, diffs and file paths match; /work stays as a link.
            // After the /tmp tmpfs, so a project below /tmp is mounted over it.
            w = s(&sess.project);
            a.extend(["--bind".into(), w.clone(), w.clone(), "--symlink".into(), w.clone(), "/work".into()]);
            repo_binds(&sess.project, &sess.project, &mut a)?;
            if let Some(wt) = &sess.worktree {
                // git needs the main repo's git dir too, at its host path
                let (over_common, over_own) = worktree::read_only(wt);
                let mut mounts: Vec<(&str, PathBuf)> = vec![("--bind", wt.common.clone())];
                mounts.extend(over_common.into_iter().map(|p| ("--ro-bind", p)));
                mounts.push(("--bind", wt.gitdir.clone()));
                mounts.extend(over_own.into_iter().map(|p| ("--ro-bind", p)));
                mounts.push(("--ro-bind", sess.project.join(".git"))); // else the sandbox repoints it at a git dir of its own
                for (flag, p) in mounts {
                    a.extend([flag.into(), s(&p), s(&p)]);
                }
            }
            for m in &sess.mounts {
                a.extend([if m.rw { "--bind" } else { "--ro-bind" }.into(), s(&m.host), s(&m.target)]);
                if m.rw {
                    // a git repo in a rw mount: the same files stay read-only as in the project
                    for r in crate::mounts::repos_in(&m.host) {
                        let inside = m.target.join(r.strip_prefix(&m.host).unwrap_or(&r));
                        repo_binds(&r, &inside, &mut a)?;
                    }
                }
            }
        }
        Some(files) => {
            w = "/work".into();
            a.extend(["--tmpfs".into(), "/work".into()]);
            for f in files {
                a.extend(["--ro-bind".into(), s(f), format!("/work/{}", f.file_name().unwrap().to_string_lossy())]);
            }
        }
    }
    a.extend(["--chdir".into(), w]);
    let mut cache_env: Vec<(&str, &str)> = vec![];
    if let Some(cache) = o.cache {
        std::fs::create_dir_all(cache)?;
        // Writes during a strict run land in a throwaway overlay; the prefetched cache stays as it was.
        if o.cache_writable {
            a.extend(["--bind".into(), s(cache), "/cache".into()]);
        } else {
            a.extend(["--overlay-src".into(), s(cache), "--tmp-overlay".into(), "/cache".into()]);
        }
        cache_env = vec![("npm_config_cache", "/cache/npm"), ("UV_CACHE_DIR", "/cache/uv"), ("XDG_CACHE_HOME", "/cache/xdg"), ("UV_PYTHON_INSTALL_DIR", "/cache/uv-python")];
        if !o.cache_writable {
            cache_env.extend([("npm_config_offline", "true"), ("UV_OFFLINE", "1")]);
        }
    }
    let mut env = super::sandbox_env(spec, "/home/agent", "/run/agentbox/ca.pem", 8080);
    env.insert("PATH".into(), super::sandbox_path(sess.build.as_ref()));
    for (k, v) in cache_env {
        env.insert(k.into(), v.into());
    }
    for (k, v) in env {
        a.extend(["--setenv".into(), k, v]);
    }
    a.extend(["bash".into(), "-c".into(), INNER.into(), "_".into()]);
    a.extend(cmd.iter().cloned());
    Ok(a)
}

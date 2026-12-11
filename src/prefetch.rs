//! strict mode: fill a per-project dependency cache from the lockfiles alone.
use std::path::{Path, PathBuf};

pub const LOCKFILES: &[&str] = &["package-lock.json", "pnpm-lock.yaml", "uv.lock"];
/// The tools need these next to the lockfile; they describe dependencies, not code.
pub const MANIFESTS: &[&str] = &["package.json", "pyproject.toml", "package-lock.json", "pnpm-lock.yaml", "uv.lock"];

/// Regular files in the project only: a symlink could point bwrap at a host secret.
pub fn prefetch_files(project: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = MANIFESTS.iter().map(|n| project.join(n)).collect();
    let mut reqs: Vec<PathBuf> = std::fs::read_dir(project)
        .map(|rd| rd.flatten().map(|e| e.path()).filter(|p| {
            let n = p.file_name().unwrap_or_default().to_string_lossy();
            n.starts_with("requirements") && n.ends_with(".txt")
        }).collect())
        .unwrap_or_default();
    reqs.sort();
    files.extend(reqs);
    files.into_iter().filter(|f| f.is_file() && !crate::fsx::is_symlink(f)).collect()
}

pub fn prefetch_commands(files: &[PathBuf]) -> Vec<Vec<String>> {
    let names: Vec<String> = files.iter().map(|f| f.file_name().unwrap().to_string_lossy().into_owned()).collect();
    let has = |n: &str| names.iter().any(|x| x == n);
    let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let mut cmds = Vec::new();
    if has("package-lock.json") {
        cmds.push(v(&["npm", "ci", "--ignore-scripts"]));
    }
    if has("pnpm-lock.yaml") {
        cmds.push(v(&["pnpm", "fetch", "--ignore-scripts"]));
    }
    if has("uv.lock") {
        // --no-build: wheels only, building an sdist runs its code (pip's counterpart to --ignore-scripts)
        cmds.push(v(&["uv", "sync", "--frozen", "--no-install-project", "--no-build"]));
    }
    for n in &names {
        if n.starts_with("requirements") {
            cmds.push(v(&["uv", "pip", "install", "--no-build", "--target", "/tmp/pip-target", "-r", n]));
        }
    }
    cmds
}

pub fn cache_dir(key: &Path) -> PathBuf {
    key.join("cache")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_lockfiles_and_manifests_no_symlinks_no_build() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("proj");
        std::fs::create_dir_all(p.join("src")).unwrap();
        for f in ["package.json", "package-lock.json", "uv.lock", "pyproject.toml", "requirements-dev.txt"] {
            std::fs::write(p.join(f), "{}").unwrap();
        }
        std::fs::write(p.join(".env"), "TOKEN=x").unwrap();
        let mut names: Vec<_> = prefetch_files(&p).iter().map(|f| f.file_name().unwrap().to_string_lossy().into_owned()).collect();
        names.sort();
        assert_eq!(names, ["package-lock.json", "package.json", "pyproject.toml", "requirements-dev.txt", "uv.lock"]);
        let cmds = prefetch_commands(&prefetch_files(&p));
        assert!(cmds.iter().any(|c| c[..2] == ["npm", "ci"] && c.contains(&"--ignore-scripts".to_string())));
        assert!(cmds.iter().filter(|c| c[0] == "uv").all(|c| c.contains(&"--no-build".to_string())));
        let q = t.path().join("q");
        std::fs::create_dir(&q).unwrap();
        std::fs::write(t.path().join("secret"), "HOST-SECRET").unwrap();
        std::os::unix::fs::symlink(t.path().join("secret"), q.join("package-lock.json")).unwrap();
        std::os::unix::fs::symlink(t.path().join("secret"), q.join("requirements.txt")).unwrap();
        std::fs::write(q.join("package.json"), "{}").unwrap();
        assert_eq!(prefetch_files(&q), vec![q.join("package.json")]);
    }
}

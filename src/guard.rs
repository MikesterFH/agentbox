//! Keep the sandbox from changing files that configure the next run (agentbox.nix, agent config,
//! what host git runs).
//!
//! The sandbox controls the project dir while it runs, so after it exits any of these paths, their
//! `.rejected` copies or a parent dir may be a symlink into the host, a non-empty dir or read-only.
//! Nothing here follows a symlink, and the restore never depends on clearing what the sandbox left:
//! it renames that aside first.
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use rustix::fs::{FileType, FlockOperation, Mode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::fsx;

/// Hooks host git runs; a hook is also run when core.hooksPath is unset, so all of them.
pub const GIT_HOOKS: &[&str] = &[
    "applypatch-msg", "pre-applypatch", "post-applypatch", "pre-commit", "pre-merge-commit", "prepare-commit-msg",
    "commit-msg", "post-commit", "pre-rebase", "post-checkout", "post-merge", "pre-push", "pre-receive", "update",
    "proc-receive", "post-receive", "post-update", "reference-transaction", "push-to-checkout", "pre-auto-gc",
    "post-rewrite", "sendemail-validate", "fsmonitor-watchman", "p4-changelist", "p4-prepare-changelist",
    "p4-post-changelist", "p4-pre-submit", "post-index-change",
];

/// Files the host reads as configuration or runs. The backends keep the sandbox from writing them
/// (read-only bind, seatbelt deny); the guard restores them after the session in any case.
const READ_ONLY_FILES: &[&str] = &[
    "agentbox.nix", ".envrc", ".claude/settings.json", ".claude/settings.local.json", ".mcp.json", ".github/mcp.json",
    "opencode.json", ".pi/mcp.json", ".git/config.worktree", ".git/commondir",
];

/// Writable in the sandbox (`git config`, `git remote add` work), restored after the session.
pub const WRITABLE_RESTORED: &[&str] = &[".git/config"];

/// Every guarded path of a project or repo: what the backends mount read-only plus what is restored.
pub fn protected_paths() -> Vec<String> {
    let mut v: Vec<String> = READ_ONLY_FILES.iter().map(|s| s.to_string()).collect();
    v.extend(WRITABLE_RESTORED.iter().map(|s| s.to_string()));
    v.extend(GIT_HOOKS.iter().map(|h| format!(".git/hooks/{h}")));
    v
}

/// The guarded paths the backends keep read-only during the session.
pub fn read_only_paths() -> Vec<String> {
    protected_paths().into_iter().filter(|p| !WRITABLE_RESTORED.contains(&p.as_str())).collect()
}

/// The first component of root/rel (outermost first) that is a symlink.
pub fn linked_component(root: &Path, rel: &str) -> Option<PathBuf> {
    let mut p = root.to_path_buf();
    for part in Path::new(rel).iter() {
        p.push(part);
        if fsx::is_symlink(&p) {
            return Some(p);
        }
    }
    None
}

/// An existing regular file with no symlink in its path: safe to ro-bind or deny by literal path.
pub fn plain_file(root: &Path, rel: &str) -> bool {
    root.join(rel).is_file() && linked_component(root, rel).is_none()
}

/// The dirs below root holding a read-only protected file: the sandbox must not rename one away and
/// put a dir with its own file in its place. .git is the backends' own case.
pub fn protected_parents(root: &Path) -> Vec<PathBuf> {
    let mut out = std::collections::BTreeSet::new();
    for rel in read_only_paths() {
        if !plain_file(root, &rel) {
            continue;
        }
        let f = root.join(&rel);
        for a in f.ancestors().skip(1) {
            if a.starts_with(root) && a != root && a != root.join(".git") {
                out.insert(a.to_path_buf());
            }
        }
    }
    out.into_iter().collect()
}

/// keep at most this many bytes of a file; a bigger one is only hashed
pub const CAP: u64 = 1 << 20;

mod hexbytes {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(b: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        match b {
            Some(b) => s.serialize_some(&hex::encode(b)),
            None => s.serialize_none(),
        }
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
        let o: Option<String> = Option::deserialize(d)?;
        o.map(|h| hex::decode(h).map_err(serde::de::Error::custom)).transpose()
    }
}

/// The state of a path component as lstat sees it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "lowercase")]
pub enum St {
    Absent,
    Dir,
    Link {
        #[serde(with = "hexbytes")]
        text: Option<Vec<u8>>,
    },
    /// data: None when over CAP
    File {
        hash: String,
        #[serde(with = "hexbytes")]
        data: Option<Vec<u8>>,
    },
    /// unreadable, fifo, ...
    Other,
}

impl St {
    fn kind(&self) -> u8 {
        match self {
            St::Absent => 0,
            St::Dir => 1,
            St::Link { .. } => 2,
            St::File { .. } => 3,
            St::Other => 4,
        }
    }
    /// kind and its first value (link text, file hash): what the restore compares
    fn same(&self, o: &St) -> bool {
        match (self, o) {
            (St::Link { text: a }, St::Link { text: b }) => a == b,
            (St::File { hash: a, .. }, St::File { hash: b, .. }) => a == b,
            _ => self.kind() == o.kind(),
        }
    }
}

/// State of a name inside dir fd (or of a path, with `CWD`), without following symlinks.
pub fn state_at(fd: BorrowedFd, name: &OsStr) -> St {
    let st = match fsx::lstat_at(fd, name) {
        Ok(st) => st,
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT) | Some(libc::ENOTDIR)) => return St::Absent,
        Err(_) => return St::Other,
    };
    match fsx::file_type(&st) {
        FileType::Directory => St::Dir,
        FileType::Symlink => match fsx::readlink_at(fd, name) {
            Ok(t) => St::Link { text: Some(t) },
            Err(_) => St::Other,
        },
        FileType::RegularFile => {
            if st.st_size as u64 > CAP {
                // never equal to a start state (those fit CAP): no need to read it all
                return St::File { hash: format!("large-{}", st.st_size), data: None };
            }
            let f = match rustix::fs::openat(
                fd,
                name,
                rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK | rustix::fs::OFlags::CLOEXEC,
                Mode::empty(),
            ) {
                Ok(f) => f,
                Err(_) => return St::Other,
            };
            let mut h = Sha256::new();
            let mut buf = Vec::new();
            let mut n: u64 = 0;
            let mut f = File::from(f);
            let mut chunk = vec![0u8; 1 << 16];
            loop {
                match f.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(k) => {
                        h.update(&chunk[..k]);
                        n += k as u64;
                        if n <= CAP {
                            buf.extend_from_slice(&chunk[..k]);
                        }
                    }
                    Err(_) => return St::Other,
                }
            }
            St::File { hash: hex::encode(h.finalize()), data: if n <= CAP { Some(buf) } else { None } }
        }
        _ => St::Other,
    }
}

pub fn state(path: &Path) -> St {
    state_at(rustix::fs::CWD, path.as_os_str())
}

/// The trusted content; a symlink (or anything unreadable) counts as not trusted: None.
pub fn snapshot(path: &Path) -> Option<Vec<u8>> {
    match state(path) {
        St::File { data, .. } => data,
        _ => None,
    }
}

/// The start state of every component of root/rel, from the root down. It stops at the first
/// component that is not a dir.
pub fn snapshot_state(root: &Path, rel: &str) -> Vec<St> {
    let mut out = Vec::new();
    let mut p = root.to_path_buf();
    for part in Path::new(rel).iter() {
        p.push(part);
        let mut st = state(&p);
        if let St::File { data: None, .. } = st {
            st = St::Other; // too big to restore: left alone
        }
        let dir = st == St::Dir;
        out.push(st);
        if !dir {
            break;
        }
    }
    out
}

/// A hash of each protected path's state.
pub fn fingerprints(root: &Path) -> BTreeMap<String, String> {
    protected_paths()
        .into_iter()
        .map(|rel| {
            let s = serde_json::to_vec(&snapshot_state(root, &rel)).unwrap_or_default();
            (rel, hex::encode(Sha256::digest(s)))
        })
        .collect()
}

fn writable(fd: BorrowedFd) -> io::Result<()> {
    let st = rustix::fs::fstat(fd)?;
    // the sandbox may have made the dir read-only
    rustix::fs::fchmod(fd, Mode::from_raw_mode((st.st_mode | 0o700) & 0o7777))?;
    Ok(())
}

fn os(s: &str) -> OsString {
    OsString::from(s)
}

/// Rename what is at name to a unique sibling: works for non-empty dirs and never follows.
fn aside(fd: BorrowedFd, name: &OsStr) -> io::Result<OsString> {
    writable(fd)?;
    let a = os(&format!(".{}.agentbox-aside-{}", name.to_string_lossy(), fsx::token_hex(8)));
    fsx::rename_at(fd, name, &a)?;
    Ok(a)
}

/// Exclusive temp file + rename inside the dir fd; the rename replaces a symlink at name, never follows it.
fn write_at(fd: BorrowedFd, name: &OsStr, data: &[u8]) -> io::Result<()> {
    writable(fd)?;
    let tmp = os(&format!(".agentbox-{}", fsx::token_hex(8)));
    fsx::create_excl_at(fd, &tmp, 0o644, data)?;
    fsx::rename_at(fd, &tmp, name)
}

fn first_absent(fd: BorrowedFd, name: &str, plain_first: bool) -> OsString {
    if plain_first && state_at(fd, &os(&format!("{name}.rejected"))) == St::Absent {
        return os(&format!("{name}.rejected"));
    }
    (1..).map(|i| os(&format!("{name}.rejected.{i}"))).find(|r| state_at(fd, r) == St::Absent).unwrap()
}

/// Best effort: the sandbox's version of a file as <name>.rejected. Returns what to tell the user.
fn keep_rejected(fd: BorrowedFd, name: &OsStr, aside: &OsStr) -> String {
    let n = name.to_string_lossy();
    let data = match state_at(fd, aside) {
        St::File { data: Some(d), .. } => d,
        St::File { data: None, .. } => return "the sandbox's version was discarded (over 1 MiB)".into(),
        St::Link { text: Some(t) } => t,
        _ => return "the sandbox's version was discarded (it was not a regular file)".into(),
    };
    let mut rej = os(&format!("{n}.rejected"));
    if state_at(fd, &rej) == St::Dir {
        rej = first_absent(fd, &n, false);
    }
    if let Err(e) = write_at(fd, &rej, &data) {
        return format!("the sandbox's version was discarded (could not write {}: {e})", rej.to_string_lossy());
    }
    format!("the sandbox's version is in {}", rej.to_string_lossy())
}

/// A dir the sandbox put where a committed link was: keep it as <name>.rejected[.n].
fn keep_dir(fd: BorrowedFd, name: &OsStr, aside: &OsStr) -> Option<String> {
    let n = name.to_string_lossy();
    let rej = first_absent(fd, &n, true);
    fsx::rename_at(fd, aside, &rej).ok()?;
    Some(format!("{n} was restored; the sandbox's dir is kept as {}", rej.to_string_lossy()))
}

/// Walk root/rel with dir fds and put every component whose state differs from `before` back in its
/// start state (a committed symlink is just a state: only the link is restored, nothing is written
/// through it). What the sandbox left is renamed aside first, so the restore never depends on clearing
/// it; keeping the final file as .rejected and deleting the leftovers is best effort.
/// None when nothing differs, else a note on what became of the sandbox's version.
pub fn restore_if_changed(root: &Path, rel: &str, before: &[St]) -> io::Result<Option<String>> {
    let parts = fsx::parts(rel)?;
    let mut notes: Vec<String> = Vec::new();
    let mut asides: Vec<(usize, OsString)> = Vec::new();
    let mut fds: Vec<OwnedFd> =
        vec![rustix::fs::open(root, rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC, Mode::empty())?];
    for (i, name) in parts.iter().enumerate() {
        let fi = fds.len() - 1;
        let fd = fds[fi].as_fd();
        let last = i == parts.len() - 1;
        let want = before.get(i).cloned().unwrap_or(St::Absent); // below an absent dir everything was absent
        if want == St::Other {
            break; // unreadable at start: left alone
        }
        let cur = state_at(fd, name);
        if !last && cur == St::Dir && matches!(want, St::Dir | St::Absent) {
            // a real dir is fine whatever it was: only the protected file is guarded
            let nd = fsx::open_dir_fixing(fd, name)?;
            fds.push(nd);
            continue;
        }
        if !cur.same(&want) {
            let a = if cur != St::Absent { Some(aside(fd, name)?) } else { None };
            match &want {
                St::Link { text: Some(t) } => fsx::symlink_at(fd, t, name)?,
                St::Dir => fsx::mkdir_at(fd, name, 0o755)?,
                St::File { data: Some(d), .. } => write_at(fd, name, d)?,
                _ => {}
            }
            let kept = match &a {
                Some(a) if !last && cur == St::Dir => keep_dir(fd, name, a),
                _ => None,
            };
            if let Some(k) = kept {
                notes.push(k);
            } else if let Some(a) = a {
                notes.push(if last { keep_rejected(fd, name, &a) } else { format!("{} was restored", name.to_string_lossy()) });
                asides.push((fi, a));
            } else {
                notes.push(if last { "the sandbox's change was reverted".into() } else { format!("{} was restored", name.to_string_lossy()) });
            }
        }
        if want != St::Dir || last {
            break;
        }
        let nd = fsx::open_dir_fixing(fd, name)?;
        fds.push(nd);
    }
    // the path is restored: deleting what was moved aside is best effort
    for (fi, a) in asides {
        if let Err(e) = fsx::rm_at(fds[fi].as_fd(), &a) {
            notes.push(format!("could not delete {}: {e}", a.to_string_lossy()));
        }
    }
    Ok(if notes.is_empty() { None } else { Some(notes.join("; ")) })
}

pub fn last_run_diff(record: &Path, current: Option<&[u8]>) -> String {
    let old = std::fs::read(record).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
    let new = String::from_utf8_lossy(current.unwrap_or(b"")).into_owned();
    if old == new {
        return String::new();
    }
    similar::TextDiff::from_lines(&old, &new).unified_diff().header("last run", "now").to_string()
}

pub fn remember(record: &Path, current: Option<&[u8]>) -> io::Result<()> {
    if let Some(p) = record.parent() {
        std::fs::create_dir_all(p)?;
    }
    std::fs::write(record, current.unwrap_or(b""))
}

/// What host git reads config from or runs, inside the git dir `git` (relative).
fn git_files(git: &str) -> Vec<String> {
    let mut v: Vec<String> = ["config", "config.worktree", "commondir"].iter().map(|f| format!("{git}/{f}")).collect();
    v.extend(GIT_HOOKS.iter().map(|h| format!("{git}/hooks/{h}")));
    v
}

/// Paths below root's top level to guard: every agentbox.nix and .envrc (a session started in that dir
/// is configured by it), every nested repo's .git file (a submodule's pointer to its git dir) and, in a
/// nested .git dir, what host git reads config from or runs: `git status` in the project runs it for a
/// gitlink the index names, an editor for a repo it finds in a subdir.
/// shortcut: walks the whole tree (node_modules too) at start and end; prune or cache if big trees make starts slow.
pub fn nested_paths(root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    walk(root, Path::new(""), &mut out);
    out.sort();
    out
}

fn walk(root: &Path, rel: &Path, out: &mut Vec<String>) {
    let Ok(rd) = std::fs::read_dir(root.join(rel)) else { return };
    let mut dirs = Vec::new();
    for e in rd.flatten() {
        let name = e.file_name();
        let real_dir = e.file_type().map(|t| t.is_dir()).unwrap_or(false);
        let dir_like = real_dir || std::fs::metadata(e.path()).map(|m| m.is_dir()).unwrap_or(false); // os.walk follows for the split
        let r = rel.join(&name);
        let rs = r.to_string_lossy().to_string();
        if name == ".git" && dir_like {
            if !rel.as_os_str().is_empty() {
                out.extend(git_files(&rs));
            }
            continue; // objects: nothing in there configures a run
        }
        if !rel.as_os_str().is_empty() && !dir_like && ["agentbox.nix", ".envrc", ".git"].iter().any(|f| name == *f) {
            out.push(rs);
            continue;
        }
        if real_dir {
            dirs.push(r);
        }
    }
    for d in dirs {
        walk(root, &d, out);
    }
}

pub type StartState = BTreeMap<String, Vec<St>>;

/// before, plus an absent start state for each guarded path the sandbox created, so the restore rejects it.
/// A new path inside or above a guarded one (.git turned from a dir into a file or back) is left out:
/// restoring the old one puts back what it needs.
pub fn with_new_paths(root: &Path, before: &StartState) -> StartState {
    let mut out = before.clone();
    for rel in nested_paths(root) {
        if before.contains_key(&rel) || own_worktree(root, &rel) {
            continue;
        }
        if before.keys().any(|k| k.starts_with(&format!("{rel}/")) || rel.starts_with(&format!("{k}/"))) {
            continue;
        }
        let n = Path::new(&rel).iter().count();
        let mut v = vec![St::Dir; n - 1];
        v.push(St::Absent);
        out.insert(rel, v);
    }
    out
}

/// A worktree of this repo made in the project (`git worktree add`, `claude -w`): host git made it,
/// since the sandbox cannot write .git/worktrees/ (bwrap, seatbelt). Without its .git file, git in it
/// would silently work on the main checkout.
/// shortcut: a microvm guest can fake one; mount .git/worktrees read-only once microvm gets a ro share.
fn own_worktree(root: &Path, rel: &str) -> bool {
    if Path::new(rel).file_name() != Some(OsStr::new(".git")) {
        return false;
    }
    match crate::worktree::linked(&root.join(rel)) {
        Some(wt) => wt.common == crate::config::resolve_path(&root.join(".git")),
        None => false,
    }
}

/// before without the protected git paths bwrap and seatbelt kept the sandbox from changing (.git a
/// real dir, which they keep from being renamed; the file plain at start, or in a real hooks/, which is
/// read-only): restoring them could only revert what host git wrote meanwhile (`git worktree add`).
/// Unless a microvm session (its guest is root) ran among them: then all of before. The writable
/// ones (.git/config) are always restored.
pub fn to_restore(key: &Path, before: &StartState) -> StartState {
    if key.join("guard.guest-root").exists() {
        return before.clone();
    }
    let locked = |rel: &str, b: &[St]| {
        if !rel.starts_with(".git/") || b.first() != Some(&St::Dir) || WRITABLE_RESTORED.contains(&rel) {
            return false;
        }
        (b.len() == 2 && matches!(b[1], St::File { .. })) || (rel.starts_with(".git/hooks/") && b.get(1) == Some(&St::Dir))
    };
    before.iter().filter(|(r, b)| !locked(r, b)).map(|(r, b)| (r.clone(), b.clone())).collect()
}

fn lock_file(p: &Path) -> io::Result<File> {
    OpenOptions::new().append(true).create(true).open(p)
}

/// Sessions on one project run side by side and share one start state, in their (host-only) state dir:
/// the first one in takes it, the last one out restores it. A session that joins never trusts what a
/// running sandbox may already have changed. guard.lock orders entering and leaving; active.lock is
/// held shared by every running session.
fn locked(key: &Path) -> io::Result<File> {
    let f = lock_file(&key.join("guard.lock"))?;
    fsx::flock(&f, FlockOperation::LockExclusive)?;
    Ok(f)
}

pub fn read_state(key: &Path) -> io::Result<Option<StartState>> {
    let p = key.join("guard.state");
    let text = match std::fs::read(&p) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    serde_json::from_slice(&text).map(Some).map_err(|_| {
        // shortcut: a start state an older (Python) agentbox left when it died is not read; check by hand.
        io::Error::other(format!(
            "{} is from an older agentbox or damaged: check the protected files of this project by hand, then delete it",
            p.display()
        ))
    })
}

/// (active lock to keep open, start state). take() snapshots the start state; only the first session calls it.
/// guest_root: this session's sandbox can change what the others' cannot (to_restore).
pub fn enter(key: &Path, take: impl FnOnce() -> StartState, guest_root: bool) -> io::Result<(File, StartState)> {
    std::fs::create_dir_all(key)?;
    let _g = locked(key)?;
    if guest_root {
        std::fs::write(key.join("guard.guest-root"), b"")?;
    }
    let active = lock_file(&key.join("active.lock"))?;
    if fsx::flock(&active, FlockOperation::NonBlockingLockExclusive).is_err() {
        // sessions run: join their start state
        fsx::flock(&active, FlockOperation::LockShared)?; // nobody holds it exclusive outside guard.lock
        let st = read_state(key)?.ok_or_else(|| io::Error::other("running sessions left no start state"))?;
        return Ok((active, st));
    }
    let before = take();
    let tmp = key.join(format!(".guard.state.{}", std::process::id()));
    std::fs::write(&tmp, serde_json::to_vec(&before)?)?;
    std::fs::rename(&tmp, key.join("guard.state"))?; // never half written, even if this process dies here
    fsx::flock(&active, FlockOperation::LockShared)?;
    Ok((active, before))
}

/// Leave; the last session out runs `restore` (still under guard.lock, so none joins meanwhile).
pub fn leave(key: &Path, active: File, restore: impl FnOnce()) {
    let Ok(_g) = locked(key) else { return };
    if fsx::flock(&active, FlockOperation::NonBlockingLockExclusive).is_err() {
        return;
    }
    restore();
    let _ = std::fs::remove_file(key.join("guard.state"));
    let _ = std::fs::remove_file(key.join("guard.guest-root"));
}

/// Restore for a session that died (its start state is left, nobody runs): what its sandbox changed.
pub fn recover(key: &Path, project: &Path, marker: &Path) -> io::Result<()> {
    if !key.join("guard.state").exists() {
        return Ok(());
    }
    let _g = locked(key)?;
    let active = lock_file(&key.join("active.lock"))?;
    if fsx::flock(&active, FlockOperation::NonBlockingLockExclusive).is_err() {
        return Ok(()); // sessions run: the last one out restores
    }
    let Some(st) = read_state(key)? else { return Ok(()) };
    eprintln!("agentbox: an earlier session on {} ended without its check; checking now", project.display());
    restore_all(project, &with_new_paths(project, &st), marker);
    std::fs::remove_file(key.join("guard.state"))?;
    let _ = std::fs::remove_file(key.join("guard.guest-root"));
    Ok(())
}

fn start_state(key: &Path) -> Result<Option<StartState>, ()> {
    if !key.join("guard.state").exists() {
        return Ok(None);
    }
    let _g = locked(key).map_err(|_| ())?; // never half written
    read_state(key).map_err(|_| ())
}

/// The project of a session (running, or dead before its restore) whose sandbox may have written
/// agentbox.nix f: f is not what that session started from. Else None. key_of(dir) is its state dir.
pub fn untrusted(f: &Path, data: &[u8], key_of: impl Fn(&Path) -> PathBuf) -> Option<PathBuf> {
    for project in f.parent()?.ancestors() {
        let before = match start_state(&key_of(project)) {
            Ok(None) => continue,
            Ok(Some(b)) => b,
            Err(()) => return Some(project.to_path_buf()),
        };
        let rel = f.strip_prefix(project).ok()?.to_string_lossy().to_string();
        let ok = match before.get(&rel) {
            Some(want) if !want.is_empty() => {
                want[..want.len() - 1].iter().all(|c| *c == St::Dir)
                    && matches!(want.last(), Some(St::File { data: Some(d), .. }) if d == data)
            }
            _ => false,
        };
        if !ok {
            return Some(project.to_path_buf());
        }
    }
    None
}

/// Restore every path of before, report each change; a path that fails is listed in marker.
pub fn restore_all(project: &Path, before: &StartState, marker: &Path) {
    restore_all_with(project, before, marker, &restore_if_changed)
}

pub fn restore_all_with(
    project: &Path,
    before: &StartState,
    marker: &Path,
    restore: &dyn Fn(&Path, &str, &[St]) -> io::Result<Option<String>>,
) {
    let mut failed = Vec::new();
    for (rel, b) in before {
        match restore(project, rel, b) {
            Err(e) => {
                eprintln!("agentbox: ERROR could not restore {rel}: {e}");
                failed.push(format!("{rel}: {e}"));
            }
            Ok(Some(note)) => eprintln!(
                "agentbox: the sandbox changed {rel}; restored it; {note}. An edit you made on the host during the \
                 session is reverted too (it is in the .rejected copy, if one was kept)"
            ),
            Ok(None) => {}
        }
    }
    if !failed.is_empty() {
        let _ = std::fs::write(marker, failed.join("\n") + "\n");
        eprintln!("agentbox: NOT restored, check these files, then delete {}:\n{}", marker.display(), failed.join("\n"));
    }
}

/// What a guarded session needs: the project, its host-only state dir and where the restore marker goes.
pub struct Guarded {
    pub project: PathBuf,
    pub key: PathBuf,
    /// the agentbox.nix the session was built from (maybe an ancestor's)
    pub project_file: Option<PathBuf>,
    /// a microvm guest runs as root and can change what bwrap and seatbelt keep read-only
    pub guest_root: bool,
    /// further repos to guard the same way (git repos in rw mounts)
    pub extra_roots: Vec<PathBuf>,
}

impl Guarded {
    pub fn marker(&self) -> PathBuf {
        self.key.join("restore-failed")
    }
}

fn take_all(root: &Path) -> StartState {
    protected_paths()
        .into_iter()
        .chain(nested_paths(root))
        .map(|rel| {
            let s = snapshot_state(root, &rel);
            (rel, s)
        })
        .collect()
}

/// A root's start state, keyed by root (the project is "", a mount its absolute path) so one guard
/// state holds the project and its rw mounts.
fn take_roots(g: &Guarded) -> StartState {
    let mut all = take_all(&g.project);
    for r in &g.extra_roots {
        for (rel, s) in take_all(r) {
            all.insert(format!("{}\0{rel}", r.display()), s);
        }
    }
    all
}

fn split_roots(g: &Guarded, st: &StartState) -> Vec<(PathBuf, StartState)> {
    let mut by: BTreeMap<PathBuf, StartState> = BTreeMap::new();
    by.insert(g.project.clone(), StartState::new());
    for (k, v) in st {
        match k.split_once('\0') {
            Some((root, rel)) => by.entry(PathBuf::from(root)).or_default().insert(rel.into(), v.clone()),
            None => by.get_mut(&g.project).unwrap().insert(k.clone(), v.clone()),
        };
    }
    by.into_iter().collect()
}

#[derive(Serialize, Deserialize)]
struct Fingerprints {
    version: u32,
    paths: BTreeMap<String, String>,
}

/// Run a session with its project guarded: snapshot on the way in (first session), restore on the
/// way out (last session), also when `run` fails or panics.
pub fn run_guarded<T>(g: &Guarded, run: impl FnOnce() -> T) -> std::io::Result<T> {
    let record = g.key.join("agentbox.nix.last");
    let nix = g.project_file.clone().unwrap_or_else(|| g.project.join("agentbox.nix"));
    let now = snapshot(&nix);
    let diff = last_run_diff(&record, now.as_deref());
    if !diff.is_empty() {
        eprintln!("agentbox: agentbox.nix changed since the last run:\n{diff}");
    }
    remember(&record, now.as_deref())?;
    let (active, before) = enter(&g.key, || take_roots(g), g.guest_root)?;
    struct Leave<'a> {
        g: &'a Guarded,
        active: Option<File>,
        before: StartState,
    }
    impl Drop for Leave<'_> {
        fn drop(&mut self) {
            let g = self.g;
            let before = std::mem::take(&mut self.before);
            leave(&g.key, self.active.take().unwrap(), || {
                // the sessions still running would see the files change under them
                for (root, st) in split_roots(g, &to_restore(&g.key, &before)) {
                    restore_all(&root, &with_new_paths(&root, &st), &g.marker());
                }
                let fp = Fingerprints { version: 2, paths: fingerprints(&g.project) };
                if let Err(e) = std::fs::write(g.key.join("protected.state"), serde_json::to_vec(&fp).unwrap()) {
                    eprintln!("agentbox: could not record the protected files' state: {e}");
                }
            });
        }
    }
    let l = Leave { g, active: Some(active), before };
    warn_protected(g, &l.before);
    let r = run();
    drop(l);
    Ok(r)
}

fn warn_protected(g: &Guarded, before: &StartState) {
    if let Ok(text) = std::fs::read(g.key.join("protected.state")) {
        // a process the last session left behind (or you) may have changed them since;
        // an older agentbox's record (another format) is not compared
        if let Ok(old) = serde_json::from_slice::<Fingerprints>(&text) {
            for (rel, fp) in fingerprints(&g.project) {
                if old.paths.get(&rel).is_some_and(|o| *o != fp) {
                    eprintln!("agentbox: {rel} changed since the last session ended (by you or a process left from it)");
                }
            }
        }
    }
    for (rel, b) in before {
        if rel.contains('\0') {
            continue;
        }
        if b.iter().any(|c| matches!(c, St::Link { .. })) {
            eprintln!("agentbox: {rel} is a symlink; only the link is guarded");
        } else if b.last() == Some(&St::Other) {
            eprintln!("agentbox: {rel} is not a regular file or unreadable; not guarded");
        }
    }
}

pub fn path_bytes(p: &Path) -> &[u8] {
    p.as_os_str().as_bytes()
}

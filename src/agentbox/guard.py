"""Keep the sandbox from changing files that configure the next run (agentbox.nix, agent config).

The sandbox controls the project dir while it runs, so after it exits any of these paths, their
`.rejected` copies or a parent dir may be a symlink into the host, a non-empty dir or read-only.
Nothing here follows a symlink, and the restore never depends on clearing what the sandbox left:
it renames that aside first.
"""
import ast
import contextlib
import difflib
import fcntl
import hashlib
import itertools
import os
import secrets
import stat
import sys
from pathlib import Path

# Hooks host git runs; a hook is also run when core.hooksPath is unset, so all of them.
GIT_HOOKS = ("applypatch-msg", "pre-applypatch", "post-applypatch", "pre-commit", "pre-merge-commit",
             "prepare-commit-msg", "commit-msg", "post-commit", "pre-rebase", "post-checkout", "post-merge",
             "pre-push", "pre-receive", "update", "proc-receive", "post-receive", "post-update",
             "reference-transaction", "push-to-checkout", "pre-auto-gc", "post-rewrite", "sendemail-validate",
             "fsmonitor-watchman", "p4-changelist", "p4-prepare-changelist", "p4-post-changelist", "p4-pre-submit",
             "post-index-change")
# Host git reads .git/config (core.fsmonitor, core.hooksPath, filters run commands) and runs the hooks;
# .git/commondir would point it at another dir's config and hooks.
PROTECTED_PATHS = ("agentbox.nix", ".claude/settings.json", ".claude/settings.local.json", ".mcp.json",
                   ".github/mcp.json", "opencode.json", ".pi/mcp.json", ".git/config", ".git/config.worktree", ".git/commondir",
                   *(f".git/hooks/{h}" for h in GIT_HOOKS))


def linked_component(root: Path, rel: str) -> Path | None:
    """The first component of root/rel (outermost first) that is a symlink."""
    p = root
    for part in Path(rel).parts:
        p = p / part
        if p.is_symlink():
            return p
    return None


def plain_file(root: Path, rel: str) -> bool:
    """An existing regular file with no symlink in its path: safe to ro-bind or deny by literal path."""
    return (root / rel).is_file() and linked_component(root, rel) is None


def protected_parents(root: Path) -> list[Path]:
    """The dirs below root holding a protected file that is mounted read-only (bwrap) or denied (seatbelt):
    the sandbox must not rename one away and put a dir with its own file in its place. .git is the
    backends' own case (it stays a mount point even with no protected file in it)."""
    return sorted({a for rel in PROTECTED_PATHS if plain_file(root, rel)
                   for a in (root / rel).parents if a.is_relative_to(root) and a not in (root, root / ".git")})


CAP = 1 << 20  # keep at most this many bytes of a file; a bigger one is only hashed


def _state(path, dir_fd: int | None = None) -> tuple:
    """State of path (or of a name inside dir_fd) without following symlinks: ("absent",), ("dir",),
    ("link", text), ("file", sha256, bytes or None when over CAP) or ("other",) (unreadable, fifo...)."""
    try:
        st = os.lstat(path, dir_fd=dir_fd)
        if stat.S_ISDIR(st.st_mode):
            return ("dir",)
        if stat.S_ISLNK(st.st_mode):
            return ("link", os.readlink(path, dir_fd=dir_fd).encode())
        if not stat.S_ISREG(st.st_mode):
            return ("other",)
        if st.st_size > CAP:  # never equal to a start state (those fit CAP): no need to read it all
            return ("file", f"large-{st.st_size}", None)
        h, buf, n = hashlib.sha256(), [], 0
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dir_fd), "rb") as f:
            while chunk := f.read(1 << 16):
                h.update(chunk)
                n += len(chunk)
                if n <= CAP:
                    buf.append(chunk)
        return ("file", h.hexdigest(), b"".join(buf) if n <= CAP else None)
    except (FileNotFoundError, NotADirectoryError):
        return ("absent",)
    except OSError:
        return ("other",)


def snapshot(path: Path) -> bytes | None:
    """The trusted content; a symlink (or anything unreadable) counts as not trusted: None."""
    st = _state(path)
    return st[2] if st[0] == "file" else None


def snapshot_state(root: Path, rel: str) -> list[tuple]:
    """The start state of every component of root/rel, from the root down, as lstat sees it:
    ("dir",), ("link", text), ("file", bytes), ("absent",) or ("other",) (unreadable, fifo...).
    It stops at the first component that is not a dir."""
    out, p = [], root
    for part in Path(rel).parts:
        p = p / part
        st = _state(p)
        if st[0] == "file" and st[2] is None:
            st = ("other",)  # too big to restore: left alone
        out.append(st)
        if st[0] != "dir":
            break
    return out


def fingerprints(root: Path) -> dict[str, str]:
    """A hash of each protected path's state; a path that cannot be inspected is "unknown"."""
    out = {}
    for rel in PROTECTED_PATHS:
        try:
            out[rel] = hashlib.sha256(repr(snapshot_state(root, rel)).encode()).hexdigest()
        except Exception:
            out[rel] = "unknown"
    return out


def _writable(fd: int) -> None:
    os.fchmod(fd, os.fstat(fd).st_mode | 0o700)  # the sandbox may have made the dir read-only


def _aside(fd: int, name: str) -> str:
    """Rename what is at name to a unique sibling: works for non-empty dirs and never follows."""
    _writable(fd)
    a = f".{name}.agentbox-aside-{secrets.token_hex(8)}"
    os.rename(name, a, src_dir_fd=fd, dst_dir_fd=fd)
    return a


def _write_at(fd: int, name: str, data: bytes) -> None:
    """Exclusive temp file + rename inside the dir fd; the rename replaces a symlink at name, never follows it."""
    _writable(fd)
    tmp = f".agentbox-{secrets.token_hex(8)}"
    f = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644, dir_fd=fd)
    with os.fdopen(f, "wb") as fh:
        fh.write(data)
    os.rename(tmp, name, src_dir_fd=fd, dst_dir_fd=fd)


def _open_dir(fd: int, name: str) -> int:
    """Open a real dir below fd; one the sandbox made inaccessible gets a fixed 0o700 first (we own it)."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        return os.open(name, flags, dir_fd=fd)
    except PermissionError:
        st = os.lstat(name, dir_fd=fd)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
            raise
        if os.chmod in os.supports_follow_symlinks:
            os.chmod(name, 0o700, dir_fd=fd, follow_symlinks=False)
        else:  # Linux has no lchmod: chmod, then give up if it was not the dir we looked at
            os.chmod(name, 0o700, dir_fd=fd)
            again = os.lstat(name, dir_fd=fd)
            if (again.st_ino, again.st_dev) != (st.st_ino, st.st_dev) or not stat.S_ISDIR(again.st_mode):
                raise PermissionError(f"{name} changed while it was made accessible")
        return os.open(name, flags, dir_fd=fd)


def _rm_at(fd: int, name: str) -> None:
    if not stat.S_ISDIR(os.lstat(name, dir_fd=fd).st_mode):
        return os.unlink(name, dir_fd=fd)
    d = _open_dir(fd, name)
    try:
        os.fchmod(d, 0o700)
        for e in os.listdir(d):
            _rm_at(d, e)
    finally:
        os.close(d)
    os.rmdir(name, dir_fd=fd)


def _keep_rejected(fd: int, name: str, aside: str) -> str:
    """Best effort: the sandbox's version of a file as <name>.rejected. Returns what to tell the user."""
    cur = _state(aside, fd)
    if cur[0] not in ("file", "link"):
        return "the sandbox's version was discarded (it was not a regular file)"
    if cur[0] == "file" and cur[2] is None:
        return "the sandbox's version was discarded (over 1 MiB)"
    rej = name + ".rejected"
    if _state(rej, fd)[0] == "dir":
        rej = next(r for r in (f"{name}.rejected.{i}" for i in itertools.count(1)) if _state(r, fd) == ("absent",))
    try:
        _write_at(fd, rej, cur[-1] if cur[0] == "file" else cur[1])
    except OSError as e:
        return f"the sandbox's version was discarded (could not write {rej}: {e})"
    return f"the sandbox's version is in {rej}"


def _keep_dir(fd: int, name: str, aside: str) -> str | None:
    """A dir the sandbox put where a committed link was: keep it as <name>.rejected[.n]."""
    rej = next(r for r in itertools.chain([f"{name}.rejected"], (f"{name}.rejected.{i}" for i in itertools.count(1)))
               if _state(r, fd) == ("absent",))
    try:
        os.rename(aside, rej, src_dir_fd=fd, dst_dir_fd=fd)
    except OSError:
        return None
    return f"{name} was restored; the sandbox's dir is kept as {rej}"


def restore_if_changed(root: Path, rel: str, before: list[tuple]) -> bool | str:
    """Walk root/rel with dir fds and put every component whose state differs from `before` back in its
    start state (a committed symlink is just a state: only the link is restored, nothing is written
    through it). What the sandbox left is renamed aside first, so the restore never depends on clearing
    it; keeping the final file as .rejected and deleting the leftovers is best effort.
    False when nothing differs, else a note on what became of the sandbox's version."""
    parts, notes, asides, fds = Path(rel).parts, [], [], []
    try:
        fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
        fds.append(fd)
        for i, name in enumerate(parts):
            final = i == len(parts) - 1
            want = before[i] if i < len(before) else ("absent",)  # below an absent dir everything was absent
            if want[0] == "other":
                break  # unreadable at start: left alone
            cur = _state(name, fd)
            if not final and cur == ("dir",) and want[0] in ("dir", "absent"):
                fd = _open_dir(fd, name)  # a real dir is fine whatever it was: only the protected file is guarded
                fds.append(fd)
                continue
            if cur[:2] != want[:2]:
                aside = _aside(fd, name) if cur[0] != "absent" else None
                if want[0] == "link":
                    os.symlink(want[1], name, dir_fd=fd)
                elif want[0] == "dir":
                    os.mkdir(name, 0o755, dir_fd=fd)
                elif want[0] == "file":
                    _write_at(fd, name, want[2])
                kept = _keep_dir(fd, name, aside) if aside and not final and cur == ("dir",) else None
                if kept:
                    notes.append(kept)
                elif aside:
                    asides.append((fd, aside))
                    notes.append(_keep_rejected(fd, name, aside) if final else f"{name} was restored")
                else:
                    notes.append("the sandbox's change was reverted" if final else f"{name} was restored")
            if want[0] != "dir" or final:
                break
            fd = _open_dir(fd, name)
            fds.append(fd)
        # the path is restored: deleting what was moved aside is best effort
        for d, a in asides:
            try:
                _rm_at(d, a)
            except OSError as e:
                notes.append(f"could not delete {a}: {e}")
    finally:
        for f in fds:
            os.close(f)
    return "; ".join(notes) or False


def last_run_diff(record: Path, current: bytes | None) -> str:
    old = record.read_bytes().decode(errors="replace") if record.exists() else ""
    new = (current or b"").decode(errors="replace")
    return "".join(difflib.unified_diff(old.splitlines(True), new.splitlines(True), "last run", "now"))


def remember(record: Path, current: bytes | None) -> None:
    record.parent.mkdir(parents=True, exist_ok=True)
    record.write_bytes(current or b"")


def _git_files(git: str) -> list[str]:
    """What host git reads config from or runs, inside the git dir `git` (relative)."""
    return [f"{git}/{f}" for f in ("config", "config.worktree", "commondir", *(f"hooks/{h}" for h in GIT_HOOKS))]


def nested_paths(root: Path) -> list[str]:
    """Paths below root's top level to guard: every agentbox.nix (a session started in that dir is configured
    by it), every nested repo's .git file (a submodule's pointer to its git dir) and, in a nested .git dir,
    what host git reads config from or runs: `git status` in the project runs it for a gitlink the index
    names, an editor for a repo it finds in a subdir.
    shortcut: walks the whole tree (node_modules too) at start and end; prune or cache if big trees make starts slow."""
    out = []
    for d, dirs, files in os.walk(root):
        rel = Path(d).relative_to(root)
        if ".git" in dirs:
            dirs.remove(".git")  # objects: nothing in there configures a run
            if rel != Path("."):
                out += _git_files(str(rel / ".git"))
        if rel == Path("."):
            continue
        out += [str(rel / f) for f in ("agentbox.nix", ".git") if f in files]
    return sorted(out)


def with_new_paths(root: Path, before: dict) -> dict:
    """before, plus an absent start state for each guarded path the sandbox created, so the restore rejects it.
    A new path inside or above a guarded one (.git turned from a dir into a file or back) is left out:
    restoring the old one puts back what it needs."""
    new = {rel: [("dir",)] * (len(Path(rel).parts) - 1) + [("absent",)]
           for rel in nested_paths(root) if rel not in before and not _own_worktree(root, rel)
           and not any(k.startswith(rel + "/") or rel.startswith(k + "/") for k in before)}
    return {**before, **new}


def _own_worktree(root: Path, rel: str) -> bool:
    """A worktree of this repo made in the project (`git worktree add`, `claude -w`): host git made it,
    since the sandbox cannot write .git/worktrees/ (bwrap, seatbelt). Without its .git file, git in it
    would silently work on the main checkout.
    shortcut: a microvm guest can fake one; mount .git/worktrees read-only once microvm gets a ro share."""
    from .worktree import linked
    wt = Path(rel).name == ".git" and linked(root / rel)
    return bool(wt) and wt.common == Path(os.path.realpath(root / ".git"))


def to_restore(key: Path, before: dict) -> dict:
    """before without the protected git paths bwrap and seatbelt kept the sandbox from changing (.git a
    real dir, which they keep from being renamed; the file plain at start, or in a real hooks/, which is
    read-only): restoring them could only revert what host git wrote meanwhile (`git remote add`,
    `git worktree add`). Unless a microvm session (its guest is root) ran among them: then all of before."""
    if (key / "guard.guest-root").exists():
        return before
    def locked(rel, b):
        if not rel.startswith(".git/") or b[:1] != [("dir",)]:
            return False
        return (len(b) == 2 and b[1][0] == "file") or (rel.startswith(".git/hooks/") and b[1:2] == [("dir",)])
    return {rel: b for rel, b in before.items() if not locked(rel, b)}


# Sessions on one project run side by side and share one start state, in their (host-only) state dir:
# the first one in takes it, the last one out restores it. A session that joins never trusts what a
# running sandbox may already have changed. guard.lock orders entering and leaving; active.lock is
# held shared by every running session.
@contextlib.contextmanager
def _locked(key: Path):
    with open(key / "guard.lock", "a") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        yield


def enter(key: Path, take, guest_root: bool = False) -> tuple:
    """(active lock to keep open, start state). take() snapshots the start state; only the first session calls it.
    guest_root: this session's sandbox can change what the others' cannot (to_restore)."""
    key.mkdir(parents=True, exist_ok=True)
    state = key / "guard.state"
    with _locked(key):
        if guest_root:
            (key / "guard.guest-root").touch()
        active = open(key / "active.lock", "a")
        try:
            fcntl.flock(active, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:  # sessions run: join their start state
            fcntl.flock(active, fcntl.LOCK_SH)  # nobody holds it exclusive outside guard.lock
            return active, ast.literal_eval(state.read_text())
        before = take()
        tmp = key / f".guard.state.{os.getpid()}"
        tmp.write_text(repr(before))
        os.replace(tmp, state)  # never half written, even if this process dies here
        fcntl.flock(active, fcntl.LOCK_SH)
        return active, before


@contextlib.contextmanager
def leaving(key: Path, active):
    """Yields True for the last session out, which restores (still under guard.lock, so none joins meanwhile)."""
    try:
        with _locked(key):
            try:
                fcntl.flock(active, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                yield False
                return
            yield True
            (key / "guard.state").unlink(missing_ok=True)
            (key / "guard.guest-root").unlink(missing_ok=True)
    finally:
        active.close()


def recover(key: Path, project: Path, marker: Path) -> None:
    """Restore for a session that died (its start state is left, nobody runs): what its sandbox changed."""
    if not (key / "guard.state").exists():
        return
    with _locked(key), open(key / "active.lock", "a") as active:
        try:
            fcntl.flock(active, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return  # sessions run: the last one out restores
        print(f"agentbox: an earlier session on {project} ended without its check; checking now", file=sys.stderr)
        restore_all(project, with_new_paths(project, ast.literal_eval((key / "guard.state").read_text())), marker)
        (key / "guard.state").unlink()
        (key / "guard.guest-root").unlink(missing_ok=True)


def _start_state(key: Path) -> dict | None:
    if not (key / "guard.state").exists():
        return None
    with _locked(key):  # never half written
        try:
            return ast.literal_eval((key / "guard.state").read_text())
        except FileNotFoundError:
            return None


def untrusted(f: Path, data: bytes, key_of) -> Path | None:
    """The project of a session (running, or dead before its restore) whose sandbox may have written
    agentbox.nix f: f is not what that session started from. Else None. key_of(dir) is its state dir."""
    for project in (f.parent, *f.parent.parents):
        before = _start_state(key_of(project))
        if before is None:
            continue
        want = before.get(str(f.relative_to(project)))
        if not (want and all(c == ("dir",) for c in want[:-1]) and want[-1][0] == "file" and want[-1][2] == data):
            return project
    return None


def restore_all(project: Path, before: dict, marker: Path) -> None:
    """Restore every path of before, report each change; a path that fails is listed in marker."""
    failed = []
    for rel, b in before.items():
        try:
            note = restore_if_changed(project, rel, b)
        except Exception as e:  # keep restoring the other paths
            failed.append(f"{rel}: {e}")
            print(f"agentbox: ERROR could not restore {rel}: {e}", file=sys.stderr)
            continue
        if note:
            print(f"agentbox: the sandbox changed {rel}; restored it; {note}. An edit you made on the "
                  "host during the session is reverted too (it is in the .rejected copy, if one was kept)",
                  file=sys.stderr)
    if failed:
        marker.write_text("\n".join(failed) + "\n")
        print(f"agentbox: NOT restored, check these files, then delete {marker}:\n" + "\n".join(failed),
              file=sys.stderr)

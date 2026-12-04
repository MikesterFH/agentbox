"""Keep the sandbox from changing files that configure the next run (agentbox.nix, agent config).

The sandbox controls the project dir while it runs, so after it exits any of these paths, their
`.rejected` copies or a parent dir may be a symlink into the host, a non-empty dir or read-only.
Nothing here follows a symlink, and the restore never depends on clearing what the sandbox left:
it renames that aside first.
"""
import difflib
import hashlib
import itertools
import os
import secrets
import stat
from pathlib import Path

PROTECTED_PATHS = ("agentbox.nix", ".claude/settings.json", ".claude/settings.local.json", ".mcp.json",
                   ".github/mcp.json", "opencode.json", ".pi/mcp.json")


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

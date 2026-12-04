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


def _read(path: Path) -> tuple[str, bytes | None]:
    """(kind, data) without following: kind is absent, dir, file, link (data: link text) or other."""
    try:
        st = os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return "absent", None
    if stat.S_ISDIR(st.st_mode):
        return "dir", None
    if stat.S_ISLNK(st.st_mode):
        return "link", os.readlink(path).encode()
    if not stat.S_ISREG(st.st_mode):
        return "other", None
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return "other", None
    with os.fdopen(fd, "rb") as f:
        return "file", f.read()


def snapshot(path: Path) -> bytes | None:
    """The trusted content; a symlink (or anything unreadable) counts as not trusted: None."""
    kind, data = _read(path)
    return data if kind == "file" else None


def snapshot_state(root: Path, rel: str) -> list[tuple]:
    """The start state of every component of root/rel, from the root down, as lstat sees it:
    ("dir",), ("link", text), ("file", bytes), ("absent",) or ("other",) (unreadable, fifo...).
    It stops at the first component that is not a dir."""
    out, p = [], root
    for part in Path(rel).parts:
        p = p / part
        kind, data = _read(p)
        out.append((kind,) if data is None else (kind, data))
        if kind != "dir":
            break
    return out


def fingerprints(root: Path) -> dict[str, str]:
    return {rel: hashlib.sha256(repr(snapshot_state(root, rel)).encode()).hexdigest() for rel in PROTECTED_PATHS}


def _writable(fd: int) -> None:
    os.fchmod(fd, os.fstat(fd).st_mode | 0o700)  # the sandbox may have made the dir read-only


_n = itertools.count()


def _aside(fd: int, name: str) -> str:
    """Rename what is at name to a unique sibling: works for non-empty dirs and never follows."""
    _writable(fd)
    a = f".{name}.agentbox-aside-{os.getpid()}-{next(_n)}"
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


def _rm_at(fd: int, name: str) -> None:
    if not stat.S_ISDIR(os.lstat(name, dir_fd=fd).st_mode):
        return os.unlink(name, dir_fd=fd)
    d = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
    try:
        os.fchmod(d, 0o700)
        for e in os.listdir(d):
            _rm_at(d, e)
    finally:
        os.close(d)
    os.rmdir(name, dir_fd=fd)


def _kind_at(fd: int, name: str) -> tuple:
    """Current state of name in the dir fd, same shape as the snapshot."""
    try:
        st = os.lstat(name, dir_fd=fd)
    except (FileNotFoundError, NotADirectoryError):
        return ("absent",)
    if stat.S_ISDIR(st.st_mode):
        return ("dir",)
    if stat.S_ISLNK(st.st_mode):
        return ("link", os.readlink(name, dir_fd=fd).encode())
    if not stat.S_ISREG(st.st_mode):
        return ("other",)
    try:
        f = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd)
    except OSError:
        return ("other",)
    with os.fdopen(f, "rb") as fh:
        return ("file", fh.read())


def _keep_rejected(fd: int, name: str, aside: str) -> str:
    """Best effort: the sandbox's version of a file as <name>.rejected. Returns what to tell the user."""
    cur = _kind_at(fd, aside)
    if cur[0] not in ("file", "link"):
        return "the sandbox's version was discarded (it was not a regular file)"
    rej = name + ".rejected"
    if _kind_at(fd, rej)[0] == "dir":
        rej = next(r for r in (f"{name}.rejected.{i}" for i in itertools.count(1)) if _kind_at(fd, r) == ("absent",))
    try:
        _write_at(fd, rej, cur[1])
    except OSError as e:
        return f"the sandbox's version was discarded (could not write {rej}: {e})"
    return f"the sandbox's version is in {rej}"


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
        for i, want in enumerate(before):
            name, final = parts[i], i == len(parts) - 1
            cur = _kind_at(fd, name)
            if want[0] == "other":
                break  # unreadable at start: left alone
            if cur != want:
                aside = _aside(fd, name) if cur[0] != "absent" else None
                if want[0] == "link":
                    os.symlink(want[1], name, dir_fd=fd)
                elif want[0] == "dir":
                    os.mkdir(name, 0o755, dir_fd=fd)
                elif want[0] == "file":
                    _write_at(fd, name, want[1])
                if aside:
                    asides.append((fd, aside))
                    notes.append(_keep_rejected(fd, name, aside) if final else f"{name} was restored")
                else:
                    notes.append("the sandbox's change was reverted" if final else f"{name} was restored")
            if want[0] != "dir" or final:
                continue
            fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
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

"""Keep the sandbox from changing files that configure the next run (agentbox.nix, agent config).

The sandbox controls the project dir while it runs, so after it exits any of these paths, their
`.rejected` copies or a parent dir may be a symlink into the host, a non-empty dir or read-only.
Nothing here follows a symlink, and the restore never depends on clearing what the sandbox left:
it renames that aside first.
"""
import difflib
import itertools
import os
import shutil
import stat
import tempfile
from pathlib import Path
from typing import NamedTuple

PROTECTED_PATHS = ("agentbox.nix", ".claude/settings.json", ".claude/settings.local.json", ".mcp.json",
                   ".github/mcp.json", "opencode.json", ".pi/mcp.json")


class Link(NamedTuple):
    """A committed symlink at the path or one of its parents: only the link itself is guarded."""
    comp: Path
    text: str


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
    """(kind, data) without following: kind is missing, file, link (data: link text) or other."""
    try:
        st = os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return "missing", None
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


def snapshot_state(root: Path, rel: str) -> "bytes | None | Link":
    c = linked_component(root, rel)
    return Link(c, os.readlink(c)) if c else snapshot(root / rel)


def _write(dest: Path, data: bytes) -> None:
    """Unique temp file + rename in the same dir; rename replaces a symlink at dest instead of following it."""
    fd, tmp = tempfile.mkstemp(dir=dest.parent, prefix=".agentbox-")
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.chmod(tmp, 0o644)
    os.replace(tmp, dest)


_n = itertools.count()


def _aside(p: Path) -> Path:
    """Rename whatever is at p to a unique sibling; no clearing needed, works for non-empty dirs."""
    try:
        os.chmod(p.parent, os.lstat(p.parent).st_mode | 0o700)  # the sandbox may have made the dir read-only
    except OSError:
        pass
    a = p.with_name(f".{p.name}.agentbox-aside-{os.getpid()}-{next(_n)}")
    os.rename(p, a)
    return a


def _delete(p: Path) -> None:
    if p.is_symlink() or not p.is_dir():
        p.unlink()
        return
    for d, dirs, _ in os.walk(p):  # os.walk does not descend into symlinks
        os.chmod(d, 0o700)
        for x in dirs:
            if not os.path.islink(os.path.join(d, x)):
                os.chmod(os.path.join(d, x), 0o700)
    shutil.rmtree(p)


def _keep_rejected(path: Path, aside: Path) -> str:
    """Best effort: the sandbox's version as <path>.rejected. Returns what to tell the user."""
    kind, data = _read(aside)
    if kind not in ("file", "link"):
        return "the sandbox's version was discarded (it was not a regular file)"
    rej = path.with_name(path.name + ".rejected")
    if rej.is_dir() and not rej.is_symlink():
        rej = next(r for r in (path.with_name(f"{path.name}.rejected.{i}") for i in itertools.count(1))
                   if not os.path.lexists(r))
    try:
        _write(rej, data)
    except OSError as e:
        return f"the sandbox's version was discarded (could not write {rej.name}: {e})"
    return f"the sandbox's version is in {rej.name}"


def restore_if_changed(path: Path, before: "bytes | None | Link", root: Path | None = None) -> bool | str:
    """Put `before` back (None: remove) if the sandbox changed `path`. False when unchanged, else a note
    saying what became of the sandbox's version. The restore never waits on the rest: it renames what
    is there aside first, and keeping/deleting that is best effort.
    root: the project dir; ancestors of path below it that became symlinks or files are moved aside too."""
    if isinstance(before, Link):
        c = before.comp
        if c.is_symlink() and os.readlink(c) == before.text:
            return False
        aside = _aside(c) if os.path.lexists(c) else None
        c.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(before.text, c)
        note = "the symlink was restored"
    else:
        root = root or path.parent
        asides = []
        for d in reversed(path.parents):
            if d != root and d.is_relative_to(root) and (d.is_symlink() or (os.path.lexists(d) and not d.is_dir())):
                asides.append(_aside(d))
        kind, data = ("missing", None) if asides else _read(path)
        if not asides and (kind == "file" and data == before or kind == "missing" and before is None):
            return False
        aside = _aside(path) if kind != "missing" else None
        if before is not None:
            path.parent.mkdir(parents=True, exist_ok=True)
            _write(path, before)
        note = _keep_rejected(path, aside) if aside else "the sandbox's change was reverted"
        # the path is restored: deleting what was moved aside is best effort
        for a in asides + ([aside] if aside else []):
            try:
                _delete(a)
            except OSError as e:
                note += f" (could not delete {a.name}: {e})"
        return note
    if aside is not None:
        try:
            _delete(aside)
        except OSError as e:
            note += f" (could not delete {aside.name}: {e})"
    return note


def last_run_diff(record: Path, current: bytes | None) -> str:
    old = record.read_bytes().decode(errors="replace") if record.exists() else ""
    new = (current or b"").decode(errors="replace")
    return "".join(difflib.unified_diff(old.splitlines(True), new.splitlines(True), "last run", "now"))


def remember(record: Path, current: bytes | None) -> None:
    record.parent.mkdir(parents=True, exist_ok=True)
    record.write_bytes(current or b"")

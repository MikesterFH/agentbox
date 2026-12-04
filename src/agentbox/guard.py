"""Keep the sandbox from changing files that configure the next run (agentbox.nix, agent config).

The sandbox controls the project dir while it runs, so after it exits any of these paths, their
`.rejected` copies or a parent dir may be a symlink into the host. Nothing here follows a symlink.
"""
import difflib
import os
import shutil
from pathlib import Path

PROTECTED_PATHS = ("agentbox.nix", ".claude/settings.json", ".claude/settings.local.json", ".mcp.json",
                   ".github/mcp.json", "opencode.json", ".pi/mcp.json")


def _read(path: Path) -> tuple[bytes | None, bool]:
    """(content, is_symlink) without following; a symlink yields its link text."""
    try:
        if path.is_symlink():
            return os.readlink(path).encode(), True
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except (FileNotFoundError, NotADirectoryError):
        return None, False
    except OSError:
        return None, True  # e.g. ELOOP: not a plain file
    with os.fdopen(fd, "rb") as f:
        return f.read(), False


def snapshot(path: Path) -> bytes | None:
    """The trusted content; a symlink (or anything unreadable) at start counts as not trusted: None."""
    data, link = _read(path)
    return None if link else data


def _write(dest: Path, data: bytes) -> None:
    """Temp file + rename in the same dir; rename replaces a symlink at dest instead of following it."""
    tmp = dest.with_name(dest.name + ".agentbox-tmp")
    if tmp.is_symlink() or tmp.exists():
        tmp.unlink()
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o666)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.replace(tmp, dest)


def _unlink(p: Path) -> None:
    if p.is_symlink() or p.is_file():
        p.unlink()
    elif p.is_dir():
        shutil.rmtree(p)


def restore_if_changed(path: Path, before: bytes | None, root: Path | None = None) -> bool:
    """Put `before` back (None: remove) if the sandbox changed `path`; its version goes to `<path>.rejected`.
    root: the project dir; parents of path below it that became symlinks are unlinked and, when
    there is something to restore, recreated as real dirs (chosen over skipping: the restore must happen)."""
    root = root or path.parent
    bad_parent = False
    for d in reversed(path.parents):
        if d != root and d.is_relative_to(root) and d.is_symlink():
            d.unlink()
            bad_parent = True
    cur, link = (None, False) if bad_parent else _read(path)
    if not bad_parent and not link and cur == before:
        return False
    if cur is not None:
        _write(path.with_name(path.name + ".rejected"), cur)
    if before is None:
        _unlink(path)
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.is_dir() and not path.is_symlink():
            shutil.rmtree(path)
        _write(path, before)
    return True


def last_run_diff(record: Path, current: bytes | None) -> str:
    old = record.read_text() if record.exists() else ""
    new = (current or b"").decode(errors="replace")
    return "".join(difflib.unified_diff(old.splitlines(True), new.splitlines(True), "last run", "now"))


def remember(record: Path, current: bytes | None) -> None:
    record.parent.mkdir(parents=True, exist_ok=True)
    record.write_bytes(current or b"")

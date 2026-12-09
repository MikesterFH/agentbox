"""Linked git worktrees: the main repo's git dir, which git in the sandbox needs too."""
import os
from pathlib import Path
from typing import NamedTuple


class Worktree(NamedTuple):
    common: Path  # the main repo's git dir, shared by all its worktrees
    gitdir: Path  # this worktree's own: <common>/worktrees/<name>


def detect(project: Path) -> Worktree | None:
    """The worktree's git dirs when project is one made by `git worktree add`, else None.
    The .git file is project content (a sandbox may have written it), so only the layout git itself
    leaves counts: <common>/worktrees/<name> with a back-pointer to this .git file, a common dir with
    HEAD and objects/, and the common dir apart from the project (else a sandbox could build it
    there and have its next session bind the project read-write over the read-only protected files).
    Prepares the paths read_only() names; raises ValueError if one is a symlink."""
    wt = linked(project / ".git")
    if wt is None:
        return None
    common, gitdir = wt
    if common.is_relative_to(project) or project.is_relative_to(common):
        return None
    if not (common / "HEAD").is_file() or not (common / "objects").is_dir():
        return None
    wt = Worktree(common, gitdir)
    _no_symlinks(wt)
    # Absent: created empty (git ignores all three then), so the sandbox cannot add them either.
    (common / "hooks").mkdir(exist_ok=True)
    _pin_commondir(common)  # host git in the main checkout reads it
    for f in (common / "config.worktree", gitdir / "config.worktree"):
        f.touch(exist_ok=True)
    _no_symlinks(wt)  # one planted between the check and the mkdir/touch
    return wt


def linked(dotgit: Path) -> Worktree | None:
    """The git dirs a .git file names when git itself laid them out (<common>/worktrees/<name>, whose
    gitdir file points back at dotgit), else None."""
    if dotgit.is_symlink() or not dotgit.is_file():
        return None
    try:
        text = dotgit.read_text(errors="replace").strip()
        if not text.startswith("gitdir:"):
            return None
        gitdir = Path(os.path.realpath(dotgit.parent / text.removeprefix("gitdir:").strip()))
        if not ((gitdir / "commondir").is_file() and (gitdir / "gitdir").is_file()):
            return None  # a FIFO there (the sandbox may have made it) would block the read forever
        common = Path(os.path.realpath(gitdir / (gitdir / "commondir").read_text().strip()))
        back = Path(os.path.realpath(gitdir / (gitdir / "gitdir").read_text().strip()))  # may be relative to gitdir
    except OSError:
        return None
    if gitdir.parent != common / "worktrees" or back != Path(os.path.realpath(dotgit)):
        return None
    return Worktree(common, gitdir)


def read_only(wt: Worktree) -> tuple[list[Path], list[Path]]:
    """What host git runs or reads config from: the sandbox must not change these. Mounted in order:
    the first list over the writable common dir, then the own gitdir writable again (it lies in
    worktrees/, which holds the other worktrees' state), then the second list over that.
    modules/ holds the main checkout's submodules.
    shortcut: submodules of this worktree (<gitdir>/modules) stay writable, like .git/ of a normal
    checkout; mount them read-only once agents work in submodules."""
    c = wt.common
    return ([c / "hooks", c / "config", c / "config.worktree", c / "commondir", *([c / "modules"] if (c / "modules").exists() else []),
             c / "worktrees"],
            [wt.gitdir / "config.worktree", wt.gitdir / "commondir"])  # commondir: else host git reads another config


def _pin_commondir(g: Path) -> None:
    """Git reads <gitdir>/commondir if present and takes config and hooks from there. "./" keeps them in g
    (git behaves as without it) and gives a file to mount read-only, so the sandbox cannot plant one.
    Not ".": libgit2 (Nix flakes) then finds no repository; "." from an older agentbox is rewritten."""
    cd = g / "commondir"
    if cd.is_symlink() or (cd.exists() and (not cd.is_file() or cd.read_text().strip() not in (".", "./"))):  # a FIFO would block the read
        raise ValueError(f"{cd} points git at another dir's config and hooks; remove it if you did not add it")
    if not cd.exists() or cd.read_text() != "./\n":
        cd.write_text("./\n")


def _no_symlinks(wt: Worktree) -> None:
    for p in [*read_only(wt)[0], *read_only(wt)[1]]:
        if p.is_symlink():
            raise ValueError(f"{p} is a symlink; a worktree's git paths must be plain to mount them read-only")


def checkout_read_only(project: Path) -> list[Path]:
    """A normal checkout's git dirs host git runs or reads config from, besides the protected files:
    hooks/ (created if absent, so the sandbox cannot add it; commondir likewise), and modules/ (submodules) and worktrees/
    (the other worktrees' config) when present. Raises ValueError if one is a symlink.
    shortcut: a submodule with its own .git dir in the work tree (pre-1.7.8 layout) is not covered."""
    g = project / ".git"
    if g.is_symlink() or not g.is_dir():
        return []
    (g / "hooks").mkdir(exist_ok=True)
    _pin_commondir(g)
    out = [p for p in (g / "hooks", g / "modules", g / "worktrees") if p.exists() or p.is_symlink()]
    for p in out:
        if p.is_symlink():
            raise ValueError(f"{p} is a symlink; a checkout's git paths must be plain to mount them read-only")
    return out

"""A linked worktree (`git worktree add`): the main repo's git dir is mounted, what host git runs from it read-only."""
import dataclasses
from pathlib import Path

import pytest

from agentbox.backends.bwrap import bwrap_argv
from agentbox.backends.microvm import MicrovmError, microvm_cmd
from agentbox.config import load_config, resolve


def make_worktree(main: Path, wt: Path, name: str = "wt", *, back: Path | None = None) -> Path:
    """The layout `git worktree add` leaves: <main>/.git/worktrees/<name> and a .git file in the worktree."""
    common = main / ".git"
    (common / "objects").mkdir(parents=True)
    (common / "refs").mkdir()
    (common / "hooks").mkdir()
    (common / "HEAD").write_text("ref: refs/heads/main\n")
    (common / "config").write_text("[core]\n")
    gitdir = common / "worktrees" / name
    gitdir.mkdir(parents=True)
    (gitdir / "commondir").write_text("../..\n")
    (gitdir / "gitdir").write_text(f"{back or wt / '.git'}\n")
    wt.mkdir(parents=True)
    (wt / ".git").write_text(f"gitdir: {gitdir}\n")
    return common


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("AGENTBOX_CONFIG_DIR", str(tmp_path / "home/.config/agentbox"))
    return tmp_path


def session(project: Path, backend: str = "bwrap"):
    return resolve(load_config(Path("/nonexistent")), project, None, backend, None)


def binds(argv: list[str], flag: str) -> list[tuple[str, str]]:
    return [(argv[i + 1], argv[i + 2]) for i, a in enumerate(argv) if a == flag]


def test_worktree_mounts_the_shared_git_dir_with_what_host_git_runs_read_only(home):
    common = make_worktree(home / "main", home / "wt")
    (common / "modules/sub/hooks").mkdir(parents=True)  # a submodule's git dir in the main repo
    s = session(home / "wt")
    gitdir = common / "worktrees/wt"
    assert s.worktree == (common, gitdir)
    argv = bwrap_argv(s, home / "sock", home / "ca", [], ["git", "status"])
    rw, ro = binds(argv, "--bind"), binds(argv, "--ro-bind")
    assert (str(common), str(common)) in rw and (str(gitdir), str(gitdir)) in rw
    for p in (common / "hooks", common / "config", common / "config.worktree", common / "modules",
              common / "worktrees", gitdir / "config.worktree", common / "commondir", gitdir / "commondir",
              home / "wt/.git"):
        assert (str(p), str(p)) in ro, p
    at = {a: i for i, a in enumerate(argv)}
    # read-only over the writable common dir; the worktree's own git dir writable again over worktrees/,
    # its config.worktree read-only over that
    assert at[str(common)] < at[str(common / "hooks")] and at[str(common / "worktrees")] < at[str(gitdir)]
    assert at[str(gitdir)] < at[str(gitdir / "config.worktree")]


def test_missing_paths_are_created_empty_so_they_can_be_read_only(home):
    common = make_worktree(home / "main", home / "wt")
    (common / "hooks").rmdir()
    session(home / "wt")
    assert (common / "hooks").is_dir() and not any((common / "hooks").iterdir())
    assert (common / "config.worktree").read_text() == "" == (common / "worktrees/wt/config.worktree").read_text()
    assert not (common / "modules").exists()  # only what git itself reads from an existing path


@pytest.mark.parametrize("rel", ["hooks", "config", "config.worktree", "worktrees/wt/config.worktree"])
def test_a_symlink_where_a_read_only_path_belongs_is_refused(home, rel):
    common = make_worktree(home / "main", home / "wt")
    target = common / rel
    if target.is_dir():
        target.rmdir()
    elif target.exists():
        target.unlink()
    (home / "elsewhere").mkdir()
    target.symlink_to(home / "elsewhere")
    with pytest.raises(ValueError, match="symlink"):
        session(home / "wt")


def test_a_worktree_planted_inside_the_project_mounts_nothing(home):
    """A sandbox can build the whole layout in its own project: its next session would bind the
    project read-write again over the read-only protected files."""
    p = home / "proj"
    (p / "objects").mkdir(parents=True)
    (p / "HEAD").write_text("ref: refs/heads/main\n")
    (p / "worktrees/y").mkdir(parents=True)
    (p / "worktrees/y/commondir").write_text("../..\n")
    (p / "worktrees/y/gitdir").write_text(f"{p / '.git'}\n")
    (p / ".git").write_text("gitdir: worktrees/y\n")
    assert session(p).worktree is None


def test_a_worktree_inside_its_own_git_dir_mounts_nothing(home):
    """repo.git/feat: the common dir would contain the project, binding it read-write over the protected files."""
    common = make_worktree(home / "main", home / "main/.git/feat", name="feat")
    assert common.is_dir() and session(home / "main/.git/feat").worktree is None


def test_normal_checkout_unchanged(home):
    (home / "repo/.git/objects").mkdir(parents=True)
    s = session(home / "repo")
    assert s.worktree is None
    argv = bwrap_argv(s, home / "sock", home / "ca", [], ["true"])
    r, g = str(home / "repo"), str(home / "repo/.git")
    assert binds(argv, "--bind")[-2:] == [(r, r), (g, g)]  # .git onto itself: nothing of a worktree


@pytest.mark.parametrize("tamper", ["no back-pointer", "foreign back-pointer", "not under worktrees", "no HEAD"])
def test_a_git_file_that_is_not_a_genuine_worktree_mounts_nothing(home, tamper):
    """The .git file is project content (a sandbox may have written it): only a real worktree layout counts."""
    common = make_worktree(home / "main", home / "wt", back=home / "other/.git" if tamper == "foreign back-pointer" else None)
    gitdir = common / "worktrees/wt"
    if tamper == "no back-pointer":
        (gitdir / "gitdir").unlink()
    elif tamper == "not under worktrees":
        (home / "wt/.git").write_text(f"gitdir: {common}\n")
        (common / "commondir").write_text(".\n")
        (common / "gitdir").write_text(f"{home / 'wt/.git'}\n")
    elif tamper == "no HEAD":
        (common / "HEAD").unlink()
    assert session(home / "wt").worktree is None


def test_microvm_refuses_a_worktree_before_starting(home):
    make_worktree(home / "main", home / "wt")
    s = dataclasses.replace(session(home / "wt", "microvm"), build=None)
    with pytest.raises(MicrovmError, match="worktree"):
        microvm_cmd(s, home / "run")


def test_relative_paths_as_git_writes_them_with_use_relative_paths(home):
    common = make_worktree(home / "main", home / "wt")
    (home / "wt/.git").write_text("gitdir: ../main/.git/worktrees/wt\n")
    (common / "worktrees/wt/gitdir").write_text("../../../../wt/.git\n")
    assert session(home / "wt").worktree.common == common


def test_a_fifo_in_a_planted_git_dir_never_blocks(tmp_path):
    import os

    from agentbox.worktree import linked
    (tmp_path / "x").mkdir(); (tmp_path / "d").mkdir()
    os.mkfifo(tmp_path / "d/commondir"); (tmp_path / "d/gitdir").write_text("x\n")
    (tmp_path / "x/.git").write_text("gitdir: ../d\n")
    assert linked(tmp_path / "x/.git") is None  # reading the FIFO would wait for a writer forever

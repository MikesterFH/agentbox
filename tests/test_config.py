import json
import os
from pathlib import Path

import pytest

from agentbox.config import HostConfig, load_config, resolve


@pytest.fixture
def home(tmp_path, monkeypatch):
    """A work dir outside $HOME (a project containing $HOME's agentbox dirs is refused)."""
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    w = tmp_path / "w"
    w.mkdir()
    return w


def write(tmp_path, data):
    p = tmp_path / "config.json"
    p.write_text(json.dumps(data))
    return p


def test_defaults_without_config(home):
    cfg = load_config(home / "missing.json")
    s = resolve(cfg, home, None, None, None)
    assert (s.harness.name, s.backend, s.mode) == ("claude-code", "microvm", "registries")


def test_stale_projects_key_ignored(home):
    cfg = load_config(write(home, {"projects": {str(home): {"mode": "strict"}}}))
    assert resolve(cfg, home, None, None, None).mode == "registries" and not hasattr(cfg, "projects")


def test_resolved_project_is_real_path(home):
    real = home / "customer"; real.mkdir()
    link = home / "link"; link.symlink_to(real)
    assert resolve(load_config(home / "none"), link, None, None, None).project == real.resolve()


@pytest.mark.parametrize("args,allowed", [
    (("nope", None, None), "claude-code"),
    ((None, "docker", None), "microvm"),
    ((None, None, "open"), "registries"),
])
def test_unknown_values_name_the_allowed_set(home, args, allowed):
    with pytest.raises(ValueError, match=allowed):
        resolve(load_config(home / "missing.json"), home, *args)


def test_harness_not_enabled_on_host(home):
    cfg = load_config(write(home, {"harnesses": ["copilot"], "defaultHarness": "copilot"}))
    with pytest.raises(ValueError, match="copilot"):
        resolve(cfg, home, "claude-code", None, None)


def test_state_dir_per_project_and_harness(home):
    a = home / "a"; a.mkdir(); b = home / "b"; b.mkdir()
    cfg = load_config(home / "missing.json")
    sa, sb = resolve(cfg, a, None, None, None), resolve(cfg, b, None, None, None)
    base = Path(os.environ["HOME"]) / ".local/state/agentbox"
    assert sa.state_dir.parent.parent == base and sa.state_dir.name == "claude-code"
    assert len(sa.state_dir.parent.name) == 16 and sa.state_dir != sb.state_dir


def test_project_file_is_ignored(home):
    (home / ".agentbox.toml").write_text('mode = "registries"\n')
    (home / ".agentbox.json").write_text('{"mode": "registries"}')
    cfg = load_config(write(home, {"defaultMode": "strict"}))
    assert resolve(cfg, home, None, None, None).mode == "strict"


def test_home_seed_reaches_the_session(home):
    cfg = load_config(write(home, {"homeSeed": "/seed"}))
    assert resolve(cfg, home, None, None, None).home_seed == Path("/seed")
    assert resolve(load_config(home / "missing.json"), home, None, None, None).home_seed is None


@pytest.mark.parametrize("path", ["/nix/store/x", "/home/agent", "/home/agent/proj", "/run/agentbox/p", "/proc/1",
                                  "/dev/shm/p", "/work", "/work/p", "/"])
def test_project_may_not_sit_where_the_sandbox_mounts_its_own(path, tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(Path, "resolve", lambda self, strict=False: self)  # these paths need not exist here
    with pytest.raises(ValueError, match="cannot be mounted at its host path"):
        resolve(load_config(tmp_path / "none.json"), Path(path), None, "bwrap", None)


def test_project_below_tmp_or_a_home_is_fine(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    (tmp_path / "home/agentx").mkdir(parents=True)  # a prefix of a reserved name is not inside it
    assert resolve(load_config(tmp_path / "none.json"), tmp_path / "home/agentx", None, "bwrap", None)

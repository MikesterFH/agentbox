import pytest

from agentbox import secrets
from agentbox.backends.bwrap import bwrap_argv
from agentbox.config import load_config, resolve
from agentbox.session import socket_path


@pytest.fixture
def env(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".ssh").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("AGENTBOX_CONFIG_DIR", str(home / ".config/agentbox"))
    project = home / "dev/customer"; project.mkdir(parents=True)
    secrets.store("anthropic", "sk-ant-oat01-REALSECRET")
    s = resolve(load_config(home / "none.json"), project, None, "bwrap", None)
    argv = bwrap_argv(s, home / "sock", home / ".config/agentbox/ca/cert.pem", [], ["claude"])
    return home, s, argv


def test_only_project_state_and_proxy_from_home(env):
    home, s, argv = env
    under_home = {a for a in argv if a.startswith(str(home))}
    assert under_home <= {str(s.project), str(s.state_dir), str(home / "sock"),
                          str(home / ".config/agentbox/ca/cert.pem")}
    assert str(home) not in argv


def test_no_secret_in_argv(env):
    _, _, argv = env
    assert not any("REALSECRET" in a for a in argv)
    assert "sk-ant-oat01-agentbox-placeholder" in argv


def test_ssh_never_mounted(env):
    _, _, argv = env
    assert not any(".ssh" in a for a in argv)


def test_isolation_flags(env):
    _, s, argv = env
    for flag in ("--unshare-all", "--die-with-parent", "--new-session", "--clearenv"):
        assert flag in argv
    i = argv.index(str(s.project))
    assert argv[i - 1] == "--bind" and argv[i + 1] == "/work"


def test_two_projects_two_sockets(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    (tmp_path / "a").mkdir(); (tmp_path / "b").mkdir()
    cfg = load_config(tmp_path / "none.json")
    a = resolve(cfg, tmp_path / "a", None, "bwrap", None)
    b = resolve(cfg, tmp_path / "b", None, "bwrap", None)
    assert socket_path(a) != socket_path(b)
    assert len(str(socket_path(a))) < 100  # sun_path limit

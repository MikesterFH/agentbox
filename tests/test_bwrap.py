import json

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


def _build(tmp_path, name, args, env, skipped=()):
    from agentbox.config_eval import Build
    out = tmp_path / "out"; (out / "harness").mkdir(parents=True, exist_ok=True)
    (out / "bin").mkdir(exist_ok=True)
    (out / "policy.json").write_text(json.dumps(
        {"mode": "registries", "hosts": [{"host": "api.nuget.org", "methods": "read"}], "integrations": [ADO]}))
    (out / "harness" / f"{name}.json").write_text(json.dumps({"args": args, "env": env, "skipped": list(skipped)}))
    return Build(out, None, None)


ADO = {"name": "ado", "hosts": [{"host": "dev.azure.com", "methods": "any"}],
       "credential": {"type": "token", "header": "authorization", "scheme": "basic"}}


def test_bwrap_path_from_build(env, tmp_path):
    from dataclasses import replace
    _, s, _ = env
    s = replace(s, build=_build(tmp_path, "claude-code", [], {"X": "1"}))
    argv = bwrap_argv(s, tmp_path / "sock", tmp_path / "ca", [], ["claude"])
    i = argv.index("PATH")
    assert argv[i - 1] == "--setenv" and argv[i + 1] == str(tmp_path / "out/bin")
    j = argv.index("X")
    assert argv[j + 1] == "1"  # the build's harness env


def test_harness_args_from_build(env, tmp_path):
    from dataclasses import replace

    from agentbox.harness import harness_command
    _, s, _ = env
    b = _build(tmp_path, "claude-code", ["--mcp-config", "/nix/store/x.json", "--strict-mcp-config"], {})
    assert harness_command(s) == ["claude"]
    assert harness_command(replace(s, build=b)) == ["claude", "--mcp-config", "/nix/store/x.json", "--strict-mcp-config"]


def test_policy_env_has_integrations(env, tmp_path):
    from dataclasses import replace

    from agentbox.session import proxy_env
    _, s, _ = env
    s = replace(s, build=_build(tmp_path, "claude-code", [], {}))
    pol = json.loads(proxy_env(s, ("anthropic",), "registries")["AGENTBOX_POLICY"])
    assert pol["providers"] == ["anthropic"] and pol["integrations"] == [ADO]
    assert pol["hosts"] == [{"host": "api.nuget.org", "methods": "read"}]
    assert "integrations" in json.loads(proxy_env(replace(s, build=None), (), "registries")["AGENTBOX_POLICY"])


def test_neutralise_removes_home_installs(tmp_path):
    from agentbox.harness import NEUTRALISE
    from agentbox.session import neutralise
    state = tmp_path / "state"; (state / ".claude/plugins/cache").mkdir(parents=True)
    (state / ".claude/plugins/installed_plugins.json").write_text("{}")
    (state / ".claude/settings.json").write_text("keep")
    outside = tmp_path / "outside"; outside.mkdir(); (outside / "f").write_text("x")
    (state / ".copilot").symlink_to(outside)  # planted parent symlink
    (state / ".cache/opencode").mkdir(parents=True); (state / ".cache/opencode/npm").symlink_to(outside)
    for h in ("claude-code", "copilot", "opencode", "pi"):
        neutralise(state, NEUTRALISE[h])
    assert not (state / ".claude/plugins").exists() and (state / ".claude/settings.json").read_text() == "keep"
    assert not (state / ".copilot").exists() and not (state / ".cache/opencode/npm").exists()
    assert (outside / "f").read_text() == "x"

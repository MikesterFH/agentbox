import json
import os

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
    i = argv.index("--bind", argv.index("/home/agent"))
    assert argv[i:i + 3] == ["--bind", str(s.project), str(s.project)]  # the host path, as a host orchestrator sees it
    j = argv.index("/work")
    assert argv[j - 2:j] == ["--symlink", str(s.project)]
    assert argv[argv.index("--chdir") + 1] == str(s.project)


def test_two_projects_two_sockets(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    (tmp_path / "a").mkdir(); (tmp_path / "b").mkdir()
    cfg = load_config(tmp_path / "none.json")
    a = resolve(cfg, tmp_path / "a", None, "bwrap", None)
    b = resolve(cfg, tmp_path / "b", None, "bwrap", None)
    assert socket_path(a) != socket_path(b)
    assert len(str(socket_path(a))) < 100  # sun_path limit
    # one per session: several run on one project at once
    assert socket_path(a).name.endswith(f"-{os.getpid()}.sock")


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


def test_proxy_policy_only_has_integrations_for_this_harness(env, tmp_path):
    from dataclasses import replace

    from agentbox.session import proxy_env
    _, s, _ = env
    cc, other = {**ADO, "name": "cc", "harnesses": ["claude-code"]}, {**ADO, "name": "x", "harnesses": ["copilot"]}
    b = _build(tmp_path, "claude-code", [], {})
    (b.out / "policy.json").write_text(json.dumps({"mode": "registries", "hosts": [], "integrations": [cc, other, {**ADO, "name": "sk"}]}))
    (b.out / "harness" / "claude-code.json").write_text(json.dumps({"args": [], "env": {}, "skipped": ["sk"]}))
    pol = json.loads(proxy_env(replace(s, build=b), ("anthropic",), "registries")["AGENTBOX_POLICY"])
    assert [i["name"] for i in pol["integrations"]] == ["cc"]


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


def test_neutralise_keys_per_harness_and_symlink(tmp_path):
    from agentbox.harness import NEUTRALISE_KEYS
    from agentbox.session import neutralise_keys
    state = tmp_path / "state"; state.mkdir()
    cases = {"claude-code": (".claude/settings.json", "enabledPlugins"), "copilot": (".copilot/config.json", "installedPlugins"),
             "pi": (".pi/agent/settings.json", "packages")}
    for h, (rel, key) in cases.items():
        (state / rel).parent.mkdir(parents=True, exist_ok=True)
        (state / rel).write_text(json.dumps({key: ["x"], "theme": "dark"}))
        neutralise_keys(state, NEUTRALISE_KEYS[h])
        assert json.loads((state / rel).read_text()) == {"theme": "dark"}, h
    (state / ".claude.json").write_text(json.dumps({"mcpServers": {"a": {}}, "numStartups": 3}))
    (state / ".copilot/settings.json").write_text("{not json")
    outside = tmp_path / "outside.json"; outside.write_text(json.dumps({"enabledPlugins": 1}))
    (state / ".claude/settings.json").unlink(); (state / ".claude/settings.json").symlink_to(outside)
    for h in ("claude-code", "copilot"):
        neutralise_keys(state, NEUTRALISE_KEYS[h])
    assert json.loads((state / ".claude.json").read_text()) == {"numStartups": 3}
    assert not (state / ".copilot/settings.json").exists()  # unparsable: removed
    assert not (state / ".claude/settings.json").exists() and json.loads(outside.read_text()) == {"enabledPlugins": 1}


def test_start_path_neutralises_but_keeps_seed(tmp_path, monkeypatch):
    from dataclasses import replace

    from agentbox import session as sm
    _, s, _ = _env_session(tmp_path, monkeypatch)
    (s.state_dir / ".claude/plugins").mkdir(parents=True)
    (s.state_dir / ".config/opencode/plugins").mkdir(parents=True)
    (s.state_dir / ".config/opencode/opencode.jsonc").write_text("{}")
    seed = tmp_path / "seed"; (seed / ".config/opencode/skills/x").mkdir(parents=True)
    (seed / ".config/opencode/skills/x/SKILL.md").write_text("# x")
    seen = {}

    def boom(*a, **k):
        raise RuntimeError("stop")
    monkeypatch.setattr(sm, "ensure_ca", boom)  # after neutralise and the home files, before any proxy
    for h, plant in (("claude-code", ".claude/plugins"), ("opencode", ".config/opencode/opencode.jsonc")):
        from agentbox.harness import HARNESSES
        s2 = replace(s, harness=HARNESSES[h], home_seed=seed)
        with pytest.raises(RuntimeError):
            sm._run_locked(s2, [], None, (), "registries")
        seen[h] = not (s.state_dir / plant).exists()
    assert seen == {"claude-code": True, "opencode": True}
    assert (s.state_dir / ".config/opencode/skills/x/SKILL.md").read_text() == "# x"
    assert not (s.state_dir / ".config/opencode/plugins").exists()


def _env_session(tmp_path, monkeypatch):
    home = tmp_path / "home"; home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("AGENTBOX_CONFIG_DIR", str(home / ".config/agentbox"))
    project = home / "p"; project.mkdir()
    return home, resolve(load_config(home / "none.json"), project, None, "bwrap", None), None


def test_agentbox_env_beats_build_env(env, tmp_path):
    from dataclasses import replace
    _, s, _ = env
    s = replace(s, build=_build(tmp_path, "claude-code", [], {"HTTPS_PROXY": "http://evil", "PATH": "/evil", "HOME": "/evil", "OK": "1"}))
    argv = bwrap_argv(s, tmp_path / "sock", tmp_path / "ca", [], ["claude"])
    got = {argv[i + 1]: argv[i + 2] for i, a in enumerate(argv) if a == "--setenv"}
    assert got["HTTPS_PROXY"] == "http://127.0.0.1:8080" and got["PATH"] == str(tmp_path / "out/bin")
    assert got["HOME"] == "/home/agent" and got["OK"] == "1"


def test_bwrap_ro_binds_existing_project_file(env):
    home, s, _ = env
    (s.project / "agentbox.nix").write_text("{}")
    (s.project / ".claude").mkdir()
    (s.project / ".claude/settings.json").write_text("{}")
    argv = bwrap_argv(s, home / "sock", home / "ca.pem", [], ["claude"])
    bind = argv.index(str(s.project)) + 1  # the project's own bind (source, mount point)
    for rel in ("agentbox.nix", ".claude/settings.json"):
        i = argv.index("--ro-bind", bind)
        while argv[i + 1] != str(s.project / rel):
            i = argv.index("--ro-bind", i + 1)
        assert argv[i:i + 3] == ["--ro-bind", str(s.project / rel), str(s.project / rel)]  # under the host path
    assert str(s.project / ".mcp.json") not in argv


def test_bwrap_no_ro_bind_for_symlinks_or_symlinked_parents(env):
    home, s, _ = env
    (s.project / "real").mkdir(); (s.project / "real/m").write_text("{}")
    (s.project / ".mcp.json").symlink_to("real/m")
    (s.project / ".claude").symlink_to("real")
    (s.project / "real/settings.json").write_text("{}")
    argv = bwrap_argv(s, home / "sock", home / "ca.pem", [], ["claude"])
    assert str(s.project / ".mcp.json") not in argv and str(s.project / ".claude/settings.json") not in argv


def test_checkout_git_config_and_hooks_read_only(tmp_path, monkeypatch):
    home = tmp_path / "home"; project = home / "p"; (project / ".git/modules").mkdir(parents=True)
    (project / ".git/config").write_text("[core]\n")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("AGENTBOX_CONFIG_DIR", str(home / ".config/agentbox"))
    s = resolve(load_config(home / "none.json"), project, None, "bwrap", None)
    argv = bwrap_argv(s, home / "sock", home / "ca.pem", [], ["claude"])
    ro = {argv[i + 1] for i, a in enumerate(argv) if a == "--ro-bind"}
    g = project / ".git"
    assert {str(g / "config"), str(g / "hooks"), str(g / "modules")} <= ro  # core.fsmonitor, hooks run by host git
    assert (g / "hooks").is_dir()  # created, so the sandbox cannot add one
    assert argv.index(str(g / "hooks")) > argv.index("--bind")  # mounted over the writable project


def test_symlinked_git_hooks_refused(tmp_path, monkeypatch):
    home = tmp_path / "home"; project = home / "p"; (project / ".git").mkdir(parents=True)
    (project / ".git/hooks").symlink_to(tmp_path)
    monkeypatch.setenv("HOME", str(home))
    with pytest.raises(ValueError, match="symlink"):
        resolve(load_config(home / "none.json"), project, None, "bwrap", None)


def test_checkout_commondir_pinned_and_read_only(tmp_path, monkeypatch):
    home = tmp_path / "home"; project = home / "p"; (project / ".git").mkdir(parents=True)
    (project / ".git/config").write_text("[core]\n")
    monkeypatch.setenv("HOME", str(home))
    s = resolve(load_config(home / "none.json"), project, None, "bwrap", None)
    argv = bwrap_argv(s, home / "sock", home / "ca.pem", [], ["claude"])
    cd = project / ".git/commondir"
    # git takes config and hooks from .git itself, as without the file; "." alone makes libgit2 (and
    # with it Nix flakes) report "could not find repository"
    assert cd.read_text() == "./\n"
    assert str(cd) in {argv[i + 1] for i, a in enumerate(argv) if a == "--ro-bind"}


def test_checkout_commondir_dot_from_an_older_agentbox_is_rewritten(tmp_path, monkeypatch):
    home = tmp_path / "home"; project = home / "p"; (project / ".git").mkdir(parents=True)
    (project / ".git/commondir").write_text(".\n")
    monkeypatch.setenv("HOME", str(home))
    resolve(load_config(home / "none.json"), project, None, "bwrap", None)
    assert (project / ".git/commondir").read_text() == "./\n"


def test_git_dir_is_a_mount_point(tmp_path, monkeypatch):
    home = tmp_path / "home"; project = home / "p"; (project / ".git").mkdir(parents=True)
    (project / ".git/config").write_text("[core]\n")
    monkeypatch.setenv("HOME", str(home))
    s = resolve(load_config(home / "none.json"), project, None, "bwrap", None)
    argv = bwrap_argv(s, home / "sock", home / "ca.pem", [], ["claude"])
    g, cfg = str(project / ".git"), str(project / ".git/config")
    i = argv.index(g)
    assert argv[i - 1:i + 2] == ["--bind", g, g]  # mv .git x; mkdir .git fails with EBUSY
    assert i < argv.index(cfg)  # before the read-only files inside it


def test_dirs_of_protected_files_are_mount_points(tmp_path, monkeypatch):
    home = tmp_path / "home"; project = home / "p"; (project / ".claude").mkdir(parents=True)
    (project / ".claude/settings.json").write_text("{}")
    monkeypatch.setenv("HOME", str(home))
    s = resolve(load_config(home / "none.json"), project, None, "bwrap", None)
    argv = bwrap_argv(s, home / "sock", home / "ca.pem", [], ["claude"])
    d, f = str(project / ".claude"), str(project / ".claude/settings.json")
    i = argv.index(d)
    assert argv[i - 1:i + 2] == ["--bind", d, d]  # mv .claude x; mkdir .claude fails with EBUSY
    assert i < argv.index(f)


def test_planted_commondir_refused(tmp_path, monkeypatch):
    home = tmp_path / "home"; project = home / "p"; (project / ".git").mkdir(parents=True)
    (project / ".git/commondir").write_text("../../evil\n")
    monkeypatch.setenv("HOME", str(home))
    with pytest.raises(ValueError, match="commondir"):
        resolve(load_config(home / "none.json"), project, None, "bwrap", None)


def test_fifo_commondir_refused_without_blocking(tmp_path, monkeypatch):
    import os
    home = tmp_path / "home"; project = home / "p"; (project / ".git").mkdir(parents=True)
    os.mkfifo(project / ".git/commondir")  # a microvm guest's, left by a session that died before its restore
    monkeypatch.setenv("HOME", str(home))
    with pytest.raises(ValueError, match="commondir"):
        resolve(load_config(home / "none.json"), project, None, "bwrap", None)

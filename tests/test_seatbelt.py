import pytest

from agentbox import cli, secrets
from agentbox.backends.seatbelt import profile, seatbelt_argv
from agentbox.config import load_config, resolve


@pytest.fixture
def env(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".ssh").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("AGENTBOX_CONFIG_DIR", str(home / ".config/agentbox"))
    project = home / "dev/customer"; project.mkdir(parents=True)
    secrets.store("anthropic", "sk-ant-oat01-REALSECRET")
    s = resolve(load_config(home / "none.json"), project, None, "seatbelt", None)
    argv, e = seatbelt_argv(s, home / ".config/agentbox/ca/cert.pem", 41234, ["claude"])
    return home.resolve(), s, argv, e


def test_deny_by_default_and_only_the_proxy_port(env):
    _, _, argv, _ = env
    sb = argv[2]
    assert argv[:2] == ["/usr/bin/sandbox-exec", "-p"] and argv[3:] == ["claude"]
    assert "(deny default)" in sb
    assert sb.count("network") == 1 and '(remote ip "localhost:41234")' in sb


def test_home_unreadable_except_project_state_and_ca(env):
    home, s, argv, _ = env
    sb = argv[2]
    assert f'(deny file-read* (subpath "{home}")' in sb
    assert f'(allow file-read* file-write* (subpath "{s.project}") (subpath "{s.state_dir}"))' in sb
    assert f'(allow file-read* (literal "{home}/.config/agentbox/ca/cert.pem"))' in sb
    assert ".ssh" not in sb
    # ancestors may be stat'ed, never listed or read
    assert f'(literal "{home}/dev")' in sb.split("(allow file-read-metadata")[1].split("\n")[0]


def test_environment_cleared_placeholders_only(env):
    _, s, argv, e = env
    assert e["HOME"] == str(s.state_dir)
    assert e["HTTPS_PROXY"] == "http://127.0.0.1:41234"
    assert e["CLAUDE_CODE_OAUTH_TOKEN"] == "sk-ant-oat01-agentbox-placeholder"
    assert not any("REALSECRET" in v for v in [*argv, *e.values()])
    assert all(d.startswith("/nix/store/") for d in e["PATH"].split(":") if d)


def test_quotes_are_escaped(tmp_path):
    sb = profile(tmp_path, tmp_path / 'a"b', tmp_path / "s", tmp_path / "ca", 1)
    assert r'a\"b' in sb and 'a.b/(.+/)?' in sb  # an SBPL #"" regex cannot hold the quote


def test_seatbelt_refused_off_macos(env, monkeypatch, capsys):
    home, _, _, _ = env
    monkeypatch.setattr(cli, "HOST", "linux")
    assert cli.main(["run", "--backend", "seatbelt", str(home / "dev/customer")]) != 0
    assert "does not run on linux" in capsys.readouterr().err


def test_bwrap_on_macos_names_seatbelt(env, monkeypatch, capsys):
    home, _, _, _ = env
    monkeypatch.setattr(cli, "HOST", "darwin")
    assert cli.main(["run", "--backend", "bwrap", str(home / "dev/customer")]) != 0
    assert "use --backend seatbelt" in capsys.readouterr().err


def test_local_server_port_opens_only_that_port(tmp_path):
    sb = profile(tmp_path, tmp_path / "p", tmp_path / "s", tmp_path / "ca", 1, (47811,))
    assert '(allow network-bind network-inbound (local ip "localhost:47811"))' in sb
    assert '(remote ip "localhost:47811")' in sb and "localhost:*" not in sb


def test_seatbelt_denies_write_to_project_file(env):
    home, s, _, _ = env
    (s.project / "agentbox.nix").write_text("{}")
    argv, _ = seatbelt_argv(s, home / ".config/agentbox/ca/cert.pem", 41234, ["claude"])
    assert f'(deny file-write* (literal "{s.project.resolve()}/agentbox.nix"))' in argv[2]


def test_seatbelt_no_deny_for_symlinks(env):
    home, s, _, _ = env
    (s.project / "m").write_text("{}")
    (s.project / ".mcp.json").symlink_to("m")
    argv, _ = seatbelt_argv(s, home / ".config/agentbox/ca/cert.pem", 41234, ["claude"])
    assert ".mcp.json" not in argv[2]


def test_run_group_kills_daemonized_children(tmp_path):
    import os
    import time

    from agentbox.backends.seatbelt import run_group
    pidfile = tmp_path / "pid"
    assert run_group(["sh", "-c", f"sleep 60 & echo $! > {pidfile}"], dict(os.environ), tmp_path, grace=0.2) == 0
    pid = int(pidfile.read_text())
    time.sleep(0.1)
    with pytest.raises(ProcessLookupError):
        os.kill(pid, 0)


def test_run_group_handles_a_stopped_child(tmp_path, monkeypatch):
    import os

    from agentbox.backends import seatbelt
    suspended = []
    monkeypatch.setattr(seatbelt, "_suspend_self", lambda: suspended.append(1))  # stands in for stopping ourselves
    assert seatbelt.run_group(["sh", "-c", "kill -TSTP $$; exit 7"], dict(os.environ), tmp_path, grace=0.1) == 7
    assert suspended == [1]


def test_run_group_continues_instead_of_suspending_on_ttin(tmp_path, monkeypatch):
    import os

    from agentbox.backends import seatbelt
    suspended = []
    monkeypatch.setattr(seatbelt, "_suspend_self", lambda: suspended.append(1))
    assert seatbelt.run_group(["sh", "-c", "kill -TTIN $$; exit 3"], dict(os.environ), tmp_path, grace=0.1) == 3
    assert suspended == []


def test_checkout_git_hooks_not_writable(tmp_path):
    (tmp_path / "p/.git").mkdir(parents=True)
    sb = profile(tmp_path, tmp_path / "p", tmp_path / "s", tmp_path / "ca", 1)
    assert f'(deny file-write* (subpath "{tmp_path}/p/.git/hooks"))' in sb


def test_git_entry_cannot_be_replaced(tmp_path):
    (tmp_path / "p/.git").mkdir(parents=True)
    sb = profile(tmp_path, tmp_path / "p", tmp_path / "s", tmp_path / "ca", 1)
    assert f'(deny file-write* (literal "{tmp_path}/p/.git"))' in sb  # mv .git x && ln -s x .git
    assert f'(deny file-write* (literal "{tmp_path}/p/.git/commondir"))' in sb


def test_no_nested_repo_can_be_planted(tmp_path):
    import re
    p = tmp_path / "p"
    sb = profile(tmp_path, p, tmp_path / "s", tmp_path / "ca", 1)
    rx = re.search(r'\(deny file-write\* \(regex #"(.*?)"\)\)', sb).group(1)
    for denied in ("sub/.git", "a/b/.git/config", "sub/.git/hooks/pre-commit", "sub/.git/commondir", ".git/config"):
        assert re.match(rx, f"{p}/{denied}"), denied
    for allowed in ("sub/.github/x", "sub/.git/index", "sub/.git/objects/ab/cd", ".git/refs/heads/main", "a.git"):
        assert not re.match(rx, f"{p}/{allowed}"), allowed


def test_project_path_is_escaped_in_the_regex(tmp_path):
    p = tmp_path / "a.b+c"
    sb = profile(tmp_path, p, tmp_path / "s", tmp_path / "ca", 1)
    assert "a\\.b\\+c/(.+/)?" in sb


def test_dirs_of_protected_files_cannot_be_replaced(tmp_path):
    (tmp_path / "p/.claude").mkdir(parents=True); (tmp_path / "p/.claude/settings.json").write_text("{}")
    sb = profile(tmp_path, tmp_path / "p", tmp_path / "s", tmp_path / "ca", 1)
    assert f'(deny file-write* (literal "{tmp_path}/p/.claude"))' in sb
    assert f'(deny file-write* (literal "{tmp_path}/p"))' not in sb

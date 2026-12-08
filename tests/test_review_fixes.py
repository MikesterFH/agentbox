"""Regression tests for the final review's findings."""
import json
import os

import pytest
from mitmproxy.test import tflow, tutils

from agentbox import secrets
from agentbox.addon import Agentbox
from agentbox.config import load_config, resolve
from agentbox.prefetch import prefetch_commands, prefetch_files
from agentbox.rules import PLACEHOLDERS, Policy, Request, decide

SECRETS = {"anthropic": "sk-ant-oat01-REAL", "github-copilot": "github_pat_REAL"}


def addon(tmp_path, providers=("anthropic",), mode="registries"):
    return Agentbox(Policy(providers, mode), SECRETS, tmp_path / "proxy.log")


# 1 Host header spoofing
def test_spoofed_host_header_blocked(tmp_path):
    f = tflow.tflow()
    f.request.host = "evil.example"
    f.request.headers["host"] = "api.anthropic.com"
    f.request.headers["authorization"] = "Bearer " + PLACEHOLDERS["anthropic"]
    addon(tmp_path).request(f)
    assert f.response is not None and f.response.status_code == 403
    assert "REAL" not in f.request.headers.get("authorization", "")


# 2 CONNECT and raw TCP
def test_connect_to_unknown_host_refused(tmp_path):
    f = tflow.tflow()
    f.request.method = "CONNECT"
    f.request.host, f.request.port = "attacker.example", 443
    addon(tmp_path, mode="strict").http_connect(f)
    assert f.response is not None and f.response.status_code == 403


def test_connect_to_allowed_host_passes(tmp_path):
    f = tflow.tflow()
    f.request.method = "CONNECT"
    f.request.host, f.request.port = "api.anthropic.com", 443
    addon(tmp_path).http_connect(f)
    assert f.response is None


def test_raw_tcp_killed(tmp_path):
    f = tflow.ttcpflow()
    addon(tmp_path).tcp_start(f)
    assert f.error is not None


# 3 prefetch follows no symlink out of the project
def test_prefetch_skips_symlinks(tmp_path):
    p = tmp_path / "proj"; p.mkdir()
    secret = tmp_path / "secret"; secret.write_text("HOST-SECRET")
    (p / "package-lock.json").symlink_to(secret)
    (p / "requirements.txt").symlink_to(secret)
    (p / "package.json").write_text("{}")
    assert [f.name for f in prefetch_files(p)] == ["package.json"]


# 4 host-side writes into the sandbox-writable home never follow symlinks
def test_home_files_do_not_follow_symlinks(tmp_path, monkeypatch):
    from agentbox.session import write_home_files
    target = tmp_path / "victim"; target.write_text("keep")
    state = tmp_path / "state"
    (state / ".local/share/opencode").mkdir(parents=True)
    (state / ".local/share/opencode/auth.json").symlink_to(target)
    write_home_files(state, {".local/share/opencode/auth.json": "{}"})
    assert target.read_text() == "keep"
    assert (state / ".local/share/opencode/auth.json").read_text() == "{}"
    outside = tmp_path / "outside"; outside.mkdir()
    state2 = tmp_path / "state2"; state2.mkdir()
    (state2 / ".local").symlink_to(outside)
    with pytest.raises(OSError):
        write_home_files(state2, {".local/share/x": "{}"})
    assert not any(outside.rglob("x"))


# 5 secrets dir can never be the project
def test_project_containing_agentbox_config_refused(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("AGENTBOX_CONFIG_DIR", str(tmp_path / ".config/agentbox"))
    with pytest.raises(ValueError, match="contains"):
        resolve(load_config(tmp_path / "none"), tmp_path, None, None, None)


# 6 one session per project and harness on microvm (its runtime dir is per project); bwrap and seatbelt
# run several at once (an orchestrator opens agents and terminals in one project)
def test_second_session_on_same_project_refused_on_microvm_only(tmp_path, monkeypatch):
    from agentbox.session import session_lock
    monkeypatch.setenv("HOME", str(tmp_path / "h"))
    (tmp_path / "p").mkdir()
    vm = resolve(load_config(tmp_path / "none"), tmp_path / "p", None, "microvm", None)
    with session_lock(vm):
        with pytest.raises(RuntimeError, match="already running"):
            with session_lock(vm):
                pass
    bw = resolve(load_config(tmp_path / "none"), tmp_path / "p", None, "bwrap", None)
    with session_lock(bw), session_lock(bw):
        with pytest.raises(RuntimeError, match="already running"):
            with session_lock(vm):
                pass
        with pytest.raises(RuntimeError, match="already running"):  # prefetch fills the cache alone
            with session_lock(bw, exclusive=True):
                pass


# 7 no Python build scripts during prefetch
def test_prefetch_python_has_no_build(tmp_path):
    p = tmp_path / "p"; p.mkdir()
    for n in ("uv.lock", "pyproject.toml", "requirements.txt"):
        (p / n).write_text("")
    for c in prefetch_commands(prefetch_files(p)):
        if c[0] == "uv":
            assert "--no-build" in c, c


# 8 the placeholder must be the whole credential
@pytest.mark.parametrize("value", [
    "Bearer FOREIGNTOKEN sk-ant-oat01-agentbox-placeholder",
    "Bearer sk-ant-oat01-agentbox-placeholderX",
    "sk-ant-oat01-agentbox-placeholder,foreign",
])
def test_placeholder_must_be_whole_credential(value):
    v = decide(Policy(("anthropic",), "registries"),
               Request("api.anthropic.com", "POST", "/", [("authorization", value)]), SECRETS, {})
    assert not v.allow


# 9 stale sockets from a crashed microvm session are removed
def test_microvm_prepare_removes_stale_sockets(tmp_path, monkeypatch):
    from agentbox.backends.microvm import prepare
    monkeypatch.setenv("HOME", str(tmp_path / "h"))
    (tmp_path / "p").mkdir()
    s = resolve(load_config(tmp_path / "none"), tmp_path / "p", None, "microvm", None)
    run = tmp_path / "run"; run.mkdir()
    (run / "work.sock").write_text("")
    ca = tmp_path / "ca.pem"; ca.write_text("C")
    prepare(s, run, tmp_path / "sock", ca, ["true"])
    assert not (run / "work.sock").exists()


# 10 no cookies to registries
def test_cookie_stripped_on_registry():
    v = decide(Policy(("anthropic",), "registries"),
               Request("github.com", "GET", "/x", [("Cookie", "user_session=attacker")]), SECRETS, {})
    assert v.allow and not any(k.lower() == "cookie" for k, _ in v.headers)


# Copilot token rewrite fails closed
def test_token_exchange_unparseable_fails_closed(tmp_path):
    a = addon(tmp_path, ("github-copilot",))
    f = tflow.tflow()
    f.request.host = "api.github.com"; f.request.headers["host"] = "api.github.com"
    f.request.path = "/copilot_internal/v2/token"
    a.request(f)
    f.response = tutils.tresp(status_code=200, content=b'not json "token": "tid=REAL"')
    a.response(f)
    assert b"tid=REAL" not in f.response.content


def test_empty_secret_refused(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTBOX_CONFIG_DIR", str(tmp_path))
    with pytest.raises(ValueError, match="empty"):
        secrets.store("anthropic", " \n")


# 5 the home seed is copied in, without symlinks, and never overrides the harness's own files
def test_home_seed_copies_files_not_symlinks(tmp_path):
    from agentbox.harness import HARNESSES, home_files_for
    from agentbox.session import seed_files, write_home_files
    seed = tmp_path / "seed"
    (seed / ".claude/skills/doc").mkdir(parents=True)
    (seed / ".claude/skills/doc/SKILL.md").write_text("# doc")
    (seed / ".local/share/opencode").mkdir(parents=True)
    (seed / ".local/share/opencode/auth.json").write_text("real-token")
    secret = tmp_path / "secret"; secret.write_text("s")
    (seed / "leak").symlink_to(secret)
    files = seed_files(seed)
    assert "leak" not in files and seed_files(None) == {} and seed_files(tmp_path / "missing") == {}
    state = tmp_path / "state"; state.mkdir()
    write_home_files(state, {**files, **home_files_for(HARNESSES["opencode"], None)})
    assert (state / ".claude/skills/doc/SKILL.md").read_text() == "# doc"
    assert "real-token" not in (state / ".local/share/opencode/auth.json").read_text()

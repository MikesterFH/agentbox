import json
import os
import shutil

import pytest

from agentbox import config_eval
from agentbox.config_eval import Build, ConfigError, build, eval_nearest, eval_project

needs_nix = pytest.mark.skipif(shutil.which("nix-instantiate") is None, reason="needs nix")


def test_no_project_file(tmp_path):
    assert eval_project(tmp_path) is None


def test_symlinked_project_file_refused(tmp_path):
    (tmp_path / "secret").write_text("x")
    (tmp_path / "agentbox.nix").symlink_to(tmp_path / "secret")
    with pytest.raises(ConfigError, match="agentbox.nix"):
        eval_project(tmp_path)


@needs_nix
def test_project_evaluates_with_placeholder(tmp_path):
    (tmp_path / "agentbox.nix").write_text('{ placeholder, ... }: { integrations.a.mcp.env.T = placeholder "a"; }')
    assert eval_project(tmp_path) == {"integrations": {"a": {"mcp": {"env": {"T": "agentbox-a-placeholder"}}}}}


@needs_nix
def test_project_cannot_read_host_files(tmp_path):
    (tmp_path / "agentbox.nix").write_text('{ ... }: { x = builtins.readFile /etc/passwd; }')
    with pytest.raises(ConfigError, match="agentbox.nix"):
        eval_project(tmp_path)


@needs_nix
def test_project_syntax_error_names_file(tmp_path):
    (tmp_path / "agentbox.nix").write_text("{ broken")
    with pytest.raises(ConfigError, match="agentbox.nix"):
        eval_project(tmp_path)


@needs_nix
def test_project_not_an_attrset(tmp_path):
    (tmp_path / "agentbox.nix").write_text("{ ... }: [ 1 ]")
    with pytest.raises(ConfigError, match="attribute set"):
        eval_project(tmp_path)


def _run_stub(monkeypatch, calls):
    class R:
        returncode = 0
        stdout = "/nix/store/out\n"
        stderr = ""

    def run(argv, **kw):
        calls.append(argv)
        return R()
    monkeypatch.setattr(config_eval.subprocess, "run", run)


def _env(monkeypatch, tmp_path):
    monkeypatch.setenv("AGENTBOX_NIX", "/nix/store/nixdir")
    monkeypatch.setenv("AGENTBOX_NIXPKGS", "/nix/store/pkgs")
    monkeypatch.setenv("AGENTBOX_MICROVM", "/nix/store/mv")
    monkeypatch.setenv("AGENTBOX_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.delenv("AGENTBOX_SESSION_BUILD", raising=False)


def test_build_command(tmp_path, monkeypatch):
    _env(monkeypatch, tmp_path)
    calls = []
    _run_stub(monkeypatch, calls)
    b = build(tmp_path, "bwrap", "strict")
    argv = calls[-1]
    assert argv[0] == "nix-build" and "/nix/store/nixdir/session.nix" in argv
    assert argv[argv.index("-A") + 1] == "env" and "vm" not in argv
    assert json.loads(argv[argv.index("projectJson") + 1]) is None
    assert argv[argv.index("globalConfig") + 1] == "null"
    assert argv[argv.index("defaultMode") + 1] == "strict"
    assert b == Build(out=b.out, vm=None, project=None) and str(b.out) == "/nix/store/out"


def test_build_microvm_and_global(tmp_path, monkeypatch):
    _env(monkeypatch, tmp_path)
    (tmp_path / "cfg").mkdir()
    (tmp_path / "cfg" / "config.nix").write_text("{}")
    calls = []
    _run_stub(monkeypatch, calls)
    b = build(tmp_path, "microvm", "registries")
    assert calls[0][calls[0].index("-A") + 1] == "env"
    assert any(c[c.index("-A") + 1] == "vm" and "/nix/store/mv" in c for c in calls)
    assert any(str(tmp_path / "cfg" / "config.nix") in c for c in calls)
    assert b.vm is not None


def test_build_roots_outputs_when_given_a_dir(tmp_path, monkeypatch):
    _env(monkeypatch, tmp_path)
    calls = []
    _run_stub(monkeypatch, calls)
    build(tmp_path, "microvm", "registries", root=tmp_path / "state")
    links = {c[c.index("-A") + 1]: c[c.index("--out-link") + 1] for c in calls}
    assert links == {"env": str(tmp_path / "state/session-env"), "vm": str(tmp_path / "state/session-vm")}
    assert all("--no-out-link" not in c for c in calls)


def test_build_seam_skips_nix_build(tmp_path, monkeypatch):
    _env(monkeypatch, tmp_path)
    monkeypatch.setenv("AGENTBOX_SESSION_BUILD", str(tmp_path / "out"))
    calls = []
    _run_stub(monkeypatch, calls)
    assert build(tmp_path, "bwrap", "registries").out == tmp_path / "out"
    assert calls == []


def test_build_failure_is_config_error(tmp_path, monkeypatch):
    _env(monkeypatch, tmp_path)

    class R:
        returncode = 1
        stdout = ""
        stderr = "error: boom"
    monkeypatch.setattr(config_eval.subprocess, "run", lambda *a, **k: R())
    with pytest.raises(ConfigError, match="boom"):
        build(tmp_path, "bwrap", "registries")


def test_policy_harness_names(tmp_path):
    (tmp_path / "harness").mkdir()
    (tmp_path / "policy.json").write_text('{"mode":"strict","integrations":[{"name":"b"},{"name":"a"}]}')
    (tmp_path / "harness" / "claude-code.json").write_text('{"args":[],"env":{},"skipped":[]}')
    b = Build(out=tmp_path, vm=None, project=None)
    assert b.policy["mode"] == "strict"
    assert b.harness("claude-code") == {"args": [], "env": {}, "skipped": []}

    assert [i["name"] for i in b.active("claude-code")] == ["b", "a"]


def test_active_filters_by_harness_and_skipped(tmp_path):
    (tmp_path / "harness").mkdir()
    ints = [{"name": "all"}, {"name": "cc", "harnesses": ["claude-code"]}, {"name": "sk"},
            {"name": "other", "harnesses": ["pi", "copilot"]}]
    (tmp_path / "policy.json").write_text(json.dumps({"mode": "registries", "integrations": ints}))
    for h in ("claude-code", "copilot"):
        (tmp_path / "harness" / f"{h}.json").write_text(json.dumps({"skipped": ["sk"] if h == "copilot" else []}))
    b = Build(out=tmp_path, vm=None, project=None)
    assert [i["name"] for i in b.active("claude-code")] == ["all", "cc", "sk"]
    assert [i["name"] for i in b.active("copilot")] == ["all", "other"]


@needs_nix
def test_subdirectory_uses_nearest_ancestor_file(tmp_path):
    (tmp_path / "agentbox.nix").write_text('{ ... }: { network.mode = "strict"; }')
    sub = tmp_path / "a" / "b"
    sub.mkdir(parents=True)
    assert eval_nearest(sub) == (tmp_path / "agentbox.nix", {"network": {"mode": "strict"}})
    (tmp_path / "a" / "agentbox.nix").write_text('{ ... }: { network.mode = "registries"; }')
    assert eval_nearest(sub) == (tmp_path / "a" / "agentbox.nix", {"network": {"mode": "registries"}})
    assert eval_project(sub) == {"network": {"mode": "registries"}}


def test_nearest_symlink_refused_even_with_valid_ancestor(tmp_path):
    (tmp_path / "agentbox.nix").write_text("{ ... }: { }")
    sub = tmp_path / "s"
    sub.mkdir()
    (sub / "agentbox.nix").symlink_to(tmp_path / "agentbox.nix")
    with pytest.raises(ConfigError, match="symlink"):
        eval_nearest(sub)


@needs_nix
def test_build_records_the_file_used(tmp_path, monkeypatch):
    _env(monkeypatch, tmp_path)
    monkeypatch.setenv("AGENTBOX_SESSION_BUILD", str(tmp_path / "out"))
    (tmp_path / "agentbox.nix").write_text("{ ... }: { }")
    (tmp_path / "sub").mkdir()
    assert build(tmp_path / "sub", "bwrap", "registries").project_file == tmp_path / "agentbox.nix"


def test_placeholder_format_and_reserved_names_match_nix():
    import re
    from pathlib import Path

    from agentbox.rules import PLACEHOLDERS, placeholder
    src = Path(__file__).parent.parent / "nix" / "config-lib.nix"
    if not src.is_file():
        pytest.skip("nix/ not in the test source")
    text = src.read_text()
    fmt = re.search(r'placeholder = name: "(.*?)";', text).group(1)
    reserved = re.search(r"reserved = \[(.*?)\];", text).group(1).replace('"', "").split()
    assert fmt.replace("${name}", "x-y") == placeholder("x-y") == "agentbox-x-y-placeholder"
    assert config_eval._EXPR.count('"agentbox-${n}-placeholder"') == 1  # the eval'd project's placeholder
    assert sorted(reserved) == sorted(PLACEHOLDERS)


def test_fifo_and_directory_refused(tmp_path):
    os.mkfifo(tmp_path / "agentbox.nix")
    with pytest.raises(ConfigError, match="agentbox.nix"):
        eval_project(tmp_path)
    d = tmp_path / "d"
    d.mkdir()
    (d / "agentbox.nix").mkdir()
    with pytest.raises(ConfigError, match="agentbox.nix"):
        eval_project(d)


@needs_nix
def test_nix_path_not_readable(tmp_path, monkeypatch):
    h = tmp_path / "h"
    h.mkdir()
    (h / "secret").write_text("TOPSECRET")
    monkeypatch.setenv("NIX_PATH", f"h={h}")
    p = tmp_path / "p"
    p.mkdir()
    (p / "agentbox.nix").write_text("{ ... }: { x = builtins.readFile <h/secret>; }")
    with pytest.raises(ConfigError, match="agentbox.nix") as e:
        eval_project(p)
    assert "TOPSECRET" not in str(e.value)


@needs_nix
def test_eval_timeout(tmp_path, monkeypatch):
    monkeypatch.setattr(config_eval, "EVAL_TIMEOUT", 2)
    (tmp_path / "agentbox.nix").write_text("{ ... }: { x = builtins.genList (x: x) 100000000; }")
    with pytest.raises(ConfigError, match="took longer than 2s"):
        eval_project(tmp_path)


@needs_nix
@pytest.mark.parametrize("expr", [
    "./.",
    'derivation { name = "x"; system = "x"; builder = "x"; }',
    'builtins.toFile "x" "y"',
    "{ a = [ (x: x) ]; }",
])
def test_non_data_rejected(tmp_path, expr):
    (tmp_path / "agentbox.nix").write_text("{ ... }: { x = %s; }" % expr)
    with pytest.raises(ConfigError, match="agentbox.nix"):
        eval_project(tmp_path)


def _tpl(name):
    from importlib.resources import files
    return files("agentbox").joinpath("templates", name).read_text()


def _eval_expr(expr):
    import subprocess
    r = subprocess.run(["nix-instantiate", "--eval", "--strict", "--json", "--expr", expr],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


@needs_nix
def test_templates_evaluate_to_empty(tmp_path):
    (tmp_path / "t.nix").write_text(_tpl("config.nix"))
    assert _eval_expr(f"import {tmp_path}/t.nix {{ pkgs = null; placeholder = n: n; }}") == {}
    (tmp_path / "agentbox.nix").write_text(_tpl("agentbox.nix"))
    assert eval_project(tmp_path) == {}


@needs_nix
def test_project_template_examples_evaluate_when_uncommented(tmp_path):
    body = "\n".join(l[4:] if l.startswith("  # ") else l for l in _tpl("agentbox.nix").splitlines())
    (tmp_path / "agentbox.nix").write_text(body)
    got = eval_project(tmp_path)
    assert {"azure-devops", "wix", "superpowers"} == set(got["integrations"]) and got["packages"] == ["cmake", "gcc"]


def test_foreign_owner_refused(tmp_path, monkeypatch):
    (tmp_path / "agentbox.nix").write_text("{ ... }: { }")
    sub = tmp_path / "s"
    sub.mkdir()
    monkeypatch.setattr(config_eval.os, "getuid", lambda: os.stat(tmp_path).st_uid + 4242)
    with pytest.raises(ConfigError, match="owned by uid"):
        eval_nearest(sub)

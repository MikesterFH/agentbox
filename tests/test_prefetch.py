import pytest

from agentbox.backends.bwrap import bwrap_argv
from agentbox.config import load_config, resolve
from agentbox.prefetch import MANIFESTS, prefetch_commands, prefetch_files


@pytest.fixture
def project(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    p = tmp_path / "proj"
    (p / "src").mkdir(parents=True)
    for f in ("package.json", "package-lock.json", "uv.lock", "pyproject.toml", "requirements-dev.txt"):
        (p / f).write_text("{}")
    (p / "src/secret.py").write_text("KEY = 1")
    (p / ".env").write_text("TOKEN=x")
    return p


def test_only_lockfiles_and_manifests(project):
    names = sorted(f.name for f in prefetch_files(project))
    assert names == ["package-lock.json", "package.json", "pyproject.toml", "requirements-dev.txt", "uv.lock"]
    assert all(n in MANIFESTS or n.startswith("requirements") for n in names)


def test_prefetch_argv_mounts_no_source(project):
    s = resolve(load_config(project / "none"), project, None, "bwrap", "strict")
    argv = bwrap_argv(s, project.parent / "sock", project.parent / "ca", [], ["true"], work_files=prefetch_files(project),
                      cache=s.state_dir.parent / "cache", cache_writable=True)
    mounted = [argv[i + 1] for i, a in enumerate(argv) if a in ("--bind", "--ro-bind") and argv[i + 1].startswith(str(project))]
    assert sorted(mounted) == sorted(str(f) for f in prefetch_files(project))
    assert str(project) not in mounted


def test_install_scripts_disabled(project):
    cmds = prefetch_commands(prefetch_files(project))
    assert any(c[:2] == ["npm", "ci"] and "--ignore-scripts" in c for c in cmds)
    assert any(c[:2] == ["uv", "sync"] for c in cmds)


def test_strict_run_uses_cache_offline(project):
    s = resolve(load_config(project / "none"), project, None, "bwrap", "strict")
    argv = bwrap_argv(s, project / "sock", project / "ca", [], ["true"], cache=s.state_dir.parent / "cache")
    env = {argv[i + 1]: argv[i + 2] for i, a in enumerate(argv) if a == "--setenv"}
    assert env["npm_config_offline"] == "true" and env["UV_OFFLINE"] == "1"
    assert env["npm_config_cache"] == "/cache/npm" and env["UV_CACHE_DIR"] == "/cache/uv"
    i = argv.index("--overlay-src")
    assert argv[i + 1] == str(s.state_dir.parent / "cache") and argv[i + 2:i + 4] == ["--tmp-overlay", "/cache"]

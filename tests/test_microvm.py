import dataclasses
from pathlib import Path

from agentbox.config_eval import Build

import pytest

from agentbox import secrets
from agentbox.backends.microvm import MicrovmError, microvm_cmd, prepare
from agentbox.config import load_config, resolve


@pytest.fixture
def setup(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".ssh").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("AGENTBOX_CONFIG_DIR", str(home / ".config/agentbox"))
    monkeypatch.delenv("AGENTBOX_VM_RUNNER", raising=False)
    monkeypatch.setenv("AGENTBOX_VIRTIOFSD", "/nix/store/y-virtiofsd/bin/virtiofsd")
    project = home / "dev/customer"; project.mkdir(parents=True)
    secrets.store("anthropic", "sk-ant-oat01-REALSECRET")
    ca = tmp_path / "ca.pem"; ca.write_text("CERT")
    s = resolve(load_config(home / "none"), project, None, "microvm", None)
    env = tmp_path / "env"; (env / "harness").mkdir(parents=True)
    for h in ("claude-code", "copilot", "opencode", "pi"):
        (env / "harness" / f"{h}.json").write_text('{"args": [], "env": {}, "skipped": []}')
    s = dataclasses.replace(s, build=Build(env, Path("/nix/store/x-microvm-agentbox"), None))
    return home, s, ca, tmp_path / "run"


def shared_dirs(cmds):
    return {a.split("=", 1)[1] for c in cmds["virtiofsd"] for a in c if a.startswith("--shared-dir=")}


def test_shares_only_project_state_and_runtime(setup):
    home, s, ca, run = setup
    cmds = microvm_cmd(s, run)
    assert shared_dirs(cmds) == {str(s.project), str(s.state_dir)}
    assert cmds["runner"] == ["/nix/store/x-microvm-agentbox/bin/microvm-run"]


def test_runtime_dir_holds_placeholders_only(setup):
    home, s, ca, run = setup
    prepare(s, run, home / "proxy.sock", ca, ["claude"])
    files = s.state_dir / ".agentbox"
    text = "".join(p.read_text() for p in files.iterdir() if p.is_file())
    assert "REALSECRET" not in text and "sk-ant-oat01-agentbox-placeholder" in text
    assert (files / "ca.pem").read_text() == "CERT"
    assert (run / "notify.vsock_8080").resolve() == (home / "proxy.sock").resolve()


def test_cmd_is_quoted(setup):
    home, s, ca, run = setup
    prepare(s, run, home / "proxy.sock", ca, ["bash", "-c", "echo 'a b'; exit 3"])
    start = (s.state_dir / ".agentbox/start").read_text()
    assert "'echo '\"'\"'a b'\"'\"'; exit 3'" in start


def test_strict_mode_not_yet(setup):
    home, s, ca, run = setup
    strict = dataclasses.replace(resolve(load_config(home / "none"), s.project, None, "microvm", "strict"), build=s.build)
    with pytest.raises(MicrovmError, match="--backend bwrap"):
        microvm_cmd(strict, run)


def test_no_vm_in_build_errors(setup):
    home, s, ca, run = setup
    for build in (None, Build(Path("/nix/store/x-env"), None, None)):
        with pytest.raises(MicrovmError, match="no microVM image was built"):
            microvm_cmd(dataclasses.replace(s, build=build), run)


def test_runner_env_overrides_build(setup, monkeypatch):
    home, s, ca, run = setup
    monkeypatch.setenv("AGENTBOX_VM_RUNNER", "/x/override")
    assert microvm_cmd(s, run)["runner"] == ["/x/override/bin/microvm-run"]


def test_guest_sees_the_project_at_its_host_path(setup):
    home, s, ca, run = setup
    s = dataclasses.replace(s, project=home / "dev/my project")
    prepare(s, run, home / "proxy.sock", ca, ["pwd"])
    start = (s.state_dir / ".agentbox/start").read_text()
    q = f"'{s.project}'"
    assert f"mkdir -p {q}\n/run/current-system/sw/bin/mount --bind /work {q}\ncd {q}\n" in start
    assert start.index("mount --bind") < start.index("pwd")

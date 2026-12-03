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
    monkeypatch.setenv("AGENTBOX_VM_RUNNER", "/nix/store/x-microvm-agentbox")
    monkeypatch.setenv("AGENTBOX_VIRTIOFSD", "/nix/store/y-virtiofsd/bin/virtiofsd")
    project = home / "dev/customer"; project.mkdir(parents=True)
    secrets.store("anthropic", "sk-ant-oat01-REALSECRET")
    ca = tmp_path / "ca.pem"; ca.write_text("CERT")
    s = resolve(load_config(home / "none"), project, None, "microvm", None)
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
    strict = resolve(load_config(home / "none"), s.project, None, "microvm", "strict")
    with pytest.raises(MicrovmError, match="--backend bwrap"):
        microvm_cmd(strict, run)


def test_no_runner_packaged(setup, monkeypatch):
    home, s, ca, run = setup
    monkeypatch.delenv("AGENTBOX_VM_RUNNER")
    with pytest.raises(MicrovmError, match="--backend bwrap"):
        microvm_cmd(s, run)

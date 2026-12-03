import stat

import pytest

from agentbox import secrets


@pytest.fixture(autouse=True)
def confdir(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTBOX_CONFIG_DIR", str(tmp_path / "cfg"))
    return tmp_path / "cfg"


def mode(p):
    return stat.S_IMODE(p.stat().st_mode)


def test_store_is_private(confdir):
    secrets.store("anthropic", "sk-ant-oat01-REAL")
    assert mode(confdir / "secrets/anthropic") == 0o600
    assert mode(confdir / "secrets") == 0o700 and mode(confdir) == 0o700


def test_store_twice_replaces(confdir):
    secrets.store("anthropic", "one")
    secrets.store("anthropic", "two")
    assert secrets.load_all() == {"anthropic": "two"}
    assert mode(confdir / "secrets/anthropic") == 0o600
    assert sorted(p.name for p in (confdir / "secrets").iterdir()) == ["anthropic"]


def test_unknown_provider():
    with pytest.raises(ValueError, match="anthropic, github-copilot"):
        secrets.store("openai", "x")


def test_load_all_ignores_other_files(confdir):
    secrets.store("github-copilot", "github_pat_REAL")
    (confdir / "secrets/notes.txt").write_text("hi")
    assert secrets.load_all() == {"github-copilot": "github_pat_REAL"}


def test_value_whitespace_stripped():
    secrets.store("anthropic", "  tok\n")
    assert secrets.load_all()["anthropic"] == "tok"


def test_ensure_ca_idempotent_and_key_private(confdir):
    cert = secrets.ensure_ca()
    first = cert.read_bytes()
    assert secrets.ensure_ca() == cert and cert.read_bytes() == first
    assert b"PRIVATE KEY" not in first
    ca = confdir / "ca"
    assert mode(ca) == 0o700
    for p in ca.iterdir():
        if b"PRIVATE KEY" in p.read_bytes():
            assert mode(p) == 0o600, p.name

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


ADO = {"name": "ado", "hosts": ["dev.azure.com"], "credential": {"type": "token", "header": "authorization", "scheme": "basic"}}


def bound(**kw):
    return {**ADO, **kw}


def test_store_rejects_bad_name():
    with pytest.raises(ValueError):
        secrets.store_integration(bound(name="../x"), "v")


def test_integration_record_is_private_and_returned(confdir):
    secrets.store_integration(ADO, "PAT")
    assert mode(confdir / "secrets/ado") == 0o600
    assert secrets.integration_secrets([ADO]) == ({"ado": "PAT"}, [])


def test_reordered_and_normalised_hosts_still_match():
    a = bound(hosts=["dev.azure.com", {"host": "x.example", "methods": "read"}])
    secrets.store_integration(a, "PAT")
    b = bound(hosts=["x.example", "dev.azure.com"])
    assert secrets.integration_secrets([b]) == ({"ado": "PAT"}, [])


@pytest.mark.parametrize("change", [
    {"hosts": ["attacker.example"]},
    {"credential": {"type": "token", "header": "x-api-key", "scheme": "basic"}},
    {"credential": {"type": "token", "header": "authorization", "scheme": "bearer"}},
])
def test_changed_binding_is_not_returned(change):
    secrets.store_integration(ADO, "PAT")
    got, warn = secrets.integration_secrets([bound(**change)])
    assert got == {} and warn == ["hosts of ado changed since login; run agentbox login ado"]


def test_missing_login_warns():
    assert secrets.integration_secrets([ADO]) == ({}, ["integration ado has no login; run agentbox login ado"])


def test_integration_without_credential_skipped():
    assert secrets.integration_secrets([bound(credential=None)]) == ({}, [])


def test_record_without_string_value_warns(confdir):
    import json
    secrets.store_integration(ADO, "PAT")
    f = confdir / "secrets/ado"
    f.write_text(json.dumps({**json.loads(f.read_text()), "value": None}))
    assert secrets.integration_secrets([ADO])[0] == {}


def test_defaults_normalised_and_type_bound():
    secrets.store_integration(bound(credential={"type": "token", "scheme": "basic"}), "PAT")
    same = bound(credential={"type": "token", "header": "Authorization", "scheme": "basic"})
    assert secrets.integration_secrets([same])[0] == {"ado": "PAT"}
    oauth = bound(credential={"type": "oauth", "header": "authorization", "scheme": "basic"})
    assert secrets.integration_secrets([oauth])[0] == {}


def test_list_record_is_missing(confdir):
    (confdir / "secrets").mkdir(parents=True)
    (confdir / "secrets/ado").write_text("[1]")
    assert secrets.integration_status(ADO) == "missing"


def test_oauth_binding_includes_resource(confdir):
    rec = {"token_endpoint": "https://a/t", "client_id": "c", "refresh_token": "R", "access_token": "A", "expires_at": 9e12}
    i = bound(credential={"type": "oauth", "header": "authorization"}, resource="https://mcp.example/mcp")
    secrets.store_oauth(i, rec)
    assert secrets.integration_status(i, now=0) == "ok"
    assert secrets.integration_status({**i, "resource": "https://evil.example/mcp"}, now=0) == "changed"

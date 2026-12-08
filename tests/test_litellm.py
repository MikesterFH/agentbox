"""LiteLLM as a third provider for pi and opencode (claude-code stays on its subscription)."""
import io
import json
import ssl

import pytest

from agentbox import cli, litellm
from agentbox.config import load_config, resolve
from agentbox.harness import HARNESSES, home_files_for
from agentbox.rules import PLACEHOLDERS, Policy, Request, decide

LL = {"url": "https://litellm.corp.example", "models": ["gpt-4o", "claude-sonnet"]}
SECRETS = {"litellm": "sk-REAL-virtual-key", "github-copilot": "github_pat_REAL"}


def req(host, method="POST", headers=()):
    return Request(host=host, method=method, path="/v1/chat/completions", headers=list(headers))


# --- rules -----------------------------------------------------------------
def test_litellm_host_allowed_with_placeholder_swapped():
    p = Policy(("github-copilot", "litellm"), "strict", litellm_host="litellm.corp.example")
    v = decide(p, req("litellm.corp.example", headers=[("Authorization", f"Bearer {PLACEHOLDERS['litellm']}")]), SECRETS, {})
    assert v.allow and ("Authorization", "Bearer sk-REAL-virtual-key") in v.headers


def test_litellm_foreign_key_blocked():
    p = Policy(("litellm",), "strict", litellm_host="litellm.corp.example")
    v = decide(p, req("litellm.corp.example", headers=[("Authorization", "Bearer sk-attacker")]), SECRETS, {})
    assert not v.allow


def test_litellm_host_blocked_without_the_provider():
    p = Policy(("github-copilot",), "strict", litellm_host="litellm.corp.example")
    assert not decide(p, req("litellm.corp.example"), SECRETS, {}).allow


def test_other_hosts_never_get_the_litellm_key():
    p = Policy(("litellm",), "registries", litellm_host="litellm.corp.example")
    v = decide(p, req("evil.example", headers=[("Authorization", f"Bearer {PLACEHOLDERS['litellm']}")]), SECRETS, {})
    assert not v.allow


# --- harness files ---------------------------------------------------------
def test_pi_and_opencode_offer_copilot_and_litellm_claude_does_not():
    assert HARNESSES["pi"].providers == ("github-copilot", "litellm")
    assert HARNESSES["opencode"].providers == ("github-copilot", "litellm")
    assert HARNESSES["claude-code"].providers == ("anthropic",)


def test_pi_models_json_lists_litellm_models_with_placeholder():
    f = json.loads(home_files_for(HARNESSES["pi"], LL)[".pi/agent/models.json"])
    prov = f["providers"]["litellm"]
    assert prov["baseUrl"] == "https://litellm.corp.example/v1"
    assert prov["api"] == "openai-completions" and prov["apiKey"] == PLACEHOLDERS["litellm"]
    assert [m["id"] for m in prov["models"]] == LL["models"]


def _oc_session(tmp_path, litellm):
    from agentbox.config import Session
    out = tmp_path / "out"; (out / "harness").mkdir(parents=True)
    (tmp_path / "oc.json").write_text(json.dumps({"mcp": {"servers": {"ado": {"type": "local"}}}}))
    (out / "harness/opencode.json").write_text(json.dumps(
        {"args": [], "env": {"OPENCODE_CONFIG": str(tmp_path / "oc.json")}, "skipped": []}))
    from agentbox.config_eval import Build
    return Session(tmp_path, HARNESSES["opencode"], "bwrap", "registries", tmp_path / "st", litellm,
                   build=Build(out, None, None))


def test_opencode_litellm_merged_into_config_content(tmp_path):
    from agentbox.harness import runtime_env
    env = runtime_env(_oc_session(tmp_path, LL))
    conf = json.loads(env["OPENCODE_CONFIG_CONTENT"])
    prov = conf["provider"]["litellm"]
    assert conf["mcp"]["servers"]["ado"] == {"type": "local"}
    assert prov["npm"] == "@ai-sdk/openai-compatible"
    assert prov["options"] == {"baseURL": "https://litellm.corp.example/v1", "apiKey": PLACEHOLDERS["litellm"]}
    assert set(prov["models"]) == set(LL["models"])
    assert env["OPENCODE_CONFIG"] == str(tmp_path / "oc.json")
    assert ".local/share/opencode/auth.json" in home_files_for(HARNESSES["opencode"], LL)  # Copilot stays


def test_no_litellm_no_litellm_files():
    assert ".pi/agent/models.json" not in home_files_for(HARNESSES["pi"], None)
    assert ".config/opencode/opencode.json" not in home_files_for(HARNESSES["opencode"], LL)  # never in the home: it is neutralised


# --- config ----------------------------------------------------------------
def test_config_reads_litellm(tmp_path):
    c = tmp_path / "config.json"
    c.write_text(json.dumps({"litellm": {"url": "https://litellm.corp.example", "caFile": "/ca.pem"}}))
    assert load_config(c).litellm == {"url": "https://litellm.corp.example", "caFile": "/ca.pem"}


def test_config_drops_trailing_v1(tmp_path):
    c = tmp_path / "config.json"
    c.write_text(json.dumps({"litellm": {"url": "https://litellm.corp.example/v1/"}}))
    assert load_config(c).litellm == {"url": "https://litellm.corp.example"}


# --- model list and CA bundle ---------------------------------------------
def test_fetch_models_sends_real_key_and_reads_ids():
    seen = {}

    def opener(r, timeout, context):
        seen["url"], seen["auth"] = r.full_url, r.get_header("Authorization")
        # same leniency as the proxy (company CAs often lack key usage), chain still verified
        assert not context.verify_flags & ssl.VERIFY_X509_STRICT and context.verify_mode == ssl.CERT_REQUIRED
        return io.BytesIO(json.dumps({"data": [{"id": "gpt-4o"}, {"id": "claude-sonnet"}]}).encode())

    assert litellm.fetch_models("https://litellm.corp.example/", "sk-REAL", None, opener=opener) == ["gpt-4o", "claude-sonnet"]
    assert seen == {"url": "https://litellm.corp.example/v1/models", "auth": "Bearer sk-REAL"}


def test_ca_bundle_appends_extra_ca(tmp_path):
    extra = tmp_path / "corp.pem"
    extra.write_text("-----CORP-----\n")
    out = litellm.ca_bundle([str(extra)], tmp_path / "bundle.pem")
    text = out.read_text()
    assert text.endswith("-----CORP-----\n") and "BEGIN CERTIFICATE" in text


# --- cli: which providers a session gets -----------------------------------
@pytest.fixture
def host(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("AGENTBOX_CONFIG_DIR", str(tmp_path / "cfg"))
    (tmp_path / "cfg").mkdir()
    (tmp_path / "p").mkdir()
    monkeypatch.setattr(cli, "HOST", "linux")  # run --backend bwrap below, also when built on a Mac
    return tmp_path


def _session(host, with_litellm=True):
    cfg = {"harnesses": ["pi"], "defaultHarness": "pi"}
    if with_litellm:
        cfg["litellm"] = {"url": "https://litellm.corp.example"}
    (host / "cfg/config.json").write_text(json.dumps(cfg))
    from agentbox.config import default_config_path
    return resolve(load_config(default_config_path()), host / "p", None, "bwrap", None)


def _login(host, provider, value):
    (host / "cfg/secrets").mkdir(exist_ok=True)
    (host / "cfg/secrets" / provider).write_text(value)


def test_active_both_logged_in(host, monkeypatch):
    _login(host, "github-copilot", "github_pat_REAL")
    _login(host, "litellm", "sk-REAL")
    monkeypatch.setattr(litellm, "fetch_models", lambda *a, **k: ["gpt-4o"])
    s, providers = cli.activate(_session(host))
    assert providers == ("github-copilot", "litellm") and s.litellm["models"] == ["gpt-4o"]


def test_active_litellm_unreachable_falls_back_to_copilot(host, monkeypatch, capsys):
    _login(host, "github-copilot", "github_pat_REAL")
    _login(host, "litellm", "sk-REAL")

    def down(*a, **k):
        raise OSError("no route")
    monkeypatch.setattr(litellm, "fetch_models", down)
    s, providers = cli.activate(_session(host))
    assert providers == ("github-copilot",) and s.litellm is None
    assert "litellm" in capsys.readouterr().err


def test_active_litellm_only(host, monkeypatch):
    _login(host, "litellm", "sk-REAL")
    monkeypatch.setattr(litellm, "fetch_models", lambda *a, **k: ["gpt-4o"])
    assert cli.activate(_session(host))[1] == ("litellm",)


def test_litellm_login_without_url_is_unused(host):
    _login(host, "github-copilot", "github_pat_REAL")
    _login(host, "litellm", "sk-REAL")
    s, providers = cli.activate(_session(host, with_litellm=False))
    assert providers == ("github-copilot",) and s.litellm is None


def test_no_login_at_all_names_both(host, capsys, monkeypatch):
    from test_cli import _stub_build
    _stub_build(monkeypatch, [])
    _session(host)
    assert cli.main(["run", "--backend", "bwrap", str(host / "p")]) != 0
    err = capsys.readouterr().err
    assert "agentbox login github-copilot" in err and "agentbox login litellm" in err


def test_unactivated_litellm_config_adds_nothing():
    # prefetch resolves a session without cli.activate: the config has no model list yet
    assert ".pi/agent/models.json" not in home_files_for(HARNESSES["pi"], {"url": "https://litellm.corp.example"})

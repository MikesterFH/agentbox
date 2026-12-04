import json

from mitmproxy.test import tflow, tutils

from agentbox.addon import Agentbox
from agentbox.rules import PLACEHOLDERS, Policy

SECRETS = {"github-copilot": "github_pat_REAL", "anthropic": "sk-ant-oat01-REAL"}


def flow(host, method="GET", path="/", headers=()):
    f = tflow.tflow()
    f.request.host = host
    f.request.headers["host"] = host
    f.request.method = method
    f.request.path = path
    for k, v in headers:
        f.request.headers.add(k, v)
    return f


def addon(tmp_path, providers=("github-copilot",)):
    return Agentbox(Policy(providers, "registries"), SECRETS, tmp_path / "proxy.log")


def test_blocked_flow_gets_403(tmp_path):
    f = flow("example.com", path="/x?secret=1")
    addon(tmp_path).request(f)
    assert f.response.status_code == 403
    assert f.response.headers["x-agentbox"] == "blocked"
    assert f.response.text.startswith("agentbox: host")
    assert (tmp_path / "proxy.log").read_text() == "BLOCK GET example.com/x\n"


def test_allowed_flow_swapped(tmp_path):
    f = flow("api.anthropic.com", "POST", "/v1/messages?beta=true",
             [("Authorization", "Bearer " + PLACEHOLDERS["anthropic"])])
    addon(tmp_path, ("anthropic",)).request(f)
    assert f.response is None
    assert f.request.headers["authorization"] == "Bearer sk-ant-oat01-REAL"
    assert (tmp_path / "proxy.log").read_text() == "ALLOW POST api.anthropic.com/v1/messages\n"


def test_token_exchange_minted_and_swapped_back(tmp_path):
    a = addon(tmp_path)
    f = flow("api.github.com", path="/copilot_internal/v2/token",
             headers=[("Authorization", "token " + PLACEHOLDERS["github-copilot"])])
    a.request(f)
    f.response = tutils.tresp(status_code=200, content=json.dumps({"token": "tid=REAL", "expires_at": 1}).encode())
    a.response(f)
    minted = json.loads(f.response.content)["token"]
    assert minted.startswith("agentbox-copilot-") and "REAL" not in f.response.text
    g = flow("api.individual.githubcopilot.com", "POST", "/chat/completions", [("Authorization", "Bearer " + minted)])
    a.request(g)
    assert g.response is None and g.request.headers["authorization"] == "Bearer tid=REAL"


def test_blocked_response_not_rewritten(tmp_path):
    a = addon(tmp_path)
    f = flow("api.github.com", "POST", "/copilot_internal/v2/token")
    a.request(f)
    a.response(f)
    assert f.response.status_code == 403


def test_from_env_loads_integration_secrets(tmp_path, monkeypatch):
    import json
    from agentbox import addon, secrets
    monkeypatch.setenv("AGENTBOX_CONFIG_DIR", str(tmp_path / "cfg"))
    ado = {"name": "ado", "hosts": ["dev.azure.com"], "credential": {"type": "token", "header": "authorization", "scheme": "basic"}}
    secrets.store_integration(ado, "PAT")
    monkeypatch.setenv("AGENTBOX_POLICY", json.dumps({"providers": [], "mode": "registries", "integrations": [ado]}))
    monkeypatch.setenv("AGENTBOX_LOG", str(tmp_path / "log"))
    assert addon.from_env().secrets["ado"] == "PAT"


def test_annotations_resolve():
    import typing
    assert typing.get_type_hints(Agentbox.__init__)["policy"] is Policy

import json
import threading
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from agentbox import addon, oauth, secrets
from agentbox.rules import Request, decide, placeholder, policy_from_json


class Stub:
    """Resource + authorization server in one, on 127.0.0.1."""

    def __init__(self, refresh_ok=True):
        self.posts, self.refresh_ok, stub = [], refresh_ok, self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def send(self, code, body, headers=()):
                self.send_response(code)
                for k, v in headers:
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(json.dumps(body).encode())

            def do_GET(self):
                b = stub.base
                if self.path == "/mcp":
                    return self.send(401, {}, [("WWW-Authenticate", f'Bearer resource_metadata="{b}/prm"')])
                if self.path == "/prm":
                    return self.send(200, {"authorization_servers": [b]})
                if self.path == "/.well-known/oauth-authorization-server":
                    return self.send(200, {"authorization_endpoint": b + "/authorize", "token_endpoint": b + "/token",
                                           "registration_endpoint": b + "/register"})
                self.send(404, {})

            def do_POST(self):
                raw = self.rfile.read(int(self.headers["Content-Length"])).decode()
                if self.path == "/register":
                    d = json.loads(raw)
                    stub.posts.append(("register", d))
                    return self.send(201, {"client_id": "cid"})
                d = {k: v[0] for k, v in urllib.parse.parse_qs(raw).items()}
                stub.posts.append(("token", d))
                if d["grant_type"] == "refresh_token":
                    if not stub.refresh_ok:
                        return self.send(400, {"error": "invalid_grant", "detail": d["refresh_token"]})
                    return self.send(200, {"access_token": "A2", "refresh_token": "R2", "expires_in": 3600})
                self.send(200, {"access_token": "A1", "refresh_token": "R1", "expires_in": 3600})

        self.srv = HTTPServer(("127.0.0.1", 0), H)
        self.base = f"http://127.0.0.1:{self.srv.server_port}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()


@pytest.fixture
def stub():
    s = Stub()
    yield s
    s.close()


@pytest.fixture(autouse=True)
def cfg(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTBOX_CONFIG_DIR", str(tmp_path / "cfg"))


def integ(stub):
    return {"name": "wix", "hosts": ["127.0.0.1"], "resource": stub.base + "/mcp",
            "credential": {"type": "oauth", "header": "authorization", "scheme": "bearer"}}


def browser(state_override=None):
    def go(url):
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
        assert q["code_challenge_method"] == ["S256"]
        cb = q["redirect_uri"][0] + "?" + urllib.parse.urlencode({"code": "CODE", "state": state_override or q["state"][0]})
        threading.Thread(target=lambda: urllib.request.urlopen(cb).read() if not state_override else _ignore(cb)).start()
    return go


def _ignore(cb):
    try:
        urllib.request.urlopen(cb)
    except Exception:
        pass


def test_login_discovers_registers_and_exchanges(stub):
    rec = oauth.login("wix", stub.base + "/mcp", open_browser=browser(), now=lambda: 1000.0)
    assert rec == {"token_endpoint": stub.base + "/token", "client_id": "cid", "refresh_token": "R1",
                   "access_token": "A1", "expires_at": 4600.0}
    reg = dict(stub.posts)["register"]
    assert reg["redirect_uris"][0].startswith("http://127.0.0.1:") and reg["redirect_uris"][0].endswith("/callback")
    tok = stub.posts[-1][1]
    assert tok["grant_type"] == "authorization_code" and tok["code"] == "CODE" and tok["code_verifier"]


def test_state_mismatch_rejected(stub):
    with pytest.raises(oauth.OAuthError, match="state"):
        oauth.login("wix", stub.base + "/mcp", open_browser=browser("evil"))
    assert not any(k == "token" for k, _ in stub.posts)


def test_non_https_endpoints_rejected():
    for u in ("http://evil.example/t", "ftp://x/y"):
        with pytest.raises(oauth.OAuthError):
            oauth._check_url(u, "token endpoint")
    oauth._check_url("https://ok.example/t", "x")
    oauth._check_url("http://localhost:1/t", "x")


def stored(stub, expires_at):
    i = integ(stub)
    secrets.store_oauth(i, {"token_endpoint": stub.base + "/token", "client_id": "cid", "refresh_token": "R1",
                            "access_token": "A1", "expires_at": expires_at})
    return i


def test_access_token_fresh_no_refresh(stub):
    i = stored(stub, 1000.0)
    assert oauth.access_token(i, 900.0) == "A1" and stub.posts == []


def test_access_token_refreshes_when_expiring(stub):
    i = stored(stub, 1000.0)
    assert oauth.access_token(i, 950.0) == "A2"
    assert stub.posts[-1][1]["grant_type"] == "refresh_token" and stub.posts[-1][1]["refresh_token"] == "R1"
    rec = secrets.read_oauth(i)  # rotated, still bound
    assert rec["refresh_token"] == "R2" and rec["expires_at"] == 4550.0


def test_binding_change_means_no_refresh(stub):
    i = stored(stub, 1000.0)
    moved = {**i, "hosts": ["evil.example"]}
    with pytest.raises(oauth.OAuthError):
        oauth.access_token(moved, 2000.0)
    assert stub.posts == []
    assert secrets.integration_secrets([moved])[1]


def decide_with(i, tmp_path):
    pol = policy_from_json({"providers": [], "mode": "registries", "integrations": [i]})
    s = addon.OAuthSecrets({}, [i])
    return decide(pol, Request("127.0.0.1", "GET", "/mcp", [("Authorization", f"Bearer {placeholder('wix')}")]), s, {})


def test_refresh_failure_blocks_request(stub, tmp_path, monkeypatch):
    stub.refresh_ok = False
    i = stored(stub, 0.0)
    v = decide_with(i, tmp_path)
    assert not v.allow and "not a placeholder" in v.reason
    assert all("R1" not in h for _, h in v.headers)


def test_decide_uses_access_token(stub, tmp_path):
    i = stored(stub, 4e9)
    v = decide_with(i, tmp_path)
    assert v.allow and ("Authorization", "Bearer A1") in v.headers


def test_concurrent_decides_refresh_once(stub):
    i = stored(stub, 0.0)
    out = []
    ts = [threading.Thread(target=lambda: out.append(oauth.access_token(i, 1.0))) for _ in range(5)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert out == ["A2"] * 5
    assert sum(1 for k, d in stub.posts if k == "token" and d["grant_type"] == "refresh_token") == 1


def test_record_never_in_logs(stub, tmp_path, capsys):
    stub.refresh_ok = False
    i = stored(stub, 0.0)
    pol = {"providers": [], "mode": "registries", "integrations": [i]}
    log = tmp_path / "proxy.log"
    a = addon.Agentbox(policy_from_json(pol), addon.OAuthSecrets({}, [i]), log)
    from mitmproxy.test import tflow, tutils
    f = tflow.tflow(req=tutils.treq(host="127.0.0.1", port=80, path=b"/mcp", headers=((b"host", b"127.0.0.1"), (b"authorization", f"Bearer {placeholder('wix')}".encode()))))
    a.request(f)
    assert f.response.status_code == 403
    seen = log.read_text() + capsys.readouterr().out + capsys.readouterr().err + f.response.text
    for tok in ("R1", "A1", "R2", "A2"):
        assert tok not in seen

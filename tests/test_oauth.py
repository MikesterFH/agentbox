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
        self.refresh_status, self.prm_resource, self.issuer = 400, None, None
        self.www_scope, self.prm_scopes, self.no_refresh = None, None, False
        self.refresh_error, self.fallback = "invalid_grant", False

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
                if self.path == "/.well-known/oauth-protected-resource" and stub.fallback:
                    return self.send(200, {"authorization_servers": [b], "resource": b})
                if self.path == "/mcp" and stub.fallback:
                    return self.send(401, {})
                if self.path == "/mcp":
                    return self.send(401, {}, [("WWW-Authenticate", f'Bearer resource_metadata="{b}/prm"' + (f' scope="{stub.www_scope}"' if stub.www_scope else ""))])
                if self.path == "/prm":
                    return self.send(200, {"authorization_servers": [b], "resource": stub.prm_resource or b + "/mcp",
                                                    **({"scopes_supported": stub.prm_scopes} if stub.prm_scopes else {})})
                if self.path == "/.well-known/oauth-authorization-server":
                    return self.send(200, {"issuer": stub.issuer or b, "authorization_endpoint": b + "/authorize", "token_endpoint": b + "/token",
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
                        return self.send(stub.refresh_status, {"error": stub.refresh_error, "detail": d["refresh_token"]})
                    return self.send(200, {"access_token": "A2", "refresh_token": "R2", "expires_in": 3600})
                self.send(200, {"access_token": "A1", "expires_in": 3600, **({} if stub.no_refresh else {"refresh_token": "R1"})})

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
    oauth._failed.clear()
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


def hit(cb):
    try:
        urllib.request.urlopen(cb).read()
    except Exception:
        pass


def browser_seq(*extra):
    """Open the URL, then hit the callback with each of `extra` query dicts ({'state': None} = the real state)."""
    def go(url):
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
        cb = q["redirect_uri"][0]

        def run():
            for e in extra:
                e = {k: (q["state"][0] if v is None else v) for k, v in e.items()}
                hit(cb + "?" + urllib.parse.urlencode(e))
        threading.Thread(target=run).start()
    return go


def test_wrong_state_is_ignored_not_fatal(stub):
    rec = oauth.login("wix", stub.base + "/mcp", open_browser=browser_seq({"code": "X", "state": "evil"}, {"code": "CODE", "state": None}))
    assert rec["access_token"] == "A1"
    assert stub.posts[-1][1]["code"] == "CODE"


def test_only_wrong_state_times_out(stub, monkeypatch):
    monkeypatch.setattr(oauth, "LOGIN_TIMEOUT", 1)
    with pytest.raises(oauth.OAuthError, match="timed out"):
        oauth.login("wix", stub.base + "/mcp", open_browser=browser_seq({"code": "X", "state": "evil"}))
    assert not any(k == "token" for k, _ in stub.posts)


def test_matching_state_error_fails_with_code(stub):
    with pytest.raises(oauth.OAuthError, match="access_denied") as e:
        oauth.login("wix", stub.base + "/mcp", open_browser=browser_seq({"error": "access_denied", "error_description": "SECRETDESC", "state": None}))
    assert "state mismatch" not in str(e.value) and "SECRETDESC" not in str(e.value)


def test_idle_connection_does_not_outlive_deadline(stub, monkeypatch):
    import socket
    import time
    monkeypatch.setattr(oauth, "LOGIN_TIMEOUT", 1)
    monkeypatch.setattr(oauth, "CONN_TIMEOUT", 0.5)
    socks = []

    def go(url):
        port = int(urllib.parse.urlsplit(urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)["redirect_uri"][0]).port)
        socks.append(socket.create_connection(("127.0.0.1", port)))  # sends nothing
    t0 = time.monotonic()
    with pytest.raises(oauth.OAuthError, match="timed out"):
        oauth.login("wix", stub.base + "/mcp", open_browser=go)
    assert time.monotonic() - t0 < 5


def test_discovery_prm_resource_must_match(stub):
    stub.prm_resource = "https://other.example/mcp"
    with pytest.raises(oauth.OAuthError, match="resource"):
        oauth.login("wix", stub.base + "/mcp", open_browser=browser())


def test_discovery_issuer_must_match(stub):
    stub.issuer = "https://other.example"
    with pytest.raises(oauth.OAuthError, match="issuer"):
        oauth.login("wix", stub.base + "/mcp", open_browser=browser())


def auth_query(stub, **kw):
    urls = []
    b = browser()
    oauth.login("wix", stub.base + "/mcp", open_browser=lambda u: (urls.append(u), b(u)), **kw)
    return urllib.parse.parse_qs(urllib.parse.urlsplit(urls[0]).query)


def test_scope_from_www_authenticate_over_prm(stub):
    stub.www_scope, stub.prm_scopes = "a b", ["c"]
    assert auth_query(stub)["scope"] == ["a b"]


def test_scope_from_prm_and_resource_sent(stub):
    stub.prm_scopes = ["read", "write"]
    assert auth_query(stub)["scope"] == ["read write"]
    assert stub.posts[-1][1]["resource"] == stub.base + "/mcp"


def test_login_without_refresh_token_ok_then_expiry_warns(stub):
    stub.no_refresh = True
    rec = oauth.login("wix", stub.base + "/mcp", open_browser=browser(), now=lambda: 1000.0)
    assert rec["refresh_token"] is None and rec["access_token"] == "A1"
    i = integ(stub)
    secrets.store_oauth(i, rec)
    with pytest.raises(oauth.OAuthError, match="expired; run agentbox login wix"):
        oauth.access_token(i, 1e9)
    assert not any(d.get("grant_type") == "refresh_token" for _, d in stub.posts if _ == "token")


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
    assert stub.posts[-1][1]["resource"] == stub.base + "/mcp"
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
    a.handle(f)
    assert f.response.status_code == 403
    seen = log.read_text() + capsys.readouterr().out + capsys.readouterr().err + f.response.text
    for tok in ("R1", "A1", "R2", "A2"):
        assert tok not in seen


def refreshes(stub):
    return sum(1 for k, d in stub.posts if k == "token" and d["grant_type"] == "refresh_token")


def test_dead_refresh_token_fails_fast_and_logs(stub, tmp_path):
    stub.refresh_ok = False  # 400 invalid_grant
    i = stored(stub, 0.0)
    log = tmp_path / "proxy.log"
    sec = addon.OAuthSecrets({}, [i], log)
    assert sec.get("wix") is None and sec.get("wix") is None and sec.get("wix") is None
    assert refreshes(stub) == 1
    assert "login of wix expired; run agentbox login wix" in log.read_text()
    assert "R1" not in log.read_text()


def test_transient_refresh_failure_backs_off(stub):
    stub.refresh_ok, stub.refresh_status = False, 503
    i = stored(stub, 0.0)
    for t in (1.0, 2.0, 10.0):
        with pytest.raises(oauth.OAuthError):
            oauth.access_token(i, t)
    assert refreshes(stub) == 1
    stub.refresh_ok = True
    assert oauth.access_token(i, 40.0) == "A2" and refreshes(stub) == 2


def test_rotation_by_another_process_skips_refresh(stub):
    import fcntl
    import os
    i = stored(stub, 0.0)
    lock = secrets.config_dir() / "secrets" / "wix.lock"
    assert oct(lock.stat().st_mode & 0o777) == "0o600" if lock.exists() else True
    fd = os.open(secrets.config_dir() / "secrets" / "wix.lock", os.O_CREAT | os.O_RDWR, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    out = []
    t = threading.Thread(target=lambda: out.append(oauth.access_token(i, 1.0)))
    t.start()
    t.join(0.5)
    assert t.is_alive() and not out  # waits on the cross-process lock
    secrets.store_oauth(i, {"token_endpoint": stub.base + "/token", "client_id": "cid", "refresh_token": "RX",
                            "access_token": "AX", "expires_at": 1e9})
    fcntl.flock(fd, fcntl.LOCK_UN)
    t.join(5)
    os.close(fd)
    assert out == ["AX"] and refreshes(stub) == 0


def test_no_login_vs_changed_warnings(stub):
    i = integ(stub)
    assert "has no login" in secrets.integration_secrets([i])[1][0]
    stored(stub, 1.0)
    assert "changed" in secrets.integration_secrets([{**i, "hosts": ["evil.example"]}])[1][0]
    assert secrets.integration_secrets([i])[1] == []


def test_fallback_prm_resource_is_the_origin(stub):
    stub.fallback = True
    assert oauth.login("wix", stub.base + "/mcp", open_browser=browser())["access_token"] == "A1"


def test_relogin_clears_dead_flag(stub):
    stub.refresh_ok = False
    i = stored(stub, 0.0)
    with pytest.raises(oauth.OAuthError):
        oauth.access_token(i, 1.0)
    secrets.store_oauth(i, {"token_endpoint": stub.base + "/token", "client_id": "cid", "refresh_token": "NEW",
                            "access_token": "AN", "expires_at": 1000.0})
    stub.refresh_ok = True
    assert oauth.access_token(i, 2000.0) == "A2"  # a fresh login's refresh token is tried
    assert stub.posts[-1][1]["refresh_token"] == "NEW"


def test_relogin_clears_transient_backoff(stub):
    stub.refresh_ok, stub.refresh_status = False, 503
    i = stored(stub, 0.0)
    with pytest.raises(oauth.OAuthError):
        oauth.access_token(i, 1000.0)
    secrets.store_oauth(i, {"token_endpoint": stub.base + "/token", "client_id": "cid", "refresh_token": "NEW",
                            "access_token": "AN", "expires_at": 1000.0})
    stub.refresh_ok = True
    assert oauth.access_token(i, 1010.0) == "A2"


def test_other_400_is_transient_and_code_logged(stub, tmp_path):
    stub.refresh_ok, stub.refresh_error = False, "invalid_scope"
    i = stored(stub, 0.0)
    log = tmp_path / "proxy.log"
    sec = addon.OAuthSecrets({}, [i], log)
    assert sec.get("wix") is None
    assert "invalid_scope" in log.read_text() and "expired" not in log.read_text() and "R1" not in log.read_text()
    stub.refresh_ok = True
    import time
    assert oauth.access_token(i, time.time() + 100) == "A2"  # backed off only 30 s, not dead


def test_store_login_waits_for_the_lock(stub):
    import fcntl
    import os
    i = integ(stub)
    rec = {"token_endpoint": stub.base + "/token", "client_id": "cid", "refresh_token": "R", "access_token": "A", "expires_at": 1.0}
    secrets.store_oauth(i, rec)  # creates the dir
    fd = os.open(secrets.config_dir() / "secrets" / "wix.lock", os.O_CREAT | os.O_RDWR, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    t = threading.Thread(target=lambda: oauth.store_login(i, {**rec, "access_token": "NEW"}))
    t.start()
    t.join(0.5)
    assert t.is_alive()
    fcntl.flock(fd, fcntl.LOCK_UN)
    t.join(5)
    os.close(fd)
    assert secrets.read_oauth(i)["access_token"] == "NEW"


def test_integration_status_structured(stub):
    names = {"name": "login", "hosts": ["h"], "credential": {"type": "token", "header": "authorization"}}
    assert secrets.integration_status(names) == "missing"
    secrets.store_integration(names, "T")
    assert secrets.integration_status(names) == "ok"
    assert secrets.integration_status({**names, "hosts": ["x"]}) == "changed"
    i = integ(stub)
    assert secrets.integration_status(i) == "missing"
    secrets.store_oauth(i, {"token_endpoint": "https://a/t", "client_id": "c", "refresh_token": None, "access_token": "A", "expires_at": 1000.0})
    assert secrets.integration_status(i, now=1e9) == "expired"
    assert secrets.integration_status(i, now=0.0) == "ok"


def test_invalid_expires_in_is_an_oauth_error(stub, monkeypatch):
    i = stored(stub, 0.0)
    monkeypatch.setattr(oauth, "_json", lambda *a, **k: {"access_token": "A2", "expires_in": "never"})
    with pytest.raises(oauth.OAuthError, match="invalid expires_in"):
        oauth.access_token(i, 1.0)

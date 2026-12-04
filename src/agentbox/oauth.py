"""OAuth for MCP integrations (RFC 9728, 8414, 7591, PKCE): the host logs in and refreshes; the sandbox sees a placeholder."""
import base64
import hashlib
import json
import re
import secrets as _rand
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer

from . import secrets

LOGIN_TIMEOUT = 300
_locks: dict[str, threading.Lock] = {}  # one refresh at a time per integration


class OAuthError(Exception):
    """Never carries a token or a response body."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


_opener = urllib.request.build_opener(_NoRedirect)


def _check_url(url: str, what: str) -> str:
    u = urllib.parse.urlsplit(str(url))
    if u.scheme == "https" or (u.scheme == "http" and u.hostname in ("127.0.0.1", "localhost")):
        return url
    raise OAuthError(f"{what} must be https: {u.scheme}://{u.hostname}")


def _call(url: str, what: str, data: dict | None = None, as_json=False, accept_401=False):
    _check_url(url, what)
    body = None
    headers = {"Accept": "application/json"}
    if data is not None:
        body = json.dumps(data).encode() if as_json else urllib.parse.urlencode(data).encode()
        headers["Content-Type"] = "application/json" if as_json else "application/x-www-form-urlencoded"
    try:
        with _opener.open(urllib.request.Request(url, body, headers), timeout=30) as r:
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        if accept_401 and e.code == 401:
            return 401, dict(e.headers), b""
        raise OAuthError(f"{what}: HTTP {e.code}") from None
    except (urllib.error.URLError, OSError) as e:
        raise OAuthError(f"{what}: unreachable") from None


def _json(url: str, what: str, **k) -> dict:
    try:
        d = json.loads(_call(url, what, **k)[2])
    except ValueError:
        raise OAuthError(f"{what}: not JSON") from None
    if not isinstance(d, dict):
        raise OAuthError(f"{what}: not a JSON object")
    return d


def _endpoint(meta: dict, key: str) -> str:
    return _check_url(meta.get(key) or "", key)


def discover(resource_url: str) -> dict:
    """The authorization server metadata of the resource."""
    _check_url(resource_url, "resource")
    status, headers, _ = _call(resource_url, "resource", accept_401=True)
    h = {k.lower(): v for k, v in headers.items()}.get("www-authenticate", "")
    m = re.search(r'resource_metadata="?([^",\s]+)', h)
    u = urllib.parse.urlsplit(resource_url)
    prm_url = m.group(1) if m else f"{u.scheme}://{u.netloc}/.well-known/oauth-protected-resource"
    prm = _json(prm_url, "protected resource metadata")
    servers = prm.get("authorization_servers")
    if not servers or not isinstance(servers[0], str):
        raise OAuthError("protected resource names no authorization server")
    a = urllib.parse.urlsplit(_check_url(servers[0], "authorization server"))
    meta_url = f"{a.scheme}://{a.netloc}/.well-known/oauth-authorization-server{a.path.rstrip('/')}"
    return _json(meta_url, "authorization server metadata")


def _wait_callback(server: HTTPServer, state: str) -> str:
    got: dict = {}

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            u = urllib.parse.urlsplit(self.path)
            q = urllib.parse.parse_qs(u.query)
            if u.path != "/callback":
                self.send_response(404)
                self.end_headers()
                return
            ok = q.get("state") == [state] and len(q.get("code", [])) == 1
            got["code" if ok else "bad"] = q["code"][0] if ok else True
            self.send_response(200 if ok else 400)
            self.end_headers()
            self.wfile.write(b"agentbox: you can close this tab.\n" if ok else b"agentbox: rejected.\n")

        def log_message(self, *a):
            pass

    server.RequestHandlerClass = H
    deadline = time.monotonic() + LOGIN_TIMEOUT
    while not got and time.monotonic() < deadline:
        server.timeout = max(deadline - time.monotonic(), 0.1)
        server.handle_request()
    if "code" not in got:
        raise OAuthError("state mismatch on the callback" if got else "login timed out")
    return got["code"]


def login(name: str, resource_url: str, open_browser=webbrowser.open, now=time.time) -> dict:
    meta = discover(resource_url)
    auth_ep, token_ep = _endpoint(meta, "authorization_endpoint"), _endpoint(meta, "token_endpoint")
    reg_ep = _endpoint(meta, "registration_endpoint")
    server = HTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler)
    try:
        redirect = f"http://127.0.0.1:{server.server_port}/callback"
        client_id = _json(reg_ep, "client registration", as_json=True, data={
            "client_name": f"agentbox {name}", "redirect_uris": [redirect], "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"], "token_endpoint_auth_method": "none"}).get("client_id")
        if not isinstance(client_id, str) or not client_id:
            raise OAuthError("client registration returned no client_id")
        verifier = _rand.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        state = _rand.token_urlsafe(24)
        url = auth_ep + ("&" if "?" in auth_ep else "?") + urllib.parse.urlencode({
            "response_type": "code", "client_id": client_id, "redirect_uri": redirect, "state": state,
            "code_challenge": challenge, "code_challenge_method": "S256", "resource": resource_url})
        print(f"agentbox: open this URL to log in to {name}:\n  {url}")
        open_browser(url)
        code = _wait_callback(server, state)
    finally:
        server.server_close()
    t = _json(token_ep, "token endpoint", data={
        "grant_type": "authorization_code", "code": code, "redirect_uri": redirect, "client_id": client_id,
        "code_verifier": verifier})
    if not t.get("access_token") or not t.get("refresh_token"):
        raise OAuthError("token endpoint returned no access and refresh token")
    return {"token_endpoint": token_ep, "client_id": client_id, "refresh_token": t["refresh_token"],
            "access_token": t["access_token"], "expires_at": now() + float(t.get("expires_in", 3600))}


def access_token(i: dict, now: float) -> str:
    """The integration's access token, refreshed (and the rotated record stored) when under 60 s remain."""
    with _locks.setdefault(i["name"], threading.Lock()):
        rec = secrets.read_oauth(i)  # binding checked before any refresh
        if rec is None:
            raise OAuthError(f"no valid login for {i['name']}")
        if rec["expires_at"] - now >= 60:
            return rec["access_token"]
        t = _json(_check_url(rec["token_endpoint"], "token endpoint"), "token refresh", data={
            "grant_type": "refresh_token", "refresh_token": rec["refresh_token"], "client_id": rec["client_id"]})
        if not t.get("access_token"):
            raise OAuthError("token refresh returned no access token")
        rec = {**rec, "access_token": t["access_token"], "refresh_token": t.get("refresh_token") or rec["refresh_token"],
               "expires_at": now + float(t.get("expires_in", 3600))}
        secrets.store_oauth(i, rec)
        return rec["access_token"]

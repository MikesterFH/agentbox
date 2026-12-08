"""OAuth for MCP integrations (RFC 9728, 8414, 7591, PKCE): the host logs in and refreshes; the sandbox sees a placeholder."""
import base64
import fcntl
import hashlib
import json
import os
import re
import secrets as _rand
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer

from . import secrets

LOGIN_TIMEOUT = 300
CONN_TIMEOUT = 10  # an idle connection to the redirect listener
HTTP_TIMEOUT = 10
RETRY_AFTER = 30  # seconds before a transient refresh failure is retried
# name -> (retry not before, message, permanent, the refresh token that failed); a re-login brings a different one
_failed: dict[str, tuple[float, str, bool, str]] = {}


class OAuthError(Exception):
    """Never carries a token or a response body."""

    def __init__(self, msg: str, permanent: bool = False):
        super().__init__(msg)
        self.permanent = permanent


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
        with _opener.open(urllib.request.Request(url, body, headers), timeout=HTTP_TIMEOUT) as r:
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        if accept_401 and e.code == 401:
            return 401, dict(e.headers), b""
        try:
            code = re.sub(r"[^A-Za-z0-9_]", "", str(json.loads(e.read(4096)).get("error", "")))[:40]
        except (ValueError, AttributeError, OSError):
            code = ""
        dead = (e.code, code) in ((400, "invalid_grant"), (401, "invalid_client"))
        raise OAuthError(f"{what}: HTTP {e.code} {code}".rstrip(), permanent=dead) from None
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


def _expires_at(t: dict, now: float) -> float:
    try:
        return now + float(t.get("expires_in", 3600))
    except (TypeError, ValueError):
        raise OAuthError("token endpoint returned an invalid expires_in") from None


def _endpoint(meta: dict, key: str) -> str:
    return _check_url(meta.get(key) or "", key)


def discover(resource_url: str) -> tuple[dict, str | None]:
    """(authorization server metadata, scope to request) of the resource, validated per RFC 9728 and 8414."""
    _check_url(resource_url, "resource")
    status, headers, _ = _call(resource_url, "resource", accept_401=True)
    h = {k.lower(): v for k, v in headers.items()}.get("www-authenticate", "")
    m = re.search(r'resource_metadata="?([^",\s]+)', h)
    sc = re.search(r'scope="([^"]*)"', h)
    u = urllib.parse.urlsplit(resource_url)
    prm_url = m.group(1) if m else f"{u.scheme}://{u.netloc}/.well-known/oauth-protected-resource"
    prm = _json(prm_url, "protected resource metadata")
    ok = {resource_url.rstrip("/")} | (set() if m else {f"{u.scheme}://{u.netloc}"})  # RFC 9728 3.3: the origin for the well-known fallback
    if str(prm.get("resource", "")).rstrip("/") not in ok:
        raise OAuthError("protected resource metadata names a different resource than the one asked for")
    servers = prm.get("authorization_servers")
    if not servers or not isinstance(servers[0], str):
        raise OAuthError("protected resource names no authorization server")
    a = urllib.parse.urlsplit(_check_url(servers[0], "authorization server"))
    meta_url = f"{a.scheme}://{a.netloc}/.well-known/oauth-authorization-server{a.path.rstrip('/')}"
    meta = _json(meta_url, "authorization server metadata")
    if str(meta.get("issuer", "")).rstrip("/") != servers[0].rstrip("/"):
        raise OAuthError("authorization server metadata issuer does not match the authorization server")
    scopes = prm.get("scopes_supported")
    scope = sc.group(1) if sc and sc.group(1) else (" ".join(scopes) if isinstance(scopes, list) and scopes else None)
    return meta, scope


def _wait_callback(server: HTTPServer, state: str) -> str:
    got: dict = {}

    class H(BaseHTTPRequestHandler):
        timeout = CONN_TIMEOUT

        def do_GET(self):
            u = urllib.parse.urlsplit(self.path)
            q = urllib.parse.parse_qs(u.query)
            ok = u.path == "/callback" and q.get("state") == [state]
            if ok and len(q.get("code", [])) == 1 and "error" not in q:
                got["code"] = q["code"][0]
            elif ok and "error" in q:
                got["error"] = re.sub(r"[^A-Za-z0-9_.-]", "", q["error"][0])[:64] or "error"
            else:
                ok = False  # wrong state or path: not ours, keep waiting
            self.send_response(200 if ok else 400)
            self.end_headers()
            self.wfile.write(b"agentbox: you can close this tab.\n" if ok else b"agentbox: rejected.\n")

        def log_message(self, *a):
            pass

    server.RequestHandlerClass = H
    deadline = time.monotonic() + LOGIN_TIMEOUT
    while not got and time.monotonic() < deadline:
        server.timeout = min(max(deadline - time.monotonic(), 0.05), 1)
        server.handle_request()
    if "error" in got:
        raise OAuthError(f"the authorization server refused the login: {got['error']}")
    if "code" not in got:
        raise OAuthError("login timed out")
    return got["code"]


def login(name: str, resource_url: str, open_browser=webbrowser.open, now=time.time) -> dict:
    meta, scope = discover(resource_url)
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
            "code_challenge": challenge, "code_challenge_method": "S256", "resource": resource_url,
            **({"scope": scope} if scope else {})})
        print(f"agentbox: open this URL to log in to {name}:\n  {url}")
        open_browser(url)
        code = _wait_callback(server, state)
    finally:
        server.server_close()
    t = _json(token_ep, "token endpoint", data={
        "grant_type": "authorization_code", "code": code, "redirect_uri": redirect, "client_id": client_id,
        "code_verifier": verifier, "resource": resource_url})
    if not t.get("access_token"):
        raise OAuthError("token endpoint returned no access token")
    # No refresh token is allowed: the login then simply expires with the access token.
    return {"token_endpoint": token_ep, "client_id": client_id, "refresh_token": t.get("refresh_token"),
            "access_token": t["access_token"], "expires_at": _expires_at(t, now())}


def _flock(name: str):
    """An exclusive lock shared by every agentbox process on this host, next to the record."""
    d = secrets.config_dir() / "secrets"
    try:
        secrets._private_dir(secrets.config_dir())
        secrets._private_dir(d)
        fd = os.open(d / f"{name}.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    except OSError:
        raise OAuthError(f"no valid login for {name}") from None
    fcntl.flock(fd, fcntl.LOCK_EX)
    return fd


def access_token(i: dict, now: float) -> str:
    """The integration's access token, refreshed (and the rotated record stored) when under 60 s remain."""
    name = i["name"]
    fd = _flock(name)
    try:
        rec = secrets.read_oauth(i)  # binding checked before any refresh; re-read: another process may have rotated
        if rec is None:
            raise OAuthError(f"no valid login for {name}")
        if rec["expires_at"] - now >= 60:
            return rec["access_token"]
        expired = f"login of {name} expired; run agentbox login {name}"
        if not rec["refresh_token"]:
            raise OAuthError(expired, permanent=True)
        retry, msg, permanent, bad = _failed.get(name, (0, "", False, ""))
        if bad == rec["refresh_token"] and (permanent or now < retry):
            raise OAuthError(msg, permanent=permanent)
        try:
            t = _json(_check_url(rec["token_endpoint"], "token endpoint"), "token refresh", data={
                "grant_type": "refresh_token", "refresh_token": rec["refresh_token"], "client_id": rec["client_id"],
                **({"resource": i["resource"]} if i.get("resource") else {})})
            if not t.get("access_token"):
                raise OAuthError("token refresh returned no access token")
            expires_at = _expires_at(t, now)
        except OAuthError as e:
            _failed[name] = (now + RETRY_AFTER, expired if e.permanent else str(e), e.permanent, rec["refresh_token"])
            raise OAuthError(expired if e.permanent else str(e), permanent=e.permanent) from None
        _failed.pop(name, None)
        rec = {**rec, "access_token": t["access_token"], "refresh_token": t.get("refresh_token") or rec["refresh_token"],
               "expires_at": expires_at}
        secrets.store_oauth(i, rec)
        return rec["access_token"]
    finally:
        os.close(fd)


def store_login(i: dict, rec: dict) -> None:
    """Store a new login under the refresh lock, so a concurrent refresh cannot overwrite it."""
    fd = _flock(i["name"])
    try:
        secrets.store_oauth(i, rec)
    finally:
        os.close(fd)

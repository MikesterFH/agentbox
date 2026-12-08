"""mitmproxy glue for the policy core. Loaded by mitmdump with `-s`."""
import asyncio
import json
import os
import time
from pathlib import Path

from mitmproxy import http

from .rules import Policy, Request, decide, host_allowed, mint, policy_from_json


class OAuthSecrets(dict):
    """Static secrets plus OAuth access tokens fetched (and refreshed) only when a placeholder is swapped."""

    def __init__(self, static: dict[str, str], oauth_integrations: list[dict], log: Path | None = None):
        super().__init__(static)
        self.oauth = {i["name"]: i for i in oauth_integrations}
        self.log, self.warned = log, {}

    def get(self, name, default=None):
        if name in self.oauth:
            from . import oauth
            try:
                return oauth.access_token(self.oauth[name], time.time())
            except Exception as e:  # fail closed: the request is blocked; OAuthError messages never hold a token
                msg = str(e) if isinstance(e, oauth.OAuthError) else "token refresh failed"
                if self.log and self.warned.get(name) != msg:
                    self.warned[name] = msg
                    with self.log.open("a") as f:
                        f.write(f"WARN {msg}\n")
                return None
        return super().get(name, default)


class Agentbox:
    def __init__(self, policy: Policy, secrets: dict[str, str], log: Path):
        self.policy, self.secrets, self.log = policy, secrets, Path(log)
        self.minted: dict[str, str] = {}

    def _log(self, verdict: str, flow: http.HTTPFlow) -> None:
        r = flow.request
        with self.log.open("a") as f:
            f.write(f"{verdict} {r.method} {r.pretty_host}{r.path.split('?')[0]}\n")

    def _block(self, flow: http.HTTPFlow, reason: str) -> None:
        flow.metadata["agentbox-blocked"] = True
        flow.response = http.Response.make(403, f"agentbox: {reason}\n", {"x-agentbox": "blocked"})
        self._log("BLOCK", flow)

    def running(self) -> None:
        # Tells the session that this process (not another one on the port) is serving.
        if os.environ.get("AGENTBOX_READY"):
            Path(os.environ["AGENTBOX_READY"]).write_text(str(os.getpid()))

    def http_connect(self, flow: http.HTTPFlow) -> None:
        # Decide before any upstream connection or DNS lookup is made for the tunnel.
        if not host_allowed(self.policy, flow.request.host):
            self._block(flow, f"host {flow.request.host} not allowed")

    def tcp_start(self, flow) -> None:
        self._kill(flow, "raw TCP")

    def udp_start(self, flow) -> None:
        self._kill(flow, "UDP")

    def _kill(self, flow, what: str) -> None:
        from mitmproxy.flow import Error
        flow.error = Error(f"agentbox: {what} is not allowed")
        if flow.killable:
            flow.kill()

    async def request(self, flow: http.HTTPFlow) -> None:
        # In a thread: an OAuth refresh (HTTP, a lock other proxies share) must not stall every other flow.
        await asyncio.to_thread(self.handle, flow)

    def handle(self, flow: http.HTTPFlow) -> None:
        r = flow.request
        # Decide on the host mitmproxy connects to; a Host header that disagrees is a spoof.
        if r.pretty_host.lower() != r.host.lower():
            return self._block(flow, f"host header {r.pretty_host} does not match {r.host}")
        v = decide(self.policy, Request(r.host, r.method, r.path, list(r.headers.items(multi=True))),
                   self.secrets, self.minted)
        if not v.allow:
            return self._block(flow, v.reason)
        r.headers.clear()
        for k, val in v.headers:
            r.headers.add(k, val)
        self._log("ALLOW", flow)

    def response(self, flow: http.HTTPFlow) -> None:
        # Copilot's token exchange: the session token stays here, the sandbox gets a placeholder.
        if flow.metadata.get("agentbox-blocked") or flow.response is None or flow.response.status_code != 200:
            return
        if flow.request.host != "api.github.com" or "copilot_internal" not in flow.request.path:
            return
        try:
            body = json.loads(flow.response.content)
            if "token" in body:
                body["token"] = mint(body["token"], self.minted)
            flow.response.content = json.dumps(body).encode()
        except Exception:  # fail closed: never pass an unparsed token response into the sandbox
            flow.response = http.Response.make(502, "agentbox: unreadable token exchange\n", {"x-agentbox": "blocked"})


def from_env() -> Agentbox:
    from .secrets import integration_secrets, load_all

    raw = json.loads(os.environ["AGENTBOX_POLICY"])
    ints = raw.get("integrations", [])
    sec = OAuthSecrets({**load_all(), **integration_secrets(ints)[0]},
                       [i for i in ints if (i.get("credential") or {}).get("type") == "oauth"], Path(os.environ["AGENTBOX_LOG"]))
    return Agentbox(policy_from_json(raw), sec, Path(os.environ["AGENTBOX_LOG"]))


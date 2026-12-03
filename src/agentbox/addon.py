"""mitmproxy glue for the policy core. Loaded by mitmdump with `-s`."""
import json
import os
from pathlib import Path

from mitmproxy import http

from .rules import Policy, Request, decide, mint


class Agentbox:
    def __init__(self, policy: Policy, secrets: dict[str, str], log: Path):
        self.policy, self.secrets, self.log = policy, secrets, Path(log)
        self.minted: dict[str, str] = {}

    def _log(self, verdict: str, flow: http.HTTPFlow) -> None:
        r = flow.request
        with self.log.open("a") as f:
            f.write(f"{verdict} {r.method} {r.pretty_host}{r.path.split('?')[0]}\n")

    def request(self, flow: http.HTTPFlow) -> None:
        r = flow.request
        v = decide(self.policy, Request(r.pretty_host, r.method, r.path, list(r.headers.items(multi=True))),
                   self.secrets, self.minted)
        if not v.allow:
            flow.metadata["agentbox-blocked"] = True
            flow.response = http.Response.make(403, f"agentbox: {v.reason}\n", {"x-agentbox": "blocked"})
            self._log("BLOCK", flow)
            return
        r.headers.clear()
        for k, val in v.headers:
            r.headers.add(k, val)
        self._log("ALLOW", flow)

    def response(self, flow: http.HTTPFlow) -> None:
        # Copilot's token exchange: the session token stays here, the sandbox gets a placeholder.
        if flow.metadata.get("agentbox-blocked") or flow.response is None or flow.response.status_code != 200:
            return
        if flow.request.pretty_host != "api.github.com" or "copilot_internal" not in flow.request.path:
            return
        body = json.loads(flow.response.content)
        if "token" in body:
            body["token"] = mint(body["token"], self.minted)
            flow.response.content = json.dumps(body).encode()


def from_env() -> Agentbox:
    from .secrets import load_all

    p = json.loads(os.environ["AGENTBOX_POLICY"])
    return Agentbox(Policy(tuple(p["providers"]), p["mode"]), load_all(), Path(os.environ["AGENTBOX_LOG"]))


if "AGENTBOX_POLICY" in os.environ:
    addons = [from_env()]

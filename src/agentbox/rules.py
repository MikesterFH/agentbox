"""Policy core: which requests leave the sandbox, and with which credential.

Pure functions, no mitmproxy import, so the rules are tested on their own.
"""
import base64
import binascii
import re
import secrets as _secrets
from dataclasses import dataclass

REGISTRY_HOSTS = frozenset({
    "registry.npmjs.org", "pypi.org", "files.pythonhosted.org",
    "crates.io", "index.crates.io", "static.crates.io",
    "github.com", "codeload.github.com", "objects.githubusercontent.com",
})
READ_METHODS = frozenset({"GET", "HEAD"})

PLACEHOLDERS = {
    "anthropic": "sk-ant-oat01-agentbox-placeholder",
    "github-copilot": "github_pat_agentboxplaceholder",
    "litellm": "sk-agentbox-litellm-placeholder",
}
# provider -> [(host regex, allowed methods or None for any)]
PROVIDER_HOSTS = {
    # platform.claude.com: Claude Code's startup connectivity check (read-only).
    "anthropic": [(r"api\.anthropic\.com", None), (r"platform\.claude\.com", READ_METHODS)],
    "github-copilot": [(r"api\.github\.com", READ_METHODS), (r"(.+\.)?githubcopilot\.com", None)],
    "litellm": [],  # its host comes from the host config: Policy.litellm_host
}
CRED_HEADERS = ("authorization", "x-api-key")
MINT_PREFIX = "agentbox-copilot-"


NAME_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")


def placeholder(name: str) -> str:
    return f"agentbox-{name}-placeholder"


@dataclass(frozen=True)
class HostRule:
    host: str  # exact, or "*.example.com" for any subdomain (not the apex)
    methods: frozenset[str] | None  # None = any

    def matches(self, host: str) -> bool:
        host, pat = host.lower(), self.host.lower()
        if pat.startswith("*."):
            return host.endswith(pat[1:]) and len(host) > len(pat) - 1
        return host == pat


def host_rule(entry: str | dict) -> HostRule:
    if isinstance(entry, str):
        return HostRule(entry, READ_METHODS)
    return HostRule(entry["host"], None if entry.get("methods", "read") == "any" else READ_METHODS)


@dataclass(frozen=True)
class Credential:
    type: str
    header: str = "authorization"
    scheme: str | None = None


@dataclass(frozen=True)
class Integration:
    name: str
    hosts: tuple[HostRule, ...]
    credential: Credential | None


@dataclass(frozen=True)
class Policy:
    providers: tuple[str, ...]
    mode: str
    # The host's LiteLLM gateway (from host config only); any method, like a provider.
    litellm_host: str | None = None
    integrations: tuple[Integration, ...] = ()
    hosts: tuple[HostRule, ...] = ()


def integration_from_json(i: dict) -> Integration:
    name = i["name"]
    if not NAME_RE.fullmatch(name) or name in PLACEHOLDERS:
        raise ValueError(f"bad integration name {name!r}")
    c = i.get("credential")
    cred = Credential(c["type"], c.get("header", "authorization").lower(), c.get("scheme")) if c else None
    return Integration(name, tuple(host_rule(h) for h in i["hosts"]), cred)


def policy_from_json(d: dict) -> Policy:
    integrations = [integration_from_json(i) for i in d.get("integrations", [])]
    return Policy(tuple(d["providers"]), d["mode"], d.get("litellm_host"), tuple(integrations),
                  tuple(host_rule(h) for h in d.get("hosts", [])))


@dataclass
class Request:
    host: str
    method: str
    path: str
    headers: list[tuple[str, str]]


@dataclass
class Verdict:
    allow: bool
    reason: str
    headers: list[tuple[str, str]]


def mint(real_token: str, minted: dict[str, str]) -> str:
    placeholder = MINT_PREFIX + _secrets.token_hex(8)
    minted[placeholder] = real_token
    return placeholder


def _route(policy: Policy, host: str):
    """(provider or integration name, or None for a credential-less host; allowed methods) or None if the host is not allowed."""
    for provider in policy.providers:
        for pattern, methods in PROVIDER_HOSTS[provider]:
            if re.fullmatch(pattern, host):
                return provider, methods
    # shortcut: matches the host name only, not the port; fine while one LiteLLM runs per host name.
    if "litellm" in policy.providers and policy.litellm_host and host.lower() == policy.litellm_host.lower():
        return "litellm", None
    for i in policy.integrations:
        for r in i.hosts:
            if r.matches(host):
                return i.name, r.methods
    for r in policy.hosts:
        if r.matches(host):
            return None, r.methods
    if policy.mode == "registries" and host in REGISTRY_HOSTS:
        return None, READ_METHODS
    return None


def host_allowed(policy: Policy, host: str) -> bool:
    return _route(policy, host) is not None


def _swap(value: str, provider: str | None, secrets: dict[str, str], minted: dict[str, str]) -> str | None:
    """The value with its placeholder replaced, or None if it carries a foreign credential.
    The placeholder must be the whole credential (optionally after Bearer/token)."""
    m = re.fullmatch(r"\s*(?:((?i:bearer|token))\s+)?(\S+)\s*", value)
    if provider is None or m is None:
        return None
    scheme, token = m.group(1), m.group(2)
    real = None
    if token == PLACEHOLDERS.get(provider, placeholder(provider)):
        real = secrets.get(provider)
    elif provider == "github-copilot":
        real = minted.get(token)
    if real is None:
        return None
    return f"{scheme} {real}" if scheme else real


def _swap_basic(value: str, name: str, secrets: dict[str, str]) -> str | None:
    m = re.fullmatch(r"\s*(?i:basic)\s+(\S+)\s*", value)
    try:
        user, _, pw = base64.b64decode(m.group(1), validate=True).decode().partition(":") if m else (None, "", "")
    except (binascii.Error, UnicodeDecodeError):
        return None
    real = secrets.get(name)
    if user is None or pw != placeholder(name) or real is None:
        return None
    return "Basic " + base64.b64encode(f"{user}:{real}".encode()).decode()


def decide(policy: Policy, req: Request, secrets: dict[str, str], minted: dict[str, str]) -> Verdict:
    route = _route(policy, req.host)
    if route is None:
        return Verdict(False, f"host {req.host} not allowed", req.headers)
    provider, methods = route
    if methods is not None and req.method.upper() not in methods:
        return Verdict(False, f"method {req.method} not allowed on {req.host}", req.headers)
    cred = next((i.credential for i in policy.integrations if i.name == provider), None)
    cred_headers = CRED_HEADERS + ((cred.header,) if cred else ())
    policy_providers = PLACEHOLDERS.keys()
    out = []
    for name, value in req.headers:
        lname = name.lower()
        if provider not in policy_providers and lname == "cookie":
            continue  # a session cookie on a registry or integration host would authenticate an attacker's account
        if lname in cred_headers:
            if cred and lname == cred.header and cred.scheme == "basic":
                swapped = _swap_basic(value, provider, secrets)
            elif cred and lname == cred.header or provider in PLACEHOLDERS:
                swapped = _swap(value, provider, secrets, minted)
            else:
                swapped = None  # credential-less host, or a header this integration does not own
            if swapped is None:
                return Verdict(False, f"credential in {lname} is not a placeholder", req.headers)
            value = swapped
        out.append((name, value))
    return Verdict(True, "allowed", out)

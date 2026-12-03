"""Policy core: which requests leave the sandbox, and with which credential.

Pure functions, no mitmproxy import, so the rules are tested on their own.
"""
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


@dataclass(frozen=True)
class Policy:
    providers: tuple[str, ...]
    mode: str
    # The host's LiteLLM gateway (from host config only); any method, like a provider.
    litellm_host: str | None = None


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
    """(provider or None for a registry, allowed methods) or None if the host is not allowed."""
    for provider in policy.providers:
        for pattern, methods in PROVIDER_HOSTS[provider]:
            if re.fullmatch(pattern, host):
                return provider, methods
    # shortcut: matches the host name only, not the port; fine while one LiteLLM runs per host name.
    if "litellm" in policy.providers and policy.litellm_host and host.lower() == policy.litellm_host.lower():
        return "litellm", None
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
    if token == PLACEHOLDERS[provider]:
        real = secrets.get(provider)
    elif provider == "github-copilot":
        real = minted.get(token)
    if real is None:
        return None
    return f"{scheme} {real}" if scheme else real


def decide(policy: Policy, req: Request, secrets: dict[str, str], minted: dict[str, str]) -> Verdict:
    route = _route(policy, req.host)
    if route is None:
        return Verdict(False, f"host {req.host} not allowed", req.headers)
    provider, methods = route
    if methods is not None and req.method.upper() not in methods:
        return Verdict(False, f"method {req.method} not allowed on {req.host}", req.headers)
    out = []
    for name, value in req.headers:
        if provider is None and name.lower() == "cookie":
            continue  # a registry session cookie would authenticate an attacker's account
        if name.lower() in CRED_HEADERS:
            swapped = _swap(value, provider, secrets, minted)
            if swapped is None:
                return Verdict(False, f"credential in {name.lower()} is not a placeholder", req.headers)
            value = swapped
        out.append((name, value))
    return Verdict(True, "allowed", out)

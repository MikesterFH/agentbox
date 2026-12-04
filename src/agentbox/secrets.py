"""Real credentials and the proxy CA: host only, never mounted into a sandbox."""
import json
import os
import tempfile
from pathlib import Path

from .rules import PLACEHOLDERS, integration_from_json

PROVIDERS = tuple(PLACEHOLDERS)


def config_dir() -> Path:
    return Path(os.environ.get("AGENTBOX_CONFIG_DIR", Path.home() / ".config/agentbox"))


def _private_dir(p: Path) -> Path:
    p.mkdir(parents=True, exist_ok=True)
    p.chmod(0o700)
    return p


def _write(name: str, text: str) -> None:
    _private_dir(config_dir())
    d = _private_dir(config_dir() / "secrets")
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".tmp-")  # created 0600
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.replace(tmp, d / name)


def store(provider: str, value: str) -> None:
    if provider not in PROVIDERS:
        raise ValueError(f"unknown provider {provider!r}; allowed: {', '.join(PROVIDERS)}")
    if not value.strip():
        raise ValueError("empty credential")
    _write(provider, value.strip())


def _binding(i: dict) -> dict:
    """What a stored token is bound to: type, header, scheme and the hosts (normalised, unordered)."""
    n = integration_from_json(i)
    c = n.credential
    hosts = sorted([r.host.lower(), sorted(r.methods or ())] for r in n.hosts)
    return {"hosts": hosts, "type": c.type, "header": c.header, "scheme": c.scheme}


def store_integration(i: dict, value: str) -> None:
    """Store a token bound to the integration's hosts, so a project file cannot redirect it."""
    if i["name"] in PROVIDERS:
        raise ValueError(f"bad integration name {i['name']!r}")
    binding = _binding(i)  # validates the name
    if not value.strip():
        raise ValueError("empty credential")
    _write(i["name"], json.dumps({"value": value.strip(), "binding": binding}))


OAUTH_KEYS = ("token_endpoint", "client_id", "refresh_token", "access_token", "expires_at")


def store_oauth(i: dict, rec: dict) -> None:
    """The OAuth record, bound like a token; a rotated record is stored through here too."""
    if i["name"] in PROVIDERS:
        raise ValueError(f"bad integration name {i['name']!r}")
    binding = _binding(i)
    if any(k not in rec for k in OAUTH_KEYS):
        raise ValueError("incomplete oauth record")
    _write(i["name"], json.dumps({"oauth": {k: rec[k] for k in OAUTH_KEYS}, "binding": binding}))


def read_oauth(i: dict) -> dict | None:
    """The OAuth record if its stored binding still matches the integration, else None."""
    try:
        rec = json.loads((config_dir() / "secrets" / i["name"]).read_text())
        o = rec["oauth"]
        if rec["binding"] == _binding(i) and all(k in o for k in OAUTH_KEYS):
            return o
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return None


def integration_secrets(integrations: list[dict]) -> tuple[dict[str, str], list[str]]:
    """Tokens whose stored binding still matches the integration, plus a warning for each that does not."""
    got, warn = {}, []
    for i in integrations:
        if not i.get("credential"):
            continue
        n = i["name"]
        if i["credential"]["type"] == "oauth":  # the proxy refreshes these on use
            if read_oauth(i) is None:
                try:
                    has = "oauth" in json.loads((config_dir() / "secrets" / n).read_text())
                except (OSError, ValueError, TypeError):
                    has = False
                warn.append(f"hosts of {n} changed since login; run agentbox login {n}" if has
                            else f"integration {n} has no login; run agentbox login {n}")
            continue
        try:
            rec = json.loads((config_dir() / "secrets" / n).read_text())
        except (OSError, ValueError):
            warn.append(f"integration {n} has no login; run agentbox login {n}")
            continue
        if isinstance(rec, dict) and isinstance(rec.get("value"), str) and rec.get("binding") == _binding(i):
            got[n] = rec["value"]
        else:
            warn.append(f"hosts of {n} changed since login; run agentbox login {n}")
    return got, warn


def load_all() -> dict[str, str]:
    d = config_dir() / "secrets"
    return {p: (d / p).read_text().strip() for p in PROVIDERS if (d / p).is_file()}


def ensure_ca() -> Path:
    """The proxy CA's certificate path; generated once per host, key files 0600."""
    from mitmproxy.certs import CertStore

    _private_dir(config_dir())
    ca = _private_dir(config_dir() / "ca")
    old = os.umask(0o077)
    try:
        CertStore.from_store(ca, "mitmproxy", 2048)
    finally:
        os.umask(old)
    for p in ca.iterdir():
        p.chmod(0o600)
    return ca / "mitmproxy-ca-cert.pem"

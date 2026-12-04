"""Real credentials and the proxy CA: host only, never mounted into a sandbox."""
import json
import os
import tempfile
from pathlib import Path

from .rules import NAME_RE, PLACEHOLDERS, host_rule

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
    """What a stored token is bound to: the same hosts (normalised, unordered), header and scheme."""
    c = i["credential"]
    hosts = sorted({(r.host.lower(), tuple(sorted(r.methods or ()))) for r in map(host_rule, i["hosts"])})
    return {"hosts": hosts, "header": c["header"], "scheme": c["scheme"]}


def store_integration(i: dict, value: str) -> None:
    """Store a token bound to the integration's hosts, so a project file cannot redirect it."""
    if not NAME_RE.fullmatch(i["name"]) or i["name"] in PROVIDERS:
        raise ValueError(f"bad integration name {i['name']!r}")
    if not value.strip():
        raise ValueError("empty credential")
    _write(i["name"], json.dumps({"value": value.strip(), "binding": _binding(i)}))


def integration_secrets(integrations: list[dict]) -> tuple[dict[str, str], list[str]]:
    """Tokens whose stored binding still matches the integration, plus a warning for each that does not."""
    got, warn = {}, []
    for i in integrations:
        if not i.get("credential"):
            continue
        n = i["name"]
        try:
            rec = json.loads((config_dir() / "secrets" / n).read_text())
        except (OSError, ValueError):
            warn.append(f"integration {n} has no login; run agentbox login {n}")
            continue
        if isinstance(rec, dict) and rec.get("binding") == json.loads(json.dumps(_binding(i))):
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

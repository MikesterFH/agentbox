"""Real credentials and the proxy CA: host only, never mounted into a sandbox."""
import os
import tempfile
from pathlib import Path

from .rules import PLACEHOLDERS

PROVIDERS = tuple(PLACEHOLDERS)


def config_dir() -> Path:
    return Path(os.environ.get("AGENTBOX_CONFIG_DIR", Path.home() / ".config/agentbox"))


def _private_dir(p: Path) -> Path:
    p.mkdir(parents=True, exist_ok=True)
    p.chmod(0o700)
    return p


def store(provider: str, value: str) -> None:
    if provider not in PROVIDERS:
        raise ValueError(f"unknown provider {provider!r}; allowed: {', '.join(PROVIDERS)}")
    if not value.strip():
        raise ValueError("empty credential")
    _private_dir(config_dir())
    d = _private_dir(config_dir() / "secrets")
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".tmp-")  # created 0600
    with os.fdopen(fd, "w") as f:
        f.write(value.strip())
    os.replace(tmp, d / provider)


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

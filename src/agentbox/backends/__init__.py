"""Sandbox backends. All give the agent the same environment."""
import os

from ..config import Session
from ..harness import runtime_env


def sandbox_env(session: Session, home: str = "/home/agent", ca: str = "/run/agentbox/ca.pem",
                port: int = 8080) -> dict[str, str]:
    """Environment inside any sandbox: the proxy on 127.0.0.1, the CA, placeholders only.
    home/ca/port differ only where the sandbox sees host paths and the host's loopback (seatbelt)."""
    proxy = f"http://127.0.0.1:{port}"
    return {
        **runtime_env(session),  # the build's env first: what agentbox sets below wins
        "HOME": home, "TERM": os.environ.get("TERM", "xterm-256color"),
        "HTTPS_PROXY": proxy, "HTTP_PROXY": proxy, "https_proxy": proxy, "http_proxy": proxy,
        "NODE_USE_ENV_PROXY": "1",
        "NODE_EXTRA_CA_CERTS": ca, "SSL_CERT_FILE": ca,
        **session.harness.env,
    }

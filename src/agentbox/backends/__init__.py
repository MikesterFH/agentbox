"""Sandbox backends. Both give the agent the same environment."""
import os

from ..config import Session


def sandbox_env(session: Session) -> dict[str, str]:
    """Environment inside any sandbox: the proxy at 127.0.0.1:8080, the CA, placeholders only."""
    return {
        "HOME": "/home/agent", "TERM": os.environ.get("TERM", "xterm-256color"),
        "HTTPS_PROXY": "http://127.0.0.1:8080", "HTTP_PROXY": "http://127.0.0.1:8080",
        "https_proxy": "http://127.0.0.1:8080", "http_proxy": "http://127.0.0.1:8080",
        "NODE_USE_ENV_PROXY": "1",
        "NODE_EXTRA_CA_CERTS": "/run/agentbox/ca.pem", "SSL_CERT_FILE": "/run/agentbox/ca.pem",
        **session.harness.env,
    }

"""bubblewrap backend: no network namespace exit except the proxy socket."""
import os
from pathlib import Path

from ..config import Session

INNER = ("socat TCP-LISTEN:8080,bind=127.0.0.1,fork,reuseaddr UNIX-CONNECT:/run/agentbox/proxy.sock & "
         "for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/8080) 2>/dev/null && break; sleep 0.1; done; "
         'exec "$@"')


def sandbox_path() -> str:
    """PATH inside: only Nix store entries, which the read-only /nix/store bind provides."""
    p = os.environ.get("AGENTBOX_SANDBOX_PATH") or os.environ.get("PATH", "")
    return ":".join(d for d in p.split(":") if d.startswith("/nix/store/"))


def bwrap_argv(session: Session, proxy_sock: Path, ca_cert: Path, store_paths: list[str], cmd: list[str]) -> list[str]:
    a = ["bwrap", "--unshare-all", "--die-with-parent", "--new-session", "--clearenv"]
    for p in store_paths or ["/nix/store"]:
        a += ["--ro-bind", p, p]
    a += ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
          "--dir", "/run/agentbox",
          "--ro-bind", str(proxy_sock), "/run/agentbox/proxy.sock",
          "--ro-bind", str(ca_cert), "/run/agentbox/ca.pem",
          "--bind", str(session.state_dir), "/home/agent",
          "--bind", str(session.project), "/work", "--chdir", "/work"]
    env = {
        "PATH": sandbox_path(), "HOME": "/home/agent", "TERM": os.environ.get("TERM", "xterm-256color"),
        "HTTPS_PROXY": "http://127.0.0.1:8080", "HTTP_PROXY": "http://127.0.0.1:8080",
        "https_proxy": "http://127.0.0.1:8080", "http_proxy": "http://127.0.0.1:8080",
        "NODE_USE_ENV_PROXY": "1",
        "NODE_EXTRA_CA_CERTS": "/run/agentbox/ca.pem", "SSL_CERT_FILE": "/run/agentbox/ca.pem",
        **session.harness.env,
    }
    for k, v in env.items():
        a += ["--setenv", k, v]
    return a + ["bash", "-c", INNER, "_", *cmd]

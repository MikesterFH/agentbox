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


def bwrap_argv(session: Session, proxy_sock: Path, ca_cert: Path, store_paths: list[str], cmd: list[str], *,
               work_files: list[Path] | None = None, cache: Path | None = None,
               cache_writable: bool = False) -> list[str]:
    """work_files: mount only these project files (prefetch) instead of the project.
    cache: the dependency cache; writable for prefetch, an offline overlay for strict runs."""
    a = ["bwrap", "--unshare-all", "--die-with-parent", "--new-session", "--clearenv"]
    for p in store_paths or ["/nix/store"]:
        a += ["--ro-bind", p, p]
    a += ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
          "--dir", "/run/agentbox",
          "--ro-bind", str(proxy_sock), "/run/agentbox/proxy.sock",
          "--ro-bind", str(ca_cert), "/run/agentbox/ca.pem",
          "--bind", str(session.state_dir), "/home/agent"]
    if work_files is None:
        a += ["--bind", str(session.project), "/work"]
    else:
        a += ["--tmpfs", "/work"]
        for f in work_files:
            a += ["--ro-bind", str(f), f"/work/{f.name}"]
    a += ["--chdir", "/work"]
    cache_env = {}
    if cache is not None:
        cache.mkdir(parents=True, exist_ok=True)
        # Writes during a strict run land in a throwaway overlay; the prefetched cache stays as it was.
        a += ["--bind", str(cache), "/cache"] if cache_writable else ["--overlay-src", str(cache), "--tmp-overlay", "/cache"]
        cache_env = {"npm_config_cache": "/cache/npm", "UV_CACHE_DIR": "/cache/uv",
                     "XDG_CACHE_HOME": "/cache/xdg", "UV_PYTHON_INSTALL_DIR": "/cache/uv-python"}
        if not cache_writable:
            cache_env |= {"npm_config_offline": "true", "UV_OFFLINE": "1"}
    env = {
        "PATH": sandbox_path(), "HOME": "/home/agent", "TERM": os.environ.get("TERM", "xterm-256color"),
        "HTTPS_PROXY": "http://127.0.0.1:8080", "HTTP_PROXY": "http://127.0.0.1:8080",
        "https_proxy": "http://127.0.0.1:8080", "http_proxy": "http://127.0.0.1:8080",
        "NODE_USE_ENV_PROXY": "1",
        "NODE_EXTRA_CA_CERTS": "/run/agentbox/ca.pem", "SSL_CERT_FILE": "/run/agentbox/ca.pem",
        **session.harness.env,
        **cache_env,
    }
    for k, v in env.items():
        a += ["--setenv", k, v]
    return a + ["bash", "-c", INNER, "_", *cmd]

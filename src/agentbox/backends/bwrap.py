"""bubblewrap backend: no network namespace exit except the proxy socket."""
import os
from pathlib import Path

from ..config import Session
from ..guard import PROTECTED_PATHS
from . import sandbox_env

INNER = ("socat TCP-LISTEN:8080,bind=127.0.0.1,fork,reuseaddr UNIX-CONNECT:/run/agentbox/proxy.sock 2>/dev/null & "
         "for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/8080) 2>/dev/null && break; sleep 0.1; done; "
         'exec "$@"')


def sandbox_path(session: Session | None = None) -> str:
    """PATH inside: the session build's tools, else only Nix store entries, which the read-only /nix/store bind provides."""
    if session is not None and session.build:
        return str(session.build.out / "bin")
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
        for rel in PROTECTED_PATHS:  # a missing file is covered by the backstop: a placeholder would be created on the host
            if (session.project / rel).is_file() and not (session.project / rel).is_symlink():
                a += ["--ro-bind", str(session.project / rel), f"/work/{rel}"]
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
    env = {**sandbox_env(session), "PATH": sandbox_path(session), **cache_env}
    for k, v in env.items():
        a += ["--setenv", k, v]
    return a + ["bash", "-c", INNER, "_", *cmd]

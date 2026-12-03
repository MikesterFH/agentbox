"""One session: start the host proxy, run the sandbox, tear both down."""
import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

from .config import Session
from .secrets import config_dir, ensure_ca


def socket_path(session: Session) -> Path:
    """In the runtime dir, not the state dir: unix socket paths are limited to 108 bytes."""
    # shortcut: the /tmp fallback trusts that nobody pre-created it; hosts here have XDG_RUNTIME_DIR.
    base = Path(os.environ.get("XDG_RUNTIME_DIR") or f"/tmp/agentbox-{os.getuid()}") / "agentbox"
    base.mkdir(parents=True, exist_ok=True)
    base.chmod(0o700)
    return base / f"{session.state_dir.parent.name}-{session.harness.name}.sock"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _wait_for(ready, proc: subprocess.Popen, what: str, timeout=60.0) -> None:
    end = time.monotonic() + timeout
    while not ready():
        if proc.poll() is not None or time.monotonic() > end:
            raise RuntimeError(f"proxy did not start ({what})")
        time.sleep(0.05)


def _listening(port: int) -> bool:
    try:
        socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
        return True
    except OSError:
        return False


def proxy_env(session: Session, providers: tuple[str, ...], mode: str) -> dict[str, str]:
    return {**os.environ,
            "PYTHONPATH": os.pathsep.join(sys.path),
            "AGENTBOX_POLICY": json.dumps({"providers": providers, "mode": mode}),
            "AGENTBOX_LOG": str(session.state_dir.parent / "proxy.log")}


def run_session(session: Session, cmd: list[str], backend_argv,
                providers: tuple[str, ...] | None = None, mode: str | None = None) -> int:
    """backend_argv(session, sock, ca_cert, cmd) -> argv of the sandbox running cmd.
    providers/mode override the session's proxy policy (prefetch: registries, no provider)."""
    providers = session.harness.providers if providers is None else providers
    mode = mode or session.mode
    session.state_dir.mkdir(parents=True, exist_ok=True)
    for rel, content in session.harness.home_files.items():
        f = session.state_dir / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(content)
    ca_cert = ensure_ca()
    sock = socket_path(session)
    sock.unlink(missing_ok=True)
    port = _free_port()
    mitm = [sys.executable, "-c", "from mitmproxy.tools.main import mitmdump; mitmdump()",
            "-q", "--listen-host", "127.0.0.1", "--listen-port", str(port),
            "--set", f"confdir={config_dir() / 'ca'}", "-s", str(Path(__file__).with_name("proxy_script.py"))]
    if os.environ.get("AGENTBOX_UPSTREAM_CA"):  # tests: trust a stub upstream
        mitm += ["--set", f"ssl_verify_upstream_trusted_ca={os.environ['AGENTBOX_UPSTREAM_CA']}"]
    procs = [subprocess.Popen(mitm, env=proxy_env(session, providers, mode))]
    try:
        _wait_for(lambda: _listening(port), procs[0], f"mitmdump on port {port}")
        procs.append(subprocess.Popen(["socat", f"UNIX-LISTEN:{sock},fork,mode=600", f"TCP:127.0.0.1:{port}"]))
        _wait_for(sock.exists, procs[1], f"socket {sock}")
        return subprocess.call(backend_argv(session, sock, ca_cert, cmd))
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            p.wait()
        sock.unlink(missing_ok=True)

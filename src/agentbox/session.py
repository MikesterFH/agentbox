"""One session: start the host proxy, run the sandbox, tear both down."""
import contextlib
import fcntl
import json
import os
import shutil
import socket
import stat
import subprocess
import sys
import time
from pathlib import Path

from urllib.parse import urlsplit

from .config import Session
from .harness import NEUTRALISE, NEUTRALISE_KEYS, home_files_for
from .secrets import config_dir, ensure_ca


def socket_path(session: Session) -> Path:
    """In the runtime dir, not the state dir: unix socket paths are limited to 108 bytes."""
    # shortcut: the /tmp fallback trusts that nobody pre-created it; hosts here have XDG_RUNTIME_DIR.
    base = Path(os.environ.get("XDG_RUNTIME_DIR") or f"/tmp/agentbox-{os.getuid()}") / "agentbox"
    base.mkdir(parents=True, exist_ok=True)
    base.chmod(0o700)
    # One per session (pid): bwrap and seatbelt sessions run side by side on one project.
    # shortcut: a SIGKILLed session leaves its socket (and .ready file) behind; sweep stale pids if they pile up.
    return base / f"{session.state_dir.parent.name}-{session.harness.name}-{os.getpid()}.sock"


def socat_log(session: Session) -> Path:
    return session.state_dir.parent / "socat.log"


def seed_files(seed: Path | None) -> dict[str, bytes]:
    """Every regular file under the host's seed dir (agent config: skills, instructions), by relative path.
    Copied, never mounted, so the sandbox cannot change the host's copy. Symlinks are skipped.
    shortcut: a file removed from the seed stays in homes seeded before; clear the home to drop it.
    shortcut: modes are not kept (written 0600); keep them if a skill ever needs an executable script."""
    if seed is None or not seed.is_dir():
        return {}
    return {str(p.relative_to(seed)): p.read_bytes()
            for p in sorted(seed.rglob("*")) if p.is_file() and not p.is_symlink()}


def write_home_files(state: Path, files: dict[str, str | bytes]) -> None:
    """Write into the sandbox-writable home without following anything the sandbox planted."""
    for rel, content in files.items():
        d = os.open(state, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            *parents, name = Path(rel).parts
            for part in parents:
                try:
                    os.mkdir(part, 0o700, dir_fd=d)
                except FileExistsError:
                    pass
                nd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=d)
                os.close(d)
                d = nd
            with contextlib.suppress(FileNotFoundError):
                os.unlink(name, dir_fd=d)
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=d)
            with os.fdopen(fd, "wb" if isinstance(content, bytes) else "w") as f:
                f.write(content)
        finally:
            os.close(d)


def neutralise(state: Path, paths: tuple[str, ...]) -> None:
    """Remove what the sandbox may have installed, without following anything it planted:
    a symlink (anywhere on the way) is unlinked itself, a real directory is removed recursively."""
    for rel in paths:
        d = os.open(state, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            parts = Path(rel).parts
            for i, name in enumerate(parts):
                try:
                    st = os.stat(name, dir_fd=d, follow_symlinks=False)
                except FileNotFoundError:
                    break
                if i < len(parts) - 1 and stat.S_ISDIR(st.st_mode):
                    nd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=d)
                    os.close(d)
                    d = nd
                elif stat.S_ISDIR(st.st_mode):
                    shutil.rmtree(name, dir_fd=d)
                else:  # a file, or a symlink planted anywhere on the way: remove it, never follow it
                    os.unlink(name, dir_fd=d)
                    break
        finally:
            os.close(d)


def neutralise_keys(state: Path, files: dict[str, tuple[str, ...]]) -> None:
    """Drop the given keys from JSON files in the home. A symlink, unparsable or non-object file is removed;
    the rewrite goes through a new file renamed into place, so nothing the sandbox planted is followed."""
    for rel, keys in files.items():
        d = os.open(state, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            *parents, name = Path(rel).parts
            try:
                for part in parents:
                    nd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=d)
                    os.close(d)
                    d = nd
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=d)
            except FileNotFoundError:
                continue
            except OSError:  # a symlink (or a non-directory parent): remove the link itself
                with contextlib.suppress(OSError):
                    os.unlink(name, dir_fd=d)
                continue
            with os.fdopen(fd) as f:
                try:
                    data = json.load(f)
                except ValueError:
                    data = None
            if not isinstance(data, dict):
                os.unlink(name, dir_fd=d)
            elif any(k in data for k in keys):
                for k in keys:
                    data.pop(k, None)
                tmp = f".{name}.agentbox-tmp"
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(tmp, dir_fd=d)
                nfd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=d)
                with os.fdopen(nfd, "w") as f:
                    json.dump(data, f)
                os.rename(tmp, name, src_dir_fd=d, dst_dir_fd=d)
        finally:
            os.close(d)


@contextlib.contextmanager
def session_lock(session: Session, exclusive: bool | None = None):
    """Several bwrap/seatbelt sessions may share a project (an orchestrator opens agents and terminals
    side by side); a microvm session (its runtime dir is per project) or prefetch runs alone."""
    if exclusive is None:
        exclusive = session.backend == "microvm"
    session.state_dir.parent.mkdir(parents=True, exist_ok=True)
    with open(session.state_dir.parent / f"{session.harness.name}.lock", "w") as f:
        try:
            fcntl.flock(f, (fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH) | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError(f"an agentbox session for {session.project} ({session.harness.name}) is already running")
        yield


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
    built = session.build.policy if session.build else {}
    return {**os.environ,
            "PYTHONPATH": os.pathsep.join(sys.path),
            "AGENTBOX_POLICY": json.dumps({"providers": providers, "mode": mode, "litellm_host":
                                           urlsplit(session.litellm["url"]).hostname if session.litellm else None,
                                           "hosts": built.get("hosts", []),
                                           "integrations": session.build.active(session.harness.name) if session.build else []}),
            "AGENTBOX_LOG": str(session.state_dir.parent / "proxy.log")}


def run_session(session: Session, cmd: list[str], launch,
                providers: tuple[str, ...] | None = None, mode: str | None = None,
                exclusive: bool | None = None) -> int:
    """launch(session, sock, ca_cert, cmd) runs the sandbox and returns its exit code.
    providers/mode override the session's proxy policy (prefetch: registries, no provider)."""
    providers = session.harness.providers if providers is None else providers
    mode = mode or session.mode
    with session_lock(session, exclusive):
        return _run_locked(session, cmd, launch, providers, mode)


def _run_locked(session, cmd, launch, providers, mode) -> int:
    session.state_dir.mkdir(parents=True, exist_ok=True)
    # Sessions starting side by side rewrite the shared home (and the CA bundle) one at a time.
    # shortcut: a starting session still rewrites the home a running one uses (drops its plugins,
    # MCP servers); give each concurrent session its own home if that bites.
    # A company CA (LiteLLM's caFile) and, in tests, a stub upstream's CA: added to the public ones.
    extra = [p for p in ((session.litellm or {}).get("caFile"), os.environ.get("AGENTBOX_UPSTREAM_CA")) if p]
    bundle = None
    with open(session.state_dir.parent / f"{session.harness.name}.setup.lock", "w") as setup:
        fcntl.flock(setup, fcntl.LOCK_EX)
        if extra:
            from .litellm import ca_bundle
            bundle = ca_bundle(extra, session.state_dir.parent / "upstream-ca.pem")
        neutralise(session.state_dir, NEUTRALISE[session.harness.name])
        neutralise_keys(session.state_dir, NEUTRALISE_KEYS[session.harness.name])
        # The harness's own files (placeholder credentials) win over the seed.
        write_home_files(session.state_dir, {**seed_files(session.home_seed),
                                             **home_files_for(session.harness, session.litellm)})
    ca_cert = ensure_ca()
    sock = socket_path(session)
    sock.unlink(missing_ok=True)
    port = _free_port()
    mitm = [sys.executable, "-c", "from mitmproxy.tools.main import mitmdump; mitmdump()",
            "-q", "--listen-host", "127.0.0.1", "--listen-port", str(port),
            # lazy: no upstream connection (or DNS lookup) before the addon has decided
            "--set", "connection_strategy=lazy",
            "--set", f"confdir={config_dir() / 'ca'}", "-s", str(Path(__file__).with_name("proxy_script.py"))]
    if bundle:
        mitm += ["--set", f"ssl_verify_upstream_trusted_ca={bundle}"]
    ready = session.state_dir.parent / f"{session.harness.name}-{os.getpid()}.ready"
    ready.unlink(missing_ok=True)
    procs = [subprocess.Popen(mitm, env={**proxy_env(session, providers, mode), "AGENTBOX_READY": str(ready)})]
    try:
        # Our own mitmdump must report running: another session's proxy on a raced port does not count.
        _wait_for(lambda: ready.exists() and _listening(port), procs[0], f"mitmdump on port {port}")
        if procs[0].poll() is not None:
            raise RuntimeError("proxy exited after start")
        # A reset from the proxy (every blocked request) and the exit on SIGTERM are not the user's concern.
        with open(socat_log(session), "a") as log:
            procs.append(subprocess.Popen(["socat", f"UNIX-LISTEN:{sock},fork,mode=600", f"TCP:127.0.0.1:{port}"],
                                          stderr=log))
        _wait_for(sock.exists, procs[1], f"socket {sock}")
        return launch(session, sock, ca_cert, cmd)
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            p.wait()
        sock.unlink(missing_ok=True)
        ready.unlink(missing_ok=True)

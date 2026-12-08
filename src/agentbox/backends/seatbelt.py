"""macOS Seatbelt backend (sandbox-exec): deny by default, network only to the proxy.

There is no mount namespace: the agent sees host paths. Its home is the session's
state dir, the rest of the real home is unreadable, and the only writable places
are the project and that state dir. Weaker than microvm: the agent shares the host
kernel and the host's loopback, where a per-session socat port leads to the proxy.
"""
import os
import signal
import subprocess
import time
from pathlib import Path

from ..config import Session
from ..guard import PROTECTED_PATHS, plain_file, protected_parents
from ..worktree import checkout_read_only
from ..harness import harness_command
from . import sandbox_env
from .bwrap import sandbox_path

SANDBOX_EXEC = "/usr/bin/sandbox-exec"


class SeatbeltError(Exception):
    pass


def _q(p) -> str:
    """An SBPL string literal."""
    return '"' + str(p).replace("\\", "\\\\").replace('"', '\\"') + '"'


def _re(p) -> str:
    """p as a literal in an SBPL #"..." regex, which cannot hold a quote: that one matches any char."""
    return "".join("\\" + c if c in ".[]()*+?{}|^$\\" else "." if c == '"' else c for c in str(p))


def opencode_cmd(port: int) -> list[str]:
    """opencode's TUI talks to a local server; on the shared loopback it gets a fixed port, so the
    profile can open exactly that one (its own random port would need all of localhost).
    A per-session password keeps the host's other processes off it."""
    return ["bash", "-c",
            "export OPENCODE_SERVER_PASSWORD=$(od -An -tx1 -N16 /dev/urandom | tr -d ' \\n'); "
            "export OPENCODE_PASSWORD=$OPENCODE_SERVER_PASSWORD; "
            f"opencode serve --hostname 127.0.0.1 --port {port} >/dev/null 2>&1 & trap 'kill $!' EXIT; "
            f"for _ in $(seq 100); do (exec 3<>/dev/tcp/127.0.0.1/{port}) 2>/dev/null && break; sleep 0.1; done; "
            f'opencode --server http://127.0.0.1:{port} "$@"', "_"]


def profile(home: Path, project: Path, state: Path, ca: Path, port: int, local_ports: tuple[int, ...] = ()) -> str:
    """All paths real (resolved): Seatbelt matches /private/var, never the /var symlink."""
    # stat on each ancestor of project and state: realpath() in node and python walks them.
    ancestors = sorted({str(a) for p in (project, state) for a in p.parents if a.is_relative_to(home)})
    return "\n".join([
        "(version 1)",
        "(deny default)",
        "(allow process-exec process-fork)",
        "(allow signal (target same-sandbox))",
        "(allow process-info* (target same-sandbox))",
        "(allow user-preference-read sysctl-read ipc-posix-sem ipc-posix-shm pseudo-tty)",
        # getpwuid; every other mach service (Keychain, LaunchServices' `open`, pasteboard) stays denied
        '(allow mach-lookup (global-name "com.apple.system.opendirectoryd.libinfo"))',
        "(allow file-read*)",
        f"(deny file-read* (subpath {_q(home)}) (subpath \"/private/var/folders\") (subpath \"/Volumes\"))",
        f"(allow file-read-metadata {' '.join(f'(literal {_q(a)})' for a in ancestors)})" if ancestors else "",
        f"(allow file-read* file-write* (subpath {_q(project)}) (subpath {_q(state)}))",
        f"(allow file-read* (literal {_q(ca)}))",
        '(allow file-read* file-write* file-ioctl (literal "/dev/null") (literal "/dev/zero") (literal "/dev/tty")'
        ' (literal "/dev/ptmx") (regex #"^/dev/ttys[0-9]+$") (subpath "/dev/fd"))',
        f'(allow network-outbound (remote ip "localhost:{port}"))',
        # a server the agent runs for itself (opencode): only this port, never the host's other services
        *(f'(allow network-bind network-inbound (local ip "localhost:{p}"))\n'
          f'(allow network-outbound (remote ip "localhost:{p}"))' for p in local_ports),
        *(f"(deny file-write* (subpath {_q(p)}))" for p in checkout_read_only(project)),  # first: creates commondir
        *(f"(deny file-write* (literal {_q(project / rel)}))" for rel in PROTECTED_PATHS if plain_file(project, rel)),
        # their dirs: renamed away and replaced, the file in the new one would not match the literal above
        *(f"(deny file-write* (literal {_q(d)}))" for d in protected_parents(project)),
        # .git itself: renamed away and replaced by a symlink, host git would read a config the denies above miss
        *([f"(deny file-write* (literal {_q(project / '.git')}))"] if (project / ".git").exists() else []),
        # a nested repo host git would run (a gitlink in the index, an editor scanning subdirs): no .git
        # entry below the top, nor its config, commondir or hooks, even ones that do not exist yet
        f'(deny file-write* (regex #"^{_re(project)}/(.+/)?\\.git(/(config|config\\.worktree|commondir|hooks(/.*)?))?$"))',
    ]) + "\n"


def seatbelt_argv(session: Session, ca_cert: Path, port: int, cmd: list[str],
                  local_ports: tuple[int, ...] = ()) -> tuple[list[str], dict[str, str]]:
    """argv and the complete (cleared) environment for one sandboxed command."""
    home, project, state = Path.home().resolve(), session.project.resolve(), session.state_dir.resolve()
    ca = Path(ca_cert).resolve()
    env = {**sandbox_env(session, home=str(state), ca=str(ca), port=port),
           "PATH": sandbox_path(session), "TMPDIR": str(state / ".tmp")}
    return [SANDBOX_EXEC, "-p", profile(home, project, state, ca, port, local_ports), *cmd], env


def _foreground(pgid: int) -> None:
    """Hand the terminal to pgid (no-op without a tty). SIGTTOU is ignored while doing it."""
    if not os.isatty(0):
        return
    old = signal.signal(signal.SIGTTOU, signal.SIG_IGN)
    try:
        os.tcsetpgrp(0, pgid)
    except OSError:
        pass
    signal.signal(signal.SIGTTOU, old)


def _suspend_self() -> None:
    os.kill(os.getpid(), signal.SIGSTOP)


def run_group(argv: list[str], env: dict[str, str], cwd: Path, grace: float = 1.0) -> int:
    """Run in its own process group (made the terminal's foreground group), then kill the whole group:
    a daemonized child must not outlive the session and write after the guard ran. Ctrl-Z stops the
    child's group, not us: we stop too, and continue the group when resumed.
    shortcut: a child that calls setsid() escapes the group; the guard's fingerprint warning at the next start catches it."""
    p = subprocess.Popen(argv, env=env, cwd=cwd, process_group=0)
    try:
        _foreground(p.pid)
        while True:
            _, st = os.waitpid(p.pid, os.WUNTRACED)
            if not os.WIFSTOPPED(st):
                break
            if os.WSTOPSIG(st) == signal.SIGTSTP:  # Ctrl-Z: stop with it; TTIN/TTOU only mean "not foreground yet"
                _foreground(os.getpgrp())
                _suspend_self()
            _foreground(p.pid)
            os.killpg(p.pid, signal.SIGCONT)
        p.returncode = os.waitstatus_to_exitcode(st)
        return p.returncode
    finally:
        for sig, wait in ((signal.SIGTERM, grace), (signal.SIGKILL, 0)):
            try:
                os.killpg(p.pid, sig)
            except ProcessLookupError:
                break
            time.sleep(wait)
        _foreground(os.getpgrp())


def launch(session: Session, proxy_sock: Path, ca_cert: Path, cmd: list[str]) -> int:
    from ..session import _free_port, _listening, _wait_for, socat_log

    if session.mode == "strict":
        # shortcut: no offline cache overlay without a mount namespace; add a read-only cache path + npm/uv offline.
        raise SeatbeltError("strict mode is not supported by the seatbelt backend yet")
    port = _free_port()
    (session.state_dir / ".tmp").mkdir(parents=True, exist_ok=True)
    with open(socat_log(session), "a") as log:
        bridge = subprocess.Popen(["socat", f"TCP-LISTEN:{port},bind=127.0.0.1,fork,reuseaddr",
                                   f"UNIX-CONNECT:{proxy_sock}"], stderr=log)
    try:
        _wait_for(lambda: _listening(port), bridge, f"socat on port {port}")
        local = ()
        if session.harness.name == "opencode" and cmd == harness_command(session):
            local = (_free_port(),)
            cmd = opencode_cmd(local[0])
        argv, env = seatbelt_argv(session, ca_cert, port, cmd, local)
        return run_group(argv, env, session.project)
    finally:
        bridge.terminate()
        bridge.wait()

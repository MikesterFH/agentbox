"""microVM backend (microvm.nix guest, cloud-hypervisor).

The guest image is built per session configuration (Build.vm); all share
sources and sockets are relative paths, resolved in a per-session runtime dir
the runner starts in.
"""
import os
import shlex
import subprocess
import time
from pathlib import Path

from ..config import Session
from . import sandbox_env


class MicrovmError(Exception):
    pass


def runtime_dir(session: Session) -> Path:
    base = Path(os.environ.get("XDG_RUNTIME_DIR") or f"/tmp/agentbox-{os.getuid()}") / "agentbox"
    return base / f"{session.state_dir.parent.name}-{session.harness.name}-vm"


def microvm_cmd(session: Session, run: Path) -> dict[str, list]:
    """The virtiofsd daemons and the VM runner for one session (all started with cwd = run)."""
    if session.worktree:
        # shortcut: no share for a worktree's shared git dir (a third virtiofsd never connected in CI);
        # add one, with hooks/ and config read-only, once the microvm backend is in use.
        raise MicrovmError("git worktrees are not supported by the microvm backend yet; use --backend bwrap")
    runner = os.environ.get("AGENTBOX_VM_RUNNER") or (session.build and session.build.vm)  # the env var is a test override
    if not runner:
        raise MicrovmError("no microVM image was built for this session")
    if session.mode == "strict":
        # shortcut: no dependency cache share in the guest yet; add a read-only cache share + overlay.
        raise MicrovmError("strict mode is not supported by the microvm backend yet; use --backend bwrap")
    virtiofsd = os.environ.get("AGENTBOX_VIRTIOFSD", "virtiofsd")
    # Two shares only: cloud-hypervisor never connected a third virtiofsd in CI. The session
    # files (CA cert, env, start script) live in the home share under .agentbox/.
    shares = {"work": session.project, "home": session.state_dir}
    return {
        "virtiofsd": [[virtiofsd, f"--socket-path={tag}.sock", f"--shared-dir={src}", "--sandbox=namespace",
                       "--cache=auto", f"--log-level={os.environ.get('AGENTBOX_VIRTIOFSD_LOG', 'info')}"]
                      for tag, src in shares.items()],
        "runner": [f"{runner}/bin/microvm-run"],
    }


def prepare(session: Session, run: Path, proxy_sock: Path, ca_cert: Path, cmd: list[str]) -> None:
    """Fill the runtime dir: CA, environment and start script for the guest, the vsock bridge."""
    from ..session import write_home_files

    run.mkdir(parents=True, exist_ok=True)
    run.chmod(0o700)
    for stale in run.glob("*.sock"):  # from a crashed session; would satisfy the readiness wait
        stale.unlink()
    env = "".join(f"export {k}={shlex.quote(v)}\n" for k, v in sandbox_env(session).items())
    w = shlex.quote(str(session.project))
    session.state_dir.mkdir(parents=True, exist_ok=True)
    # The home share is guest-writable: write without following anything the guest planted.
    write_home_files(session.state_dir, {
        ".agentbox/ca.pem": Path(ca_cert).read_text(),
        ".agentbox/env": env,
        # The project at its host path too (the guest runs as root), so a host orchestrator's paths match.
        ".agentbox/start": f". /run/agentbox/env\nmkdir -p {w}\n/run/current-system/sw/bin/mount --bind /work {w}\ncd {w}\n" + shlex.join(cmd)
                           + "\necho $? > /home/agent/.agentbox-exit\n",
    })
    # cloud-hypervisor maps the guest's connect to host port 8080 onto <vsock socket>_8080.
    link = run / "notify.vsock_8080"
    link.unlink(missing_ok=True)
    link.symlink_to(proxy_sock)


# shortcut: protected project files are guarded by the guard.py backstop only; the guest session runs as root.
# So are .git/config and the hooks: host git running during the session (an editor's `git status`) sees what
# the guest wrote until the session ends; .git/modules is not covered. A read-only share would close both.
# Move it to an unprivileged user and bind the paths read-only if the backstop ever proves insufficient.
def launch(session: Session, proxy_sock: Path, ca_cert: Path, cmd: list[str]) -> int:
    run = runtime_dir(session)
    cmds = microvm_cmd(session, run)
    prepare(session, run, proxy_sock, ca_cert, cmd)
    exit_file = session.state_dir / ".agentbox-exit"
    exit_file.unlink(missing_ok=True)
    # One log per share (<tag>-virtiofsd.log in the runtime dir), for diagnosing a VM that does not boot.
    daemons = []
    for c, tag in zip(cmds["virtiofsd"], ("work", "home")):
        with open(run / f"{tag}-virtiofsd.log", "w") as log:
            daemons.append(subprocess.Popen(c, cwd=run, stdout=log, stderr=subprocess.STDOUT))
    try:
        end = time.monotonic() + 30
        while not all((run / f"{t}.sock").exists() for t in ("work", "home")):
            if time.monotonic() > end or any(d.poll() is not None for d in daemons):
                raise MicrovmError("virtiofsd did not start (its sandbox needs unprivileged user namespaces; "
                                   "on Ubuntu: sysctl kernel.apparmor_restrict_unprivileged_userns=0)")
            time.sleep(0.05)
        runner = subprocess.Popen(cmds["runner"], cwd=run)
        daemons.append(runner)  # stopped below on any exit, signals included
        vm = runner.wait()
        try:  # guest-written: never follow a symlink, never trust the content
            fd = os.open(exit_file, os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(fd) as f:
                return int(f.read(8).strip())
        except (OSError, ValueError):
            return vm or 1
    finally:
        for d in reversed(daemons):
            if d.poll() is None:
                d.terminate()
        for d in daemons:
            try:
                d.wait(timeout=10)
            except subprocess.TimeoutExpired:
                d.kill()
                d.wait()

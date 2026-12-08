"""strict mode: fill a per-project dependency cache from the lockfiles alone."""
from pathlib import Path

from .config import Session

LOCKFILES = ("package-lock.json", "pnpm-lock.yaml", "uv.lock")
# The tools need these next to the lockfile; they describe dependencies, not code.
MANIFESTS = ("package.json", "pyproject.toml") + LOCKFILES


def prefetch_files(project: Path) -> list[Path]:
    """Regular files in the project only: a symlink could point bwrap at a host secret."""
    files = [project / n for n in MANIFESTS] + sorted(project.glob("requirements*.txt"))
    return [f for f in files if f.is_file() and not f.is_symlink()]


def prefetch_commands(files: list[Path]) -> list[list[str]]:
    names = {f.name for f in files}
    cmds = []
    if "package-lock.json" in names:
        cmds.append(["npm", "ci", "--ignore-scripts"])
    if "pnpm-lock.yaml" in names:
        cmds.append(["pnpm", "fetch", "--ignore-scripts"])
    if "uv.lock" in names:
        # --no-build: wheels only, building an sdist runs its code (pip's counterpart to --ignore-scripts)
        cmds.append(["uv", "sync", "--frozen", "--no-install-project", "--no-build"])
    for f in files:
        if f.name.startswith("requirements"):
            cmds.append(["uv", "pip", "install", "--no-build", "--target", "/tmp/pip-target", "-r", f.name])
    return cmds


def cache_dir(session: Session) -> Path:
    return session.state_dir.parent / "cache"


def prefetch(session: Session) -> int:
    import subprocess

    from .backends.bwrap import bwrap_argv
    from .session import run_session

    files = prefetch_files(session.project)
    cmds = prefetch_commands(files)
    if not cmds:
        print(f"agentbox: no lockfile in {session.project} ({', '.join(LOCKFILES)}, requirements*.txt)")
        return 2
    script = " && ".join(" ".join(c) for c in cmds)
    # Registries only: no model provider, so this sandbox has nobody to talk to but the registries.
    return run_session(session, ["bash", "-c", script],
                       lambda s, sock, ca, cmd: subprocess.call(bwrap_argv(s, sock, ca, [], cmd, work_files=files,
                                                                           cache=cache_dir(s), cache_writable=True)),
                       providers=(), mode="registries", exclusive=True)  # it writes the cache


def main(args) -> int:
    from .config import default_config_path, load_config, resolve

    s = resolve(load_config(default_config_path()), Path(args.dir), None, "bwrap", None)
    return prefetch(s)

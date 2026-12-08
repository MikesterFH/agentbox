"""Loads the global and project config by evaluating them with Nix."""
import json
import os
import platform
import stat
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from .secrets import config_dir

PROJECT_FILE = "agentbox.nix"
EVAL_TIMEOUT = 60  # seconds
_MEM_LIMIT = 2 << 30
# Only plain data may come out: no paths, functions, derivations or store-path strings.
_EXPR = """
let
  walk = x:
    if builtins.isPath x || builtins.isFunction x then throw "paths and functions are not allowed"
    else if builtins.isString x then (if builtins.hasContext x then throw "store paths and derivations are not allowed" else x)
    else if builtins.isList x then map walk x
    else if builtins.isAttrs x then
      (if (x.type or "") == "derivation" then throw "derivations are not allowed" else builtins.mapAttrs (_: walk) x)
    else x;
in walk ((import <cfg/agentbox.nix>) { placeholder = n: "agentbox-${n}-placeholder"; })
"""


def _limit_memory():
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_AS, (_MEM_LIMIT, _MEM_LIMIT))
    except (ImportError, ValueError, OSError):
        pass  # shortcut: no memory cap where RLIMIT_AS is unsupported (macOS), rely on the timeout


class ConfigError(Exception):
    pass


def global_config_path() -> Path:
    return config_dir() / "config.nix"


def eval_project(project: Path) -> dict | None:
    return eval_nearest(project)[1]


def eval_nearest(project: Path) -> tuple[Path | None, dict | None]:
    """The nearest agentbox.nix in `project` or its ancestors (a strict tree stays strict in its
    subdirectories), and its evaluation."""
    for d in (project, *project.parents):
        f = d / PROJECT_FILE
        try:  # O_NOFOLLOW + fstat on the opened fd: no gap between check and read
            fd = os.open(f, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError as e:
            raise ConfigError(f"{f} must be a regular file, not a symlink ({e.strerror})")
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            os.close(fd)
            raise ConfigError(f"{f} must be a regular file")
        if st.st_uid not in (os.getuid(), 0):  # e.g. a file another user dropped into /tmp
            os.close(fd)
            raise ConfigError(f"{f} is owned by uid {st.st_uid}, not by you or root")
        with os.fdopen(fd, "rb") as src:
            data = src.read()
        from .config import project_state
        from .guard import untrusted
        running = untrusted(f, data, project_state)
        if running:
            raise ConfigError(f"{f} was changed while a sandbox session on {running} ran, which has not checked it "
                              f"yet: wait for that session to end, or start agentbox in {running} once if it died")
        return f, _eval_bytes(data)
    return None, None


def _eval_bytes(data: bytes) -> dict:
    # Only a private copy of the file is visible to the restricted evaluation.
    with tempfile.TemporaryDirectory(prefix="agentbox-cfg-") as d:
        (Path(d) / PROJECT_FILE).write_bytes(data)
        try:
            r = subprocess.run(
                ["nix-instantiate", "--eval", "--strict", "--json", "--option", "restrict-eval", "true",
                 "--option", "allowed-uris", "", "--option", "nix-path", "", "-I", f"cfg={d}", "--expr", _EXPR],
                capture_output=True, text=True, timeout=EVAL_TIMEOUT, preexec_fn=_limit_memory,
                env={**os.environ, "NIX_PATH": ""})
        except subprocess.TimeoutExpired:
            raise ConfigError(f"{PROJECT_FILE}: evaluation took longer than {EVAL_TIMEOUT}s")
        if r.returncode != 0:
            raise ConfigError(f"{PROJECT_FILE}: {r.stderr.strip().replace(d, '.')}")
    out = json.loads(r.stdout)
    if not isinstance(out, dict):
        raise ConfigError(f"{PROJECT_FILE} must evaluate to an attribute set")
    return out


@dataclass(frozen=True)
class Build:
    out: Path
    vm: Path | None
    project: dict | None
    project_file: Path | None = None  # the agentbox.nix `project` came from (maybe an ancestor's)

    @property
    def policy(self) -> dict:
        return json.loads((self.out / "policy.json").read_text())

    def harness(self, name: str) -> dict:
        return json.loads((self.out / "harness" / f"{name}.json").read_text())

    def active(self, harness: str) -> list[dict]:
        """The integrations this harness uses: enabled for it and not skipped by its build."""
        skipped = self.harness(harness)["skipped"]
        return [i for i in self.policy["integrations"]
                if i["name"] not in skipped and harness in i.get("harnesses", [harness])]


def _system() -> str:
    arch = {"arm64": "aarch64", "amd64": "x86_64"}.get(platform.machine(), platform.machine())
    return f"{arch}-{'darwin' if sys.platform == 'darwin' else 'linux'}"


def _nix_build(attr: str, args: list[str], root: Path | None) -> Path:
    link = ["--out-link", str(root / f"session-{'env' if attr == 'env' else attr}")] if root else ["--no-out-link"]
    r = subprocess.run(["nix-build", *link, f"{os.environ['AGENTBOX_NIX']}/session.nix", *args, "-A", attr],
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise ConfigError(r.stderr.strip() or f"nix-build {attr} failed")
    return Path(r.stdout.strip().splitlines()[-1])


def build(project: Path, backend: str, default_mode: str, root: Path | None = None) -> Build:
    """`root`: where the out-links go, so the last build stays a GC root (None: unrooted)."""
    pf, cfg = eval_nearest(project)
    seam = os.environ.get("AGENTBOX_SESSION_BUILD")
    if seam:
        return Build(Path(seam), None, cfg, pf)
    g = global_config_path()
    args = ["--arg", "nixpkgs", os.environ["AGENTBOX_NIXPKGS"], "--argstr", "system", _system(),
            "--arg", "globalConfig", str(g.resolve()) if g.is_file() else "null",
            "--argstr", "projectJson", json.dumps(cfg), "--argstr", "defaultMode", default_mode]
    if root:
        root.mkdir(parents=True, exist_ok=True)
    out = _nix_build("env", args, root)
    vm = _nix_build("vm", [*args, "--arg", "microvm", os.environ["AGENTBOX_MICROVM"]], root) if backend == "microvm" else None
    return Build(out, vm, cfg, pf)


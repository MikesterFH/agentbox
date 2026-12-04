"""Loads the global and project config by evaluating them with Nix."""
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from .secrets import config_dir

PROJECT_FILE = "agentbox.nix"
_EXPR = '(import <cfg/agentbox.nix>) { placeholder = n: "agentbox-${n}-placeholder"; }'


class ConfigError(Exception):
    pass


def global_config_path() -> Path:
    return config_dir() / "config.nix"


def eval_project(project: Path) -> dict | None:
    f = project / PROJECT_FILE
    if f.is_symlink():
        raise ConfigError(f"{PROJECT_FILE} must not be a symlink")
    if not f.is_file():
        return None
    # Only a private copy of the file is visible to the restricted evaluation.
    with tempfile.TemporaryDirectory(prefix="agentbox-cfg-") as d:
        shutil.copyfile(f, Path(d) / PROJECT_FILE)
        r = subprocess.run(
            ["nix-instantiate", "--eval", "--strict", "--json", "--option", "restrict-eval", "true",
             "--option", "allowed-uris", "", "-I", f"cfg={d}", "--expr", _EXPR],
            capture_output=True, text=True)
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

    @property
    def policy(self) -> dict:
        return json.loads((self.out / "policy.json").read_text())

    def harness(self, name: str) -> dict:
        return json.loads((self.out / "harness" / f"{name}.json").read_text())


def _system() -> str:
    arch = {"arm64": "aarch64", "amd64": "x86_64"}.get(platform.machine(), platform.machine())
    return f"{arch}-{'darwin' if sys.platform == 'darwin' else 'linux'}"


def _nix_build(attr: str, args: list[str]) -> Path:
    r = subprocess.run(["nix-build", "--no-out-link", f"{os.environ['AGENTBOX_NIX']}/session.nix", *args, "-A", attr],
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise ConfigError(r.stderr.strip() or f"nix-build {attr} failed")
    return Path(r.stdout.strip().splitlines()[-1])


def build(project: Path, backend: str, default_mode: str) -> Build:
    cfg = eval_project(project)
    seam = os.environ.get("AGENTBOX_SESSION_BUILD")
    if seam:
        return Build(Path(seam), None, cfg)
    g = global_config_path()
    args = ["--arg", "nixpkgs", os.environ["AGENTBOX_NIXPKGS"], "--argstr", "system", _system(),
            "--arg", "globalConfig", str(g.resolve()) if g.is_file() else "null",
            "--argstr", "projectJson", json.dumps(cfg), "--argstr", "defaultMode", default_mode]
    out = _nix_build("env", args)
    vm = _nix_build("vm", [*args, "--arg", "microvm", os.environ["AGENTBOX_MICROVM"]]) if backend == "microvm" else None
    return Build(out, vm, cfg)


def integration_names(b: Build) -> list[str]:
    return sorted(i["name"] for i in b.policy["integrations"])

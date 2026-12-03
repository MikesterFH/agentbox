"""Host config (written by Nix, never by the project) and session resolution."""
import hashlib
import json
import os
from dataclasses import dataclass, field
from pathlib import Path

from .harness import HARNESSES, Harness

BACKENDS = ("microvm", "bwrap", "seatbelt")
MODES = ("registries", "strict")


@dataclass(frozen=True)
class HostConfig:
    harnesses: tuple[str, ...] = tuple(HARNESSES)
    default_harness: str = "claude-code"
    default_backend: str = "microvm"
    default_mode: str = "registries"
    projects: dict[str, dict] = field(default_factory=dict)
    litellm: dict | None = None  # {"url", "caFile"?}
    home_seed: Path | None = None  # host dir copied into every sandbox home at start


@dataclass(frozen=True)
class Session:
    project: Path
    harness: Harness
    backend: str
    mode: str
    state_dir: Path
    # Host LiteLLM config; after cli.activate also its "models", or None when not usable.
    litellm: dict | None = None
    home_seed: Path | None = None


def default_config_path() -> Path:
    return Path(os.environ.get("AGENTBOX_CONFIG_DIR", Path.home() / ".config/agentbox")) / "config.json"


def load_config(path: Path) -> HostConfig:
    if not path.exists():
        return HostConfig()
    d = json.loads(path.read_text())
    base = HostConfig()
    return HostConfig(
        harnesses=tuple(d.get("harnesses", base.harnesses)),
        default_harness=d.get("defaultHarness", base.default_harness),
        default_backend=d.get("defaultBackend", base.default_backend),
        default_mode=d.get("defaultMode", base.default_mode),
        projects={str(Path(k).resolve()): v for k, v in d.get("projects", {}).items()},
        litellm=_litellm(d.get("litellm")),
        home_seed=Path(d["homeSeed"]) if d.get("homeSeed") else None,
    )


def _litellm(ll: dict | None) -> dict | None:
    """The base URL without a trailing /v1, which agentbox appends itself."""
    if not ll:
        return ll
    return {**ll, "url": ll["url"].rstrip("/").removesuffix("/v1")}


def _pick(name: str, value: str, allowed) -> str:
    if value not in allowed:
        raise ValueError(f"unknown {name} {value!r}; allowed: {', '.join(allowed)}")
    return value


def resolve(cfg: HostConfig, project: Path, harness: str | None, backend: str | None, mode: str | None) -> Session:
    project = Path(project).resolve()  # the config key and the mount use the same real path
    from .secrets import config_dir
    for private in (config_dir(), Path.home() / ".local/state/agentbox"):
        if private.resolve().is_relative_to(project):
            raise ValueError(f"{project} contains {private}, which must never be mounted into a sandbox")
    # The closest configured ancestor applies: a strict customer tree stays strict in its subdirectories.
    over = next((cfg.projects[str(p)] for p in (project, *project.parents) if str(p) in cfg.projects), {})
    h = _pick("harness", harness or over.get("harness") or cfg.default_harness, tuple(HARNESSES))
    if h not in cfg.harnesses:
        raise ValueError(f"harness {h!r} is not enabled on this host; enabled: {', '.join(cfg.harnesses)}")
    b = _pick("backend", backend or cfg.default_backend, BACKENDS)
    m = _pick("mode", mode or over.get("mode") or cfg.default_mode, MODES)
    key = hashlib.sha256(str(project).encode()).hexdigest()[:16]
    state = Path.home() / ".local/state/agentbox" / key / h
    return Session(project, HARNESSES[h], b, m, state, cfg.litellm if "litellm" in HARNESSES[h].providers else None,
                   cfg.home_seed)

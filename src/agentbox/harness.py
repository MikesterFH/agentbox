"""Harness adapters: how each agent CLI is started and which provider it uses."""
import json
from dataclasses import dataclass, field

from .rules import PLACEHOLDERS


@dataclass(frozen=True)
class Harness:
    name: str
    providers: tuple[str, ...]
    command: tuple[str, ...]
    env: dict[str, str]
    # Files written into the sandbox home before start (path relative to it -> content).
    home_files: dict[str, str] = field(default_factory=dict)


_GH = PLACEHOLDERS["github-copilot"]

HARNESSES = {h.name: h for h in [
    Harness("claude-code", ("anthropic",), ("claude",), {
        "CLAUDE_CODE_OAUTH_TOKEN": PLACEHOLDERS["anthropic"],
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
    }),
    Harness("copilot", ("github-copilot",), ("copilot",), {"COPILOT_GITHUB_TOKEN": _GH}),
    # pi picks the provider whose credential is present; only Copilot's is.
    Harness("pi", ("github-copilot",), ("pi",), {"COPILOT_GITHUB_TOKEN": _GH}),
    # opencode loads its Copilot provider as a plugin, which reads auth.json.
    Harness("opencode", ("github-copilot",), ("opencode",), {"OPENCODE_DISABLE_AUTOUPDATE": "1"}, {
        ".local/share/opencode/auth.json": json.dumps(
            {"github-copilot": {"type": "oauth", "refresh": _GH, "access": _GH, "expires": 0}}),
    }),
]}

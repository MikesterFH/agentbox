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
_LL = PLACEHOLDERS["litellm"]

HARNESSES = {h.name: h for h in [
    Harness("claude-code", ("anthropic",), ("claude",), {
        "CLAUDE_CODE_OAUTH_TOKEN": PLACEHOLDERS["anthropic"],
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
    }),
    Harness("copilot", ("github-copilot",), ("copilot",), {"COPILOT_GITHUB_TOKEN": _GH}),
    # pi picks the provider whose credential is present; only Copilot's is.
    Harness("pi", ("github-copilot", "litellm"), ("pi",), {"COPILOT_GITHUB_TOKEN": _GH}),
    # opencode loads its Copilot provider as a plugin, which reads auth.json.
    Harness("opencode", ("github-copilot", "litellm"), ("opencode",), {"OPENCODE_DISABLE_AUTOUPDATE": "1"}, {
        ".local/share/opencode/auth.json": json.dumps(
            {"github-copilot": {"type": "oauth", "refresh": _GH, "access": _GH, "expires": 0}}),
    }),
]}


def home_files_for(h: Harness, litellm: dict | None) -> dict[str, str]:
    """The harness's fixed files plus, when LiteLLM is active, its provider entry.
    litellm: {"url": ..., "models": [...]}; the key in it is only ever the placeholder."""
    files = dict(h.home_files)
    if not litellm or "models" not in litellm:  # only cli.activate fills in the models
        return files
    base = litellm["url"].rstrip("/") + "/v1"
    if h.name == "pi":
        files[".pi/agent/models.json"] = json.dumps({"providers": {"litellm": {
            "baseUrl": base, "api": "openai-completions", "apiKey": _LL,
            "models": [{"id": m} for m in litellm["models"]]}}})
    elif h.name == "opencode":
        files[".config/opencode/opencode.json"] = json.dumps({
            "$schema": "https://opencode.ai/config.json",
            "provider": {"litellm": {"npm": "@ai-sdk/openai-compatible", "name": "LiteLLM",
                                     "options": {"baseURL": base, "apiKey": _LL},
                                     "models": {m: {} for m in litellm["models"]}}}})
    return files

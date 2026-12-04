"""Harness adapters: how each agent CLI is started and which provider it uses."""
import json
from dataclasses import dataclass, field
from pathlib import Path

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
    return files


# Where each harness keeps what `mcp add` / `plugin install` inside the sandbox would write
# (home-relative; a file or a whole directory). Removed at every session start.
NEUTRALISE: dict[str, tuple[str, ...]] = {
    "claude-code": (".claude/plugins",),
    "copilot": (".copilot/mcp-config.json", ".copilot/installed-plugins", ".cache/copilot/marketplaces"),
    # the whole dir: opencode also loads opencode.jsonc, config.json and plugin(s)/ from it (the seed is written after)
    "opencode": (".config/opencode", ".cache/opencode/npm"),
    "pi": (".pi/agent/mcp.json", ".pi/agent/npm", ".pi/agent/git", ".pi/agent/extensions"),
}
# JSON files that also hold harness state: only these keys are dropped (file path -> keys).
NEUTRALISE_KEYS: dict[str, dict[str, tuple[str, ...]]] = {
    "claude-code": {".claude/settings.json": ("enabledPlugins", "extraKnownMarketplaces"),
                    ".claude.json": ("mcpServers",)},
    "copilot": {".copilot/config.json": ("installedPlugins",), ".copilot/settings.json": ("enabledPlugins",)},
    "opencode": {},
    "pi": {".pi/agent/settings.json": ("packages",)},
}


def harness_command(s) -> list[str]:
    """The harness's own command plus the flags its MCP servers and plugins need."""
    return list(s.harness.command) + (s.build.harness(s.harness.name)["args"] if s.build else [])


def runtime_env(s) -> dict[str, str]:
    """Per-session env of the harness: the build's, plus for opencode the LiteLLM provider.
    OPENCODE_CONFIG_CONTENT layers over the global config, which is neutralised, so it carries the
    build's MCP config too (the runtime value cannot live in the store)."""
    env = dict(s.build.harness(s.harness.name)["env"]) if s.build else {}
    ll = s.litellm
    if s.harness.name == "opencode" and ll and "models" in ll:
        conf = {}
        if env.get("OPENCODE_CONFIG"):
            conf = json.loads(Path(env["OPENCODE_CONFIG"]).read_text())
        conf["provider"] = {"litellm": {"npm": "@ai-sdk/openai-compatible", "name": "LiteLLM",
                                        "options": {"baseURL": ll["url"].rstrip("/") + "/v1", "apiKey": _LL},
                                        "models": {m: {} for m in ll["models"]}}}
        env["OPENCODE_CONFIG_CONTENT"] = json.dumps(conf)
    return env

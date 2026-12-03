import json

from agentbox.harness import HARNESSES
from agentbox.rules import PLACEHOLDERS


def test_names():
    assert set(HARNESSES) == {"claude-code", "pi", "copilot", "opencode"}


def test_env_holds_only_placeholders():
    for h in HARNESSES.values():
        for k, v in h.env.items():
            if "TOKEN" in k or "KEY" in k:
                assert v in PLACEHOLDERS.values(), (h.name, k)


def test_third_party_harnesses_use_copilot_only():
    assert HARNESSES["pi"].providers == ("github-copilot",)
    assert HARNESSES["opencode"].providers == ("github-copilot",)


def test_claude_code_env():
    env = HARNESSES["claude-code"].env
    assert env["CLAUDE_CODE_OAUTH_TOKEN"] == PLACEHOLDERS["anthropic"]
    assert env["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] == "1"


def test_opencode_auth_file_holds_placeholder_only():
    files = HARNESSES["opencode"].home_files
    auth = json.loads(files[".local/share/opencode/auth.json"])
    assert auth["github-copilot"]["refresh"] == PLACEHOLDERS["github-copilot"]

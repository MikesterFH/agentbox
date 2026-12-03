from agentbox.rules import PLACEHOLDERS, Policy, Request, decide, mint

SECRETS = {"anthropic": "sk-ant-oat01-REAL", "github-copilot": "github_pat_REAL"}
CLAUDE = Policy(providers=("anthropic",), mode="registries")
COPILOT = Policy(providers=("github-copilot",), mode="registries")


def req(host, method="GET", headers=(), path="/"):
    return Request(host=host, method=method, path=path, headers=list(headers))


def hdr(verdict, name):
    return [v for k, v in verdict.headers if k.lower() == name]


def test_unknown_host_blocked():
    v = decide(CLAUDE, req("example.com"), SECRETS, {})
    assert not v.allow and v.reason.startswith("host")


def test_registry_get_allowed_in_registries_mode():
    assert decide(CLAUDE, req("registry.npmjs.org"), SECRETS, {}).allow


def test_registry_blocked_in_strict_mode():
    strict = Policy(providers=("anthropic",), mode="strict")
    v = decide(strict, req("registry.npmjs.org"), SECRETS, {})
    assert not v.allow and v.reason.startswith("host")


def test_registry_post_blocked():
    v = decide(CLAUDE, req("registry.npmjs.org", "PUT"), SECRETS, {})
    assert not v.allow and v.reason.startswith("method")


def test_github_api_post_blocked():
    v = decide(COPILOT, req("api.github.com", "POST", path="/gists"), SECRETS, {})
    assert not v.allow and v.reason.startswith("method")


def test_placeholder_swapped_for_real_secret():
    v = decide(CLAUDE, req("api.anthropic.com", "POST",
               [("Authorization", "Bearer " + PLACEHOLDERS["anthropic"])]), SECRETS, {})
    assert v.allow and hdr(v, "authorization") == ["Bearer sk-ant-oat01-REAL"]


def test_foreign_credential_blocked():
    v = decide(CLAUDE, req("api.anthropic.com", "POST", [("x-api-key", "sk-ant-api03-foreign")]), SECRETS, {})
    assert not v.allow and v.reason.startswith("credential")


def test_header_names_case_insensitive_and_repeated():
    v = decide(CLAUDE, req("api.anthropic.com", "POST", [
        ("Authorization", "Bearer " + PLACEHOLDERS["anthropic"]),
        ("AUTHORIZATION", "Bearer sk-ant-foreign"),
    ]), SECRETS, {})
    assert not v.allow and v.reason.startswith("credential")
    v = decide(CLAUDE, req("api.anthropic.com", "POST", [("X-Api-Key", "foreign")]), SECRETS, {})
    assert not v.allow


def test_no_credential_passes_unchanged():
    headers = [("accept", "application/json")]
    v = decide(CLAUDE, req("api.anthropic.com", headers=headers), SECRETS, {})
    assert v.allow and v.headers == headers


def test_placeholder_for_other_provider_blocked():
    v = decide(COPILOT, req("api.githubcopilot.com", "POST",
               [("Authorization", "Bearer " + PLACEHOLDERS["anthropic"])]), SECRETS, {})
    assert not v.allow and v.reason.startswith("credential")


def test_minted_copilot_token_swapped():
    minted = {}
    p = mint("tid=REALSESSION", minted)
    assert p.startswith("agentbox-copilot-") and len(p) == len("agentbox-copilot-") + 16
    v = decide(COPILOT, req("api.individual.githubcopilot.com", "POST", [("Authorization", "Bearer " + p)]), SECRETS, minted)
    assert v.allow and hdr(v, "authorization") == ["Bearer tid=REALSESSION"]


def test_provider_not_in_policy_blocked():
    v = decide(COPILOT, req("api.anthropic.com", "POST",
               [("Authorization", "Bearer " + PLACEHOLDERS["anthropic"])]), SECRETS, {})
    assert not v.allow and v.reason.startswith("host")


def test_github_token_swapped_on_get():
    v = decide(COPILOT, req("api.github.com", "GET",
               [("Authorization", "token " + PLACEHOLDERS["github-copilot"])], "/copilot_internal/v2/token"), SECRETS, {})
    assert v.allow and hdr(v, "authorization") == ["token github_pat_REAL"]


def test_claude_startup_check_read_only():
    assert decide(CLAUDE, req("platform.claude.com"), SECRETS, {}).allow
    assert not decide(CLAUDE, req("platform.claude.com", "POST"), SECRETS, {}).allow
    assert not decide(COPILOT, req("platform.claude.com"), SECRETS, {}).allow

import base64

import pytest

from agentbox.rules import (PLACEHOLDERS, Credential, Integration, Policy, Request, decide, host_rule, mint,
                            placeholder, policy_from_json)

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


ADO = Integration("azure-devops", (host_rule({"host": "dev.azure.com", "methods": "any"}),),
                  Credential("token", "authorization", "basic"))
NUGET = host_rule("api.nuget.org")
POL = Policy(providers=("anthropic",), mode="strict", integrations=(ADO,), hosts=(NUGET,))
SEC = {**SECRETS, "azure-devops": "REALPAT"}


def basic(user, pw): return "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()


def test_integration_basic_password_swapped():
    v = decide(POL, req("dev.azure.com", "POST", [("Authorization", basic("", placeholder("azure-devops")))]), SEC, {})
    assert v.allow and hdr(v, "authorization") == [basic("", "REALPAT")]


def test_integration_placeholder_not_swapped_on_other_host():
    v = decide(POL, req("api.anthropic.com", "POST", [("Authorization", "Bearer " + placeholder("azure-devops"))]), SEC, {})
    assert not v.allow


def test_integration_without_login_blocked():
    v = decide(POL, req("dev.azure.com", "GET", [("Authorization", basic("", placeholder("azure-devops")))]), SECRETS, {})
    assert not v.allow and "placeholder" in v.reason


def test_extra_host_read_only_in_strict_mode():
    assert decide(POL, req("api.nuget.org"), SEC, {}).allow
    assert not decide(POL, req("api.nuget.org", "POST"), SEC, {}).allow


def test_extra_host_drops_foreign_credentials():
    assert not decide(POL, req("api.nuget.org", "GET", [("Authorization", "Bearer x")]), SEC, {}).allow


@pytest.mark.parametrize("host,ok", [("x.visualstudio.com", True), ("a.b.visualstudio.com", True),
                                     ("visualstudio.com", False), ("evilvisualstudio.com", False)])
def test_wildcard_host(host, ok):
    assert host_rule("*.visualstudio.com").matches(host) is ok


def test_custom_header_swapped():
    i = Integration("gl", (host_rule({"host": "gitlab.example", "methods": "any"}),), Credential("token", "private-token"))
    v = decide(Policy((), "strict", integrations=(i,)), req("gitlab.example", "GET", [("Private-Token", placeholder("gl"))]), {"gl": "R"}, {})
    assert v.allow and hdr(v, "private-token") == ["R"]


def test_policy_from_json_roundtrip():
    p = policy_from_json({"providers": ["anthropic"], "mode": "strict", "hosts": ["api.nuget.org"],
                          "integrations": [{"name": "azure-devops", "hosts": [{"host": "dev.azure.com", "methods": "any"}],
                                            "credential": {"type": "token", "header": "authorization", "scheme": "basic"}}]})
    assert p.integrations[0] == ADO and p.hosts == (NUGET,)


def test_placeholder_format():
    assert placeholder("azure-devops") == "agentbox-azure-devops-placeholder"


@pytest.mark.parametrize("name", ["Bad", "anthropic", ""])
def test_policy_from_json_rejects_bad_names(name):
    with pytest.raises(ValueError):
        policy_from_json({"providers": [], "mode": "strict", "integrations": [{"name": name, "hosts": [], "credential": None}]})


def test_integration_without_credential_drops_cookie():
    i = Integration("plain", (host_rule({"host": "plain.example", "methods": "any"}),), None)
    v = decide(Policy((), "strict", integrations=(i,)), req("plain.example", "GET", [("Cookie", "s=evil"), ("X-A", "1")]), {}, {})
    assert v.allow and hdr(v, "cookie") == [] and hdr(v, "x-a") == ["1"]


def test_integration_with_credential_drops_cookie_and_swaps():
    v = decide(POL, req("dev.azure.com", "GET", [("Cookie", "s=evil"), ("Authorization", basic("", placeholder("azure-devops")))]), SEC, {})
    assert v.allow and hdr(v, "cookie") == [] and hdr(v, "authorization") == [basic("", "REALPAT")]

# Harnesses, providers, auto-mode and models

`LaunchSpec` = base → `configure(provider)` for every provider with a login → model → integrations
(`harness::compose`); two parts setting the same thing differently is an error.

**Auto-mode** is part of `base`, no switch: claude-code `--dangerously-skip-permissions`, copilot
`--allow-all-tools`, opencode `{"permission":"allow"}` in `OPENCODE_CONFIG_CONTENT`, pi asks nothing.
(Unverified against the pinned harness versions with real logins: see the PR notes.)

**Providers per session:** every provider of the harness with a login; LiteLLM also needs its URL
in the host config and a reachable model list (else it is left out with a note). The proxy allows
exactly those providers' hosts. None usable: refused with the `agentbox login` commands.
`shell --harness H` uses H's providers. `harnesses.list` reports usable providers and missing logins.

**Model:** `--model <provider>/<id>`: claude-code and copilot `--model <id>`, pi `--model <provider>/<id>`,
opencode the `model` key. A provider the harness lacks or without a login is refused, naming the
allowed ones.

**Model lists** (`agentbox models`, `models.list`, on the host): litellm `/v1/models`; anthropic
`GET /v1/models` with the OAuth token (beta header `oauth-2025-04-20`), falling back to the aliases
opus, sonnet, haiku, fable; github-copilot `GET api.githubcopilot.com/models` with the PAT, falling back to the catalog of the
pinned pi (`pi --list-models github-copilot`, offline, placeholder token). An
unreachable provider is reported, the rest shown. Neither endpoint was checked with real credentials.

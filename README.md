# agentbox

Runs an AI coding agent (Claude Code, pi, GitHub Copilot CLI, opencode) on a
project inside a sandbox whose only way out is a proxy on the host. The proxy
holds the real logins and lets requests through only to the model provider
(and, in `registries` mode, GET-only package registries).

Design: `docs/specs/2026-12-03-agentbox-design.md`.

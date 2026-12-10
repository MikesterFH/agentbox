# Paseo plugin

`paseo-plugin/` runs what Paseo starts in agentbox. `$AGENTBOX` (absolute path of the binary) must be
set for the Paseo daemon; without it every launch fails: never a silent fallback to unsandboxed.

**Agents.** Composer switch "In agentbox" (metadata `agentbox.enabled`, on by default:
`agent.create.before` saves `true` when the composer left it unset). The agent view shows
"Runs in agentbox" or "Not in agentbox: unsandboxed" (chat footer, on apps that have it).
`agent.open.before` maps the Paseo provider to a harness (`claude` → `claude-code`, `opencode`,
`copilot`, `pi`), asks the daemon API `harnesses.list` (harness enabled, a login present) and
`sandboxes.check` (agentbox.nix approved), and returns the wrap
`[AGENTBOX, "shell", "--harness", h, cwd, "--"]`. Each check fails the launch with the reason; an
unknown provider tells the user to turn the switch off. A switch change applies from the next launch.

**Terminals and setup/teardown scripts** (`terminal.create.before`, `command.run.before`): wrapped in
`agentbox shell <cwd> --` unless the workspace is switched off (Command Center: "agentbox: switch
terminals and scripts of this workspace in or out"). The list lives in
`~/.config/agentbox/paseo-workspaces.json`, which no sandbox mounts, so an agent cannot switch its
own workspace off; unreadable means everything sandboxed.

**API client** (`server/api.ts`): one JSON-RPC line over `$XDG_RUNTIME_DIR/agentbox/agentboxd.sock`;
when nothing answers it runs `agentbox list` once, which starts the daemon.

Tests: `node --test paseo-plugin/server/wrap.test.ts` (stubbed API, a fake daemon socket).

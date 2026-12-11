# Modules

```
main ─ cli ──┬─ start ── config, nixeval, approval, mounts, secrets, git, harness
             │     └──── guard ── worktree, fsx
             │     └──── session ── contract (spawns `agentbox proxy`), backends::{bwrap,seatbelt,microvm}
             ├─ client ── rpc ── daemon ── registry, models, clone
             │                    └──── supervisor ── start (the session)
             └─ proxy ─── rules ── gitrules, provider, oauth
```

| Module | Job |
|---|---|
| `fsx` | dir-fd relative file operations, `O_NOFOLLOW`/`O_EXCL`, flock: the base of every security check |
| `paths` | config, state and runtime dirs |
| `provider` | model providers: placeholder, hosts, header rules |
| `harness` | `Harness` trait; a `LaunchSpec` is composed base → provider → model → integrations; a conflict is an error |
| `config` | host config (`config.json`), `Session` resolution and its checks |
| `nixeval` | evaluating `agentbox.nix` (restricted, limited), building the session image |
| `approval` | approval of a project's `agentbox.nix` (hash under `~/.config/agentbox/allowed/`) |
| `mounts` | extra project mounts, checked against a blocklist |
| `guard`, `worktree` | protected files restored after the session; git worktrees read-only |
| `secrets`, `oauth`, `litellm` | logins on the host; OAuth for MCP integrations; LiteLLM's model list |
| `git` | the project's `origin`, git config of the sandbox home |
| `session`, `contract` | home preparation, proxy start (contract v1), the sandbox launch |
| `backends` | argv/profile per sandbox kind |
| `rules`, `gitrules` | the proxy's decisions per request |
| `start` | a whole session start, run by the supervisor |
| `rpc` | JSON-RPC lines, peer-UID check, SCM_RIGHTS |
| `daemon`, `supervisor`, `client` | API server, one process per session, the CLI's side |
| `registry` | `sandbox.json` and session entries on disk |
| `models`, `clone` | model lists; `run --repo` |

Test seams (env): `AGENTBOX_SESSION_BUILD` (skip nix-build), `AGENTBOX_TEST_SANDBOX` (record instead of
start), `AGENTBOX_TEST_EXEC`, `AGENTBOX_TEST_HOST_OS`, `AGENTBOX_TEST_KVM`, `AGENTBOX_TEST_LITELLM_MODELS`,
`AGENTBOX_VM_RUNNER`, `AGENTBOX_VIRTIOFSD`.

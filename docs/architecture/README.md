# agentbox architecture

agentbox runs an AI agent (a *harness*: claude-code, copilot, pi, opencode) on a project, isolated
in a sandbox (*backend*: microvm, bwrap, seatbelt), behind a proxy that swaps placeholder
credentials for the real ones. Everything is one Rust binary, `agentbox`.

| Page | What it covers |
|---|---|
| [modules.md](modules.md) | The crate's modules and who calls whom |
| [session.md](session.md) | One session from start to end: resolve, approve, build, guard, proxy, sandbox |
| [backends.md](backends.md) | microvm, bwrap, seatbelt; the sandbox definition |
| [trust.md](trust.md) | Trust boundaries, logins, files on disk |
| [proxy.md](proxy.md) | The proxy contract (v1) and its rules |
| [guard.md](guard.md) | Protected files, nested repos, restore after the session |
| [api.md](api.md) | The daemon and its JSON-RPC API |
| [sessions.md](sessions.md) | Supervisors, PTY/stdio, detach/attach, registry, rm/prune |
| [approval.md](approval.md) | Approving a project's agentbox.nix |
| [harnesses.md](harnesses.md) | Auto-mode, providers per session, model choice |
| [clone.md](clone.md) | `run --repo` |
| [paseo.md](paseo.md) | Paseo plugin: agent and workspace switches |
| [mounts.md](mounts.md) | Project mounts, blocklist, guard in mounts |
| [git.md](git.md) | git and the GitHub API through the proxy |
| [decisions.md](decisions.md) | Decisions and deviations from the spec, with reasons |

These pages change with the code: a change that alters a flow updates its page in the same commit.

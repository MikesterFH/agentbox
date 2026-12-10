# agentbox architecture

agentbox runs an AI agent (a *harness*: claude-code, copilot, pi, opencode) on a project, isolated
in a sandbox (*backend*: microvm, bwrap, seatbelt), behind a proxy that swaps placeholder
credentials for the real ones. Everything is one Rust binary, `agentbox`.

| Page | What it covers |
|---|---|
| [modules.md](modules.md) | The crate's modules and who calls whom |
| [session.md](session.md) | One session from start to end: resolve, approve, build, guard, proxy, sandbox |
| [proxy.md](proxy.md) | The proxy contract (v1) and its rules |
| [guard.md](guard.md) | Protected files, nested repos, restore after the session |
| [git.md](git.md) | git and the GitHub API through the proxy |
| [decisions.md](decisions.md) | Decisions and deviations from the spec, with reasons |

These pages change with the code: a change that alters a flow updates its page in the same commit.

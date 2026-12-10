# Backends

The sandbox the session's command runs in (`backends/`). Every backend sees the same thing: the
project at its host path (`/work` a link to it), the sandbox home (state dir of project + harness),
the CA cert, and one way out, the proxy on `127.0.0.1:8080` with `HTTP(S)_PROXY` set. The env is
cleared and rebuilt from the `LaunchSpec` (placeholders only). No fallback: a backend the host lacks
is refused with the next weaker one named.

| | microvm (default) | bwrap (Linux) | seatbelt (macOS) |
|---|---|---|---|
| Isolation | own kernel (cloud-hypervisor, microvm.nix guest) | namespaces, shared kernel | `sandbox-exec` profile, shared kernel |
| Files | virtiofs: `work` = project, `home` = sandbox home | bind mounts; `/nix/store` ro; nothing else of `$HOME` | reads allowed except `$HOME`, `/Volumes`, `/private/var/folders`; writes only project, home |
| Network | vsock → host socket → proxy | `--unshare-all`; socat in the sandbox to the proxy socket | outbound only to `localhost:<proxy port>` |
| Protected files | guard restores after the session | `--ro-bind` over them (`repo_binds`) | `deny file-write*` (`repo_denies`) |
| Not supported | worktrees, mounts, strict mode (refused with a message) | | strict mode |

**Sandbox definition** (`nix/session.nix`, built per configuration): the harnesses and a minimal
userland on `PATH` (`nix/sandbox-tools.nix`), the policy (`policy.json`), harness parts (MCP config,
args, env), `mounts.json`, and for microvm the guest image. `AGENTBOX_SESSION_BUILD` replaces the
build in tests.

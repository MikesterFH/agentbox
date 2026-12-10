# Trust boundaries, logins, files on disk

**Trusted:** the host user, the host config (`config.json` from Nix/home-manager), the agentbox
binary. **Untrusted:** everything in the sandbox (agent, project files, setup scripts), and a
project's `agentbox.nix` until approved. The proxy and the daemon run on the host as the user.

| Path | What | In a sandbox? |
|---|---|---|
| `~/.config/agentbox/config.json` | host config | never |
| `~/.config/agentbox/secrets/<provider>` | token, plain text, 0600 | never; placeholder instead |
| `~/.config/agentbox/secrets/<integration>` | `{"value"\|"oauth", "binding"}` | never |
| `~/.config/agentbox/ca/` | MITM CA key + cert | cert only |
| `~/.config/agentbox/allowed/` | approved `agentbox.nix` hashes | never |
| `~/.config/agentbox/paseo-workspaces.json` | Paseo workspaces switched out of agentbox | never |
| `~/.local/state/agentbox/<id>/<harness>/` | sandbox home | yes, as `$HOME` |
| `~/.local/state/agentbox/<id>/` | guard state, `sandbox.json`, `sessions/` | no |
| `~/.local/state/agentbox/clones/` | `run --repo` clones | the clone, as project |
| `$XDG_RUNTIME_DIR/agentbox/` (0700) | daemon and supervisor sockets (0600), logs | proxy socket only |

**Logins** (`agentbox login NAME`): a provider token (`anthropic`, `github-copilot`, `litellm`),
`github` (git and API), or an integration from `agentbox.nix`: a token, or an OAuth browser login
(discovery per RFC 9728/8414, dynamic registration, PKCE; refresh under a lock, rotated record
stored; a dead refresh token fails until a new login). An integration's stored credential is bound to
its hosts, header and scheme: when `agentbox.nix` changes them, the login no longer applies.

The sandbox only ever holds placeholders; the proxy swaps them for the real value on the hosts the
policy allows, and nowhere else.

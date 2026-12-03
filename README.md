# agentbox

Runs an AI coding agent (Claude Code, pi, GitHub Copilot CLI, opencode) on a
project inside a sandbox whose only way out is a proxy on the host. The proxy
holds the real logins and lets requests through only to the model provider
(and, in `registries` mode, GET-only package registries).
A company LiteLLM gateway can be a provider too.

## What it protects against

- **Accidents:** the agent sees the project (read-write at `/work`) and its
  own per-project home, nothing else: no real `$HOME`, `~/.ssh`, ssh-agent,
  git credentials, Docker, X11/Wayland or D-Bus.
- **Exfiltration:** neither the agent nor code it runs (tests, `postinstall`,
  a prompt injection) can reach any host but the provider's. A request to
  another host, a non-GET to a registry or GitHub, or a credential that is
  not agentbox's placeholder is answered with `403` and `x-agentbox: blocked`.
- **Token theft:** the sandbox only ever holds placeholders. The proxy swaps
  in the real credential on the way out; Copilot session tokens stay on the
  host too.

The code does reach the model provider. Whether a customer allows that is a
contract question.

## Install

As a flake input, with the home-manager module:

```nix
inputs.agentbox.url = "git+ssh://git@github.com/MikesterFH/agentbox";
# home-manager:
imports = [ inputs.agentbox.homeManagerModules.default ];
programs.agentbox = {
  enable = true;
  harnesses = [ "claude-code" "copilot" ];
  defaultHarness = "claude-code";
  defaultBackend = "bwrap";            # "microvm" (Linux default) needs /dev/kvm; macOS: "seatbelt"
  projects."/home/me/dev/client/acme".mode = "strict";
  # optional, for pi and opencode; keep the URL in private config, not a repo
  litellm = { url = "https://litellm.corp.example"; caFile = ./corp-ca.pem; };
};
```

The module writes `~/.config/agentbox/config.json`. Mode and harness come only
from there or from flags, never from the project.

## Use

```sh
claude setup-token | agentbox login anthropic          # once per host
agentbox login github-copilot < pat.txt                # fine-grained PAT, only "Copilot Requests"
agentbox login litellm                                 # LiteLLM virtual key, if litellm is configured
agentbox run                                           # default harness on the current directory
agentbox run --harness copilot ~/dev/client/acme
agentbox shell -- npm test                             # same isolation, any command
agentbox prefetch ~/dev/client/acme                    # strict mode: fill the dependency cache
agentbox doctor
```

Credentials live in `~/.config/agentbox/secrets/` (0600), the proxy CA in
`~/.config/agentbox/ca/`; only the CA certificate enters a sandbox. Session
state is in `~/.local/state/agentbox/<project hash>/`, with `proxy.log` (one
line per request, no query strings).

## Modes

- `registries` (default): provider plus GET/HEAD to npm, PyPI, crates.io and
  GitHub downloads.
- `strict`: provider only. Run `agentbox prefetch` first: it sees only the
  lockfiles and manifests, installs with scripts disabled, talks to
  registries only, and fills a per-project cache. A strict run gets that cache
  as a throwaway overlay with npm and uv offline.

## Harnesses

| Harness | Provider | Credential |
|---|---|---|
| `claude-code` | Anthropic | `claude setup-token` output |
| `copilot` | GitHub Copilot | fine-grained PAT ("Copilot Requests") |
| `pi` | GitHub Copilot and/or LiteLLM | same / LiteLLM virtual key |
| `opencode` | GitHub Copilot and/or LiteLLM | same |

Anthropic's terms limit subscription logins to its own clients, so pi and
opencode use Copilot or LiteLLM. With LiteLLM configured, agentbox fetches
its model list at session start and offers those models next to Copilot's
in the harness's model picker; unreachable (no VPN), the session starts
without it.

## Backends

- `microvm` (default on Linux): a microVM per session. Needs `/dev/kvm`;
  without it agentbox stops and names `--backend bwrap`, never falls back
  silently.
- `bwrap`: bubblewrap with every namespace unshared. Linux/WSL only. Weaker:
  the agent shares the host kernel.
- `seatbelt` (default on macOS): `sandbox-exec` with a deny-by-default
  profile. The only network exit is a per-session loopback port to the proxy;
  the real home is unreadable except the project and the session's own home;
  no Keychain, `open` or other system services. Weaker than bwrap: no mount
  namespace, so the agent sees host paths outside the home. `strict` mode is
  not supported yet.

## Not covered

Native Windows (use WSL), a microVM on macOS, git push from inside (push from
the host), and a repo-side config file.

## Development

```sh
nix develop -c pytest -q                       # unit tests
nix flake check                                # package + VM end-to-end test (Linux)
```

## License

MIT, see [LICENSE](LICENSE).

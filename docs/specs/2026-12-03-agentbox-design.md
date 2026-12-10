# Design: agentbox, isolated AI agent sessions

Status: approved (2026-12-03). Moved from the dotfiles repo.

## Intent

AI coding agents work on customer code. Two things must not happen:

1. **Accidents**: an agent changes or deletes anything outside the project.
2. **Exfiltration**: neither the agent nor customer code it runs (tests,
   build scripts, `postinstall`, prompt injection) can send data to anyone
   but the model provider.

The code does reach the model provider; whether that is allowed for a given
customer is a contract question, not one this tool answers.

## Goals

- One command starts a supported harness isolated on the current project:
  Claude Code, pi, GitHub Copilot CLI, opencode.
- Real logins (including subscription logins) never enter the sandbox: a
  host-side proxy holds them and swaps placeholders for real credentials.
- The only way out of the sandbox is that proxy, with a host allowlist.
- Two network modes per project, chosen on the host:
  - `registries` (default): model API plus GET-only package registries.
  - `strict`: model API only; dependencies fetched beforehand by `prefetch`.
- microVM is the default backend; bubblewrap only when asked for explicitly.
- Packaged as its own flake and pinned by the dotfiles as a flake input;
  harness versions are pinned together with their adapters.

## Non-goals

- Native Windows (runs in WSL on client machines).
- macOS Seatbelt backend (weak per-host network control; not needed when the
  Mac uses the microVM backend).
- ~~Pushing or any git remote access from inside~~ (replaced by issue 35): the agent may fetch from GitHub and push to the session's `origin` only, through the proxy with the host's GitHub login; the default branch cannot be deleted or force-pushed; PRs and comments on `origin` through the GitHub API. See docs/architecture/git.md.
- ~~A repo-side config file~~ (replaced by issue 33): a project's `agentbox.nix` may loosen
  (hosts, integrations, mounts), so it applies only after the user approved it (`agentbox allow`,
  see docs/architecture/approval.md).
- Using a Claude subscription with third-party harnesses (pi, opencode):
  Anthropic's terms restrict subscription logins to its own clients. pi and
  opencode use the Copilot provider (or API keys).

## Anti-goals

- Silent downgrade: missing KVM never falls back to bubblewrap on its own.
- Any real token, refresh token or the proxy CA's private key readable from
  inside the sandbox.
- The project (an untrusted repo) choosing its own isolation level.

## Spike result (2026-12-03)

`~/dev/agentbox-spike` (throwaway): bubblewrap with `--unshare-all`, the
only exit a unix socket to a host mitmproxy addon. With placeholder tokens:
unknown hosts, direct network, foreign Anthropic/GitHub credentials and
`POST` to GitHub were blocked; `~/.ssh` and the real home were invisible;
Claude Code 2.1.332 accepted the placeholder `CLAUDE_CODE_OAUTH_TOKEN` and
talked to `api.anthropic.com` only through the proxy (`/v1/messages`,
`/api/claude_code/settings`, `/api/claude_code/policy_limits`). The user
accepted the approach as proven.

Not verified by the spike: Copilot CLI with a real token (does it accept a
placeholder fine-grained PAT, does it use the `copilot_internal` token
exchange, does a session survive the ~30 min token refresh); pi; opencode;
the microVM backend. These are the first acceptance tests of the build.

## Approaches

- **Harness-native sandboxes** (Claude Code's own sandbox, etc.): no tool to
  build, but different per harness, no microVM, and the login sits inside the
  sandbox. Rejected: fails the exfiltration goal for subscription logins.
- **Sandbox only, keys inside**: simpler proxy (allowlist only). Rejected:
  a stolen token is usable from anywhere, and foreign keys to an allowed host
  are an exfiltration channel.
- **Sandbox + credential-swapping proxy on the host (chosen).** Proven by
  the spike.
- Delivery: inside the dotfiles vs. its own flake. Own flake (chosen): own
  release cadence and VM tests, usable without the dotfiles.

## Design

### CLI

```
agentbox run      [--harness H] [--backend microvm|bwrap] [--mode registries|strict] [DIR]
agentbox shell    [same flags]      # shell instead of a harness, same isolation
agentbox prefetch [DIR]             # strict mode: fill the dependency cache
agentbox login    PROVIDER          # store a real credential on the host
agentbox doctor                     # backends available here, credentials present
```

`DIR` defaults to the current directory. Flags override the host config.
Missing KVM with backend `microvm` is an error that names `--backend bwrap`.

### Host config

Written by Nix (home-manager module of the flake), never by the project:

- `harnesses` (subset of `claude-code`, `pi`, `copilot`, `opencode`),
  `defaultHarness`, `defaultBackend` (`microvm`), `defaultMode` (`registries`).
- `projects.<absolute path>.mode` (and optionally `.harness`) for overrides,
  e.g. `strict` for sensitive customers.

### Proxy

Runs on the host, started per `agentbox run`, reached by the sandbox only
through a unix socket (bwrap) or vsock (microVM), bridged to
`127.0.0.1:8080` inside.

- **Provider adapters** (`anthropic`, `github-copilot`, later `openai`):
  where the real credential is stored, which hosts it belongs to, how the
  placeholder is swapped, refresh handling. Copilot session tokens minted
  by the token exchange stay on the host; the sandbox gets a placeholder.
- **Harness adapters** (`claude-code`, `pi`, `copilot`, `opencode`): env
  vars, placeholders, CA path, which provider adapters they use. Claude Code:
  `CLAUDE_CODE_OAUTH_TOKEN` placeholder,
  `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`. Copilot CLI:
  `COPILOT_GITHUB_TOKEN` placeholder. pi and opencode: Copilot provider.
- **Rules**: a request to a host outside the allowlist, a non-allowed
  method, or a credential that is neither a placeholder nor a token the proxy
  minted is answered with 403 and header `x-agentbox: blocked`.
- **Allowlist**: provider hosts per harness adapter; in `registries` mode
  additionally, GET/HEAD only: `registry.npmjs.org`, `pypi.org`,
  `files.pythonhosted.org`, `crates.io`, `index.crates.io`,
  `static.crates.io`, `github.com`, `codeload.github.com`,
  `objects.githubusercontent.com`.
- **Log**: one line per request (verdict, method, host, path without query)
  in the session's state dir.

### LiteLLM (added 2026-12-03)

A company's LiteLLM gateway is a third provider, `litellm`, for pi and
opencode only; claude-code always uses its own subscription. Decided with
the user: pi and opencode may use GitHub Copilot and LiteLLM side by side.

- Host config `litellm = { url; caFile? }` (home-manager:
  `programs.agentbox.litellm`), kept in the machine's private config, never
  in a repo. Key: `agentbox login litellm` (a LiteLLM virtual key).
- The proxy allows exactly the host of `url`, any method, and swaps the
  placeholder `sk-agentbox-litellm-placeholder` for the real key.
- At session start the host fetches `/v1/models` with the real key and
  writes the provider entry pi (`~/.pi/agent/models.json`) and opencode
  (`opencode.json`, `@ai-sdk/openai-compatible`) need. No model list to
  maintain; if LiteLLM is unreachable (no VPN) the session starts without
  it and says so.
- A harness starts with the providers it has logins for; with none it
  stops and names the `agentbox login` commands.
- `caFile` is added to the public CAs for every upstream the proxy and the
  model fetch verify. Both accept a CA without key usage (Python's strict
  X.509 mode is off), so they agree on what is reachable.
- Approaches: a model list in the host config was rejected, it goes stale
  whenever the gateway changes. Not covered: an upstream company HTTP proxy.

### Secrets and CA

- Real credentials: `agentbox login` stores them in `~/.config/agentbox/`
  (mode 0600; macOS Keychain later). Claude Code: output of
  `claude setup-token`. Copilot: fine-grained PAT with only
  "Copilot Requests".
- The proxy CA is generated per host, private key 0600 and readable only by
  the proxy; only the certificate enters the sandbox
  (`NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`).

### Sandbox contents

- Read-write: the project at `/work`; a per-project, per-harness home at
  `~/.local/state/agentbox/<project hash>/<harness>` (holds placeholders
  only).
- Read-only: the harness and tool closure from the Nix store, the CA cert.
- Nothing else: no `~/.ssh`, no ssh-agent, Docker, Wayland/X11 or D-Bus
  sockets, no git credentials, no DNS (clients use the proxy via
  `HTTPS_PROXY`/`HTTP_PROXY`, `NODE_USE_ENV_PROXY=1`).

### Backends

- **microvm** (default): microvm.nix. Linux and WSL with `/dev/kvm`
  (cloud-hypervisor or qemu), project shared via virtiofs, proxy via vsock.
  macOS: vfkit; the aarch64-linux guest is built by the Mac's linux-builder.
- **bwrap**: as in the spike (`--unshare-all --die-with-parent
  --new-session`, `--clearenv`). Linux/WSL only.

### strict mode and prefetch

`prefetch` runs a separate sandbox with registry access that sees only the
lockfiles (not the source), with install scripts disabled, and fills a
per-project cache that `run` mounts read-only. First ecosystems: npm/pnpm
and uv/pip; cargo next.

### Language and packaging

The proxy is a mitmproxy addon (Python, as in the spike), so the CLI is
Python too. The flake exports `packages.default`,
`homeManagerModules.default` (host config) and `checks` (see Verification).
Harness packages come from nixpkgs (`claude-code`, `github-copilot-cli`,
`opencode`, pi from its own package or flake), pinned by the flake lock.

### Verification

- Unit: the proxy addon's rules (allow, method block, foreign credential,
  minted-token swap) against recorded flows.
- `nixosTest` per backend: boots a host, runs `checks.sh` from the spike in
  a session; every line must be `ok`.
- Manual acceptance with real logins: a Claude Code session and a Copilot
  session (> 30 min) work; pi and opencode work via the Copilot provider.

## Left to the builder

- Module layout of the Python package, microvm.nix hypervisor choice per
  platform, how `doctor` reports.
- How the per-project cache for `prefetch` is keyed.

## Integration with the dotfiles

The dotfiles pin this flake and wire it in (their plan, Task 9).

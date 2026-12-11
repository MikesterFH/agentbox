# agentbox

Runs an AI coding agent (Claude Code, pi, GitHub Copilot CLI, opencode) on a
project inside a sandbox whose only way out is a proxy on the host. The proxy
holds the real logins and lets requests through only to the model provider
(and, in `registries` mode, GET-only package registries).
A company LiteLLM gateway can be a provider too.

## What it protects against

- **Accidents:** the agent sees the project (read-write at its host path,
  also reachable as `/work`) and its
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
  # optional, for pi and opencode; keep the URL in private config, not a repo
  litellm = { url = "https://litellm.corp.example"; caFile = ./corp-ca.pem; };
};
```

The module writes `~/.config/agentbox/config.json` (host-only settings: enabled
harnesses, default backend, LiteLLM). Harness and backend come only from there
or from flags, never from a project file.

## Use

```sh
claude setup-token | agentbox login anthropic          # once per host
agentbox login github-copilot < pat.txt                # fine-grained PAT, only "Copilot Requests"
agentbox login litellm                                 # LiteLLM virtual key, if litellm is configured
agentbox run                                           # default harness on the current directory
agentbox run --harness copilot ~/dev/client/acme
agentbox shell -- npm test                             # same isolation, any command
agentbox prefetch ~/dev/client/acme                    # strict mode: fill the dependency cache
agentbox init [DIR]                                    # commented agentbox.nix template (--global: the global config)
agentbox login <integration> [DIR]                     # a project's or the global config's integration
agentbox build [--backend B] DIR                       # only build the session image (warms the store)
agentbox doctor                                        # backends, logins, config files, integrations
```

### As a launch command for an orchestrator

`agentbox shell DIR -- CMD...` is meant to wrap what a host orchestrator (such
as Paseo) starts: the project is mounted at its host path, so the
orchestrator's `cwd`, diffs and file paths are the same inside, and stdin,
stdout and stderr pass through unchanged. A harness command (`claude` with
the orchestrator's arguments) is on `PATH` and logs in through the proxy like
`agentbox run`; the sandbox holds only placeholders. A project below `/nix`,
`/proc`, `/dev`, `/run/agentbox`, `/home/agent` or `/work` is refused. On the
microvm backend the guest's stdio is its serial console, so a binary protocol
is not guaranteed to pass unchanged there yet.

Several bwrap or seatbelt sessions may run on one project at once (agents
and terminals side by side), sharing its sandbox home; a microvm session or
`agentbox prefetch` runs alone. Paths the orchestrator passes must exist in
the sandbox: the project, `/nix/store` and `/tmp`, not the host's `~` or
`/run/current-system` (so the command is `claude`, not the host's
`~/.local/bin/claude`, and a shell is a `/nix/store` path).

`paseo-plugin/` is a [Paseo](https://paseo.sh) plugin (Paseo ≥ 0.17.5) that
wraps every agent, terminal and workspace setup/teardown command in
`agentbox shell <cwd> --`. It takes the binary from `$AGENTBOX` (an absolute
path) and fails the launch when that is missing or not executable; there is
no unsandboxed fallback. A plugin that does not load runs no hook at all, so
the daemon should not find a usable `claude` or shell outside the sandbox
either (the homelab Paseo module does this).

### Git worktrees

When the project is a linked worktree (`git worktree add`), the main repo's
git dir is mounted at its host path too, so git works inside. What git on
the host runs or reads config from stays read-only: the shared `hooks/`,
`config` and `config.worktree`, `modules/` (the main checkout's submodules),
the other worktrees' dirs, this worktree's `config.worktree` and its `.git`
file. Absent ones are created empty first; a symlink there is refused. Only
the layout git itself writes counts (the back-pointer in
`<git dir>/worktrees/<name>/gitdir` must name this worktree, and the git dir
must lie outside the project and not contain it); any other `.git` file is
treated like a normal checkout. Objects and refs of the main repo are
writable, as they are for any worktree. Not covered: submodules of the
worktree itself (`<git dir>/worktrees/<name>/modules`). Not supported on
microvm yet. In a normal checkout `.git/config`, `.git/config.worktree`,
`.git/commondir` and the hooks are protected files (below), and with bwrap `.git/hooks/`,
`.git/modules/` and `.git/worktrees/` are read-only (seatbelt: not writable); `.git` itself cannot be
renamed or replaced,
so git on the host (an editor's `git status`, a commit) never runs a command
the sandbox put there. Git takes config and hooks from the dir a
`<git dir>/commondir` names, so agentbox writes one containing `./` (git
behaves as without it; a bare `.` breaks libgit2 and with it Nix flakes) and
mounts it read-only, in worktrees too; one that
points elsewhere is refused; git commands in the sandbox that write config
(`git config`, `git push -u`) fail. A symlink there is refused.

Credentials live in `~/.config/agentbox/secrets/` (0600), the proxy CA in
`~/.config/agentbox/ca/`; only the CA certificate enters a sandbox. Session
state is in `~/.local/state/agentbox/<project hash>/`, with `proxy.log` (one
line per request, no query strings).

## Configuration

Two Nix files, always merged: the global `~/.config/agentbox/config.nix`
(`agentbox init --global`; yours, may use `pkgs.<x>`) and `agentbox.nix` in
the project root (`agentbox init`). They set `packages` (nixpkgs names),
`network.mode`, `network.hosts` and `integrations`:

```nix
{ placeholder, ... }: {
  packages = [ "cmake" ];
  network.hosts = [ "api.nuget.org" { host = "internal.example"; methods = "any"; } ];
  integrations.corp = {
    mcp.url = "https://mcp.corp.example/mcp";
    hosts = [ { host = "mcp.corp.example"; methods = "any"; } ];
    credential.type = "token";                 # then: agentbox login corp
  };
}
```

Merge rules: lists concatenate (packages, hosts), `integrations` merge by name
(a same-named integration from the project replaces the global one wholesale, fields are not merged), scalars from the project override the global
ones. Hosts are GET/HEAD only unless `methods = "any"`: a streamable-HTTP MCP
server needs `methods = "any"` on its host, since its POSTs are blocked
otherwise. Integrations without `hosts` get no network.

The project file is data only: nixpkgs names, strings, lists, and plugin
sources pinned as `{ github; rev; hash; }`. A file that yields a derivation,
a path or a function is rejected before anything is built. A project file may
loosen the isolation (more hosts, `registries` mode); it is protected instead
by the sandbox not being able to write it (below), by a start line naming
what it loaded, and by a diff against the last run when it changed.

### Integrations and logins

An integration is an MCP server (`mcp.url` or `mcp.command`), a pinned plugin,
or both, with the hosts it may reach and optionally a credential. The sandbox
only sees `placeholder "<name>"`; the proxy swaps in the real token on that
integration's hosts. `agentbox login <name>` shows first what the token will
be bound to (hosts, header, scheme, type) and stores it with that binding; if
a project later changes the integration's hosts, header, scheme or type, the
session warns and sends no credential until you log in again. With
`credential.type = "oauth"`, `agentbox login <name>` opens the browser and the
host refreshes the token. Cookies from an integration's hosts are dropped.

Accepted risk: the placeholder is not a secret. Anything in the sandbox can
send it, and the proxy will swap in the real token, but only to that
integration's hosts, with that header and method rules.

### Protected files

The sandbox cannot change `agentbox.nix` or a harness's project-scope config
(`.claude/settings.json`, `.claude/settings.local.json`, `.mcp.json`,
`.github/mcp.json`, `opencode.json`, `.pi/mcp.json`), nor `.git/config`,
`.git/config.worktree`, `.git/commondir` or a git hook. With bwrap an existing
one is mounted read-only (at the project's host path), so the write fails, and
its dir (`.claude/`, `.github/`, `.pi/`) cannot be renamed and replaced (seatbelt:
the file and its dir are not writable). The microvm guest runs as root
and seatbelt cannot protect a file that does not exist yet, so there (and for
a file the session creates) the backstop applies: after the session agentbox
restores the file, or removes the new one, and keeps the sandbox's version as
`<name>.rejected`. A
committed symlink is left alone (only the link is guarded). If a restore ever
fails, agentbox writes a `restore-failed` marker in the project's state
directory and refuses to start until you have checked the listed files and
deleted it. On macOS (seatbelt) a process that calls `setsid` can outlive the
session and write later; the next start warns about protected files changed
since the last session ended.

With bwrap and seatbelt the sandbox cannot change `.git/config`, `.git/commondir`
or a hook that existed at the start, so agentbox leaves what host git wrote to
them during the session (`git remote add`, `git worktree add`); once a microvm
session ran alongside, it restores them too.

On microvm the backstop is the only guard: until the session ends, git on the
host sees a `.git/config` or hook the guest wrote, and `.git/modules/` is not
covered.

A repo nested in the project runs too: `git status` on the host enters a
submodule the index names, and an editor opens a repo it finds in a subdir.
So a nested `.git` file, and a nested `.git` dir's `config`, `config.worktree`,
`commondir` and hooks, are guarded like the files above: seatbelt cannot
create or change them (so `git init` or `git clone` inside the project fails
there), and after a session agentbox restores the ones that existed and
removes new ones (as `.rejected`; the rest of a new repo stays). A worktree
of the project's repo made inside it (`git worktree add`, `claude -w`) is kept:
the sandbox cannot make one, as `.git/worktrees/` is read-only (not on microvm). With bwrap
and microvm that happens only when the session ends: until then, git on the
host can run a nested repo the sandbox made.

An `agentbox.nix` in a subdirectory (it configures a session started there)
gets the backstop too, so does one the sandbox creates anywhere in the project.
Sessions running side by side on one project share the state the first one
started from, and the last one to end restores it. While sessions run, or after
one died before it restored, an `agentbox.nix` that differs from that state is
refused, also for a session in a subdirectory; the next start in the project
restores what a dead session left.

## Modes

Set with `network.mode`, or `--mode`, per run:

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

Native Windows (use WSL) and a microVM on macOS. git push from inside goes to
`origin` only, never deleting or rewriting its default branch. The microVM image is built per configuration (`agentbox build`
warms it).

## Development

```sh
nix develop -c cargo test                      # unit and integration tests
node --test paseo-plugin/server/wrap.test.ts   # Paseo plugin
nix flake check                                # package + VM end-to-end test (Linux)
```

## License

MIT, see [LICENSE](LICENSE).

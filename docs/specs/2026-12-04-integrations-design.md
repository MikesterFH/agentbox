# Design: integrations, project config and toolchains

Status: draft (2026-12-04). Extends `2026-12-03-agentbox-design.md`; where the
two disagree, this one wins (see "Changes to the base design").

## Intent

agentbox isolates an agent harness so it can neither damage the host nor send
data anywhere but the model provider. Real work needs more than the model:
MCP servers and plugins (integrations) that talk to other services, and
project-specific tools (cmake, gcc, Rust, .NET, …). Both must be possible
without weakening the isolation:

- every integration gets exactly the network access it needs, and its
  credential never enters the sandbox;
- the agent cannot add integrations, network access or tools to itself;
- every user configures their own harnesses and projects; agentbox stays a
  CLI with a config file, without a fixed list of supported integrations.

## Use case

1. `agentbox login <provider>` for at least one model provider (as today).
2. Integrations (MCP servers, plugins), network access and packages go into
   the config: a global file that always applies, and optionally one per
   project.
3. `agentbox login <integration>` stores the integration's token or runs its
   OAuth login, on the host.
4. `agentbox run` builds what the config describes (cached) and starts the
   sandbox, microVM by default.
5. While the sandbox runs, nothing inside can install plugins or MCP
   servers, open network access, or change the config.

## Goals

- Config files in Nix: global `~/.config/agentbox/config.nix`, per project
  `agentbox.nix` in the project root. Both are always merged.
- Integrations declared once: the MCP server or plugin, the hosts it may
  reach, the credential it needs.
- Credentials (token or OAuth) stored and used on the host only; the sandbox
  sees placeholders, the proxy swaps them, as for model providers today.
- Network access configurable in both files.
- Packages per project from nixpkgs, in every backend.
- Harness config generated from the integrations, read-only in the sandbox.
- `agentbox init [--global]` creates a config file.

## Non-goals

- A `trust` command or any confirmation step for project config (decided
  2026-12-04). Protection comes from the sandbox not being able to write it.
- OCI images. Tools come from nixpkgs; images may come later.
- Changing the config of a running sandbox. Changes apply on the next `run`.
- Integrations inside native Windows; agentbox stays Linux/WSL/macOS.

## Anti-goals

- A real token, refresh token or OAuth client secret readable in the sandbox
  or in the Nix store.
- The sandbox changing what the next `run` uses: config files, harness
  config, plugin set, network rules.
- An integration reaching hosts that are not declared for it.
- Plugins or MCP servers installed from inside the sandbox taking effect.

## Constraints

- One CLI, one config format. The logic stays small: the proxy treats model
  providers and user integrations the same way.
- All three backends (microvm, bwrap, seatbelt) behave the same from the
  user's point of view.
- microVM: cloud-hypervisor never connected a third virtiofsd in CI; stay at
  two shares (work, home) unless that is solved.
- Nix is available wherever agentbox runs (it is packaged as a flake).

## Approaches considered

1. **Integrations as data in agentbox's config (chosen).** The proxy's
   provider table becomes data. agentbox (in Nix) renders each harness's MCP
   and plugin config from the integrations, read-only. One place to edit.
2. **Harness-native config only, mounted read-only from the host.** Less
   logic in theory, but the harness dirs hold real tokens
   (`~/.claude/.credentials.json`, opencode `auth.json`, MCP headers in
   `~/.claude.json`), `~/.claude.json` mixes MCP servers with state the
   harness must write, plugins are registered by absolute host path, and the
   microVM cannot take more shares. Rejected.
3. **Harness-native sandboxes and APM policy.** Claude Code's sandbox network
   rules cover only shell commands, not MCP servers, hooks or plugins; APM's
   `apm-policy.yml` governs which MCP servers may be installed, not where they
   connect or with which credential. Neither keeps tokens out. Rejected as
   the mechanism; APM can still deliver skills (`homeSeed`).
4. **Config in a data format (TOML/JSON) instead of Nix.** Safer to evaluate,
   but the user wants Nix for packages and integrations. Chosen: Nix files;
   the project file may only select data (nixpkgs names, pinned sources),
   never define build steps (decided 2026-12-04, below).

## Design

### Config files and merging

```nix
# ~/.config/agentbox/config.nix (global) and <project>/agentbox.nix (project)
{ placeholder, ... }: {
  harness = "claude-code";          # global only: default harness
  backend = "microvm";              # global only: default backend

  packages = [ "cmake" "gcc" "dotnet-sdk_9" ];   # nixpkgs attribute names

  network = {
    mode  = "registries";           # registries | strict
    hosts = [                        # extra hosts without a credential
      "api.nuget.org"               # string: GET/HEAD only
      { host = "internal.example"; methods = "any"; }
    ];
  };

  integrations.azure-devops = {
    mcp = {
      command = "npx"; args = [ "-y" "@azure-devops/mcp@2.11.0" "myorg" ];
      env.ADO_MCP_AUTH_TOKEN = placeholder "azure-devops";   # whatever name the server expects
    };
    hosts = [ { host = "dev.azure.com"; methods = "any"; } ];
    credential = { type = "token"; header = "authorization"; scheme = "basic"; };
  };

  integrations.wix = {
    mcp = { url = "https://mcp.wix.com/mcp"; };
    hosts = [ { host = "mcp.wix.com"; methods = "any"; } ];
    credential = { type = "oauth"; };
  };

  integrations.superpowers = {
    plugin = { github = "obra/superpowers"; rev = "v7.0.2"; hash = "sha256-…"; };
    harnesses = [ "claude-code" ];  # plugins are harness-specific
  };
}
```

- `agentbox run` loads the global file, then `agentbox.nix` in the project
  root (the directory passed to `run`) if it exists, and merges them: lists
  concatenate (packages, hosts), `integrations` attrsets merge by name
  (project wins on a name clash), scalars from the project override global
  ones. `harness`, `backend` and host-only settings (LiteLLM gateway, logins)
  are global only.
- A project file is owned by whoever works on the host: it may loosen
  (more hosts, integrations, `mode = "registries"`). That is allowed because
  only the host can write it (see "Protecting the config").
- Integrations without `hosts` get no network. A plugin is files only unless
  it also declares `mcp`/`hosts`.
- The project file is data only (decided 2026-12-04): packages are nixpkgs
  attribute names, plugin sources are `{ github; rev; hash; }` (more source
  types later, always pinned with a hash), everything else strings, lists
  and attrsets. agentbox turns these into derivations with its own fixed
  expression. A project file that yields a derivation, a path or anything
  outside the schema is rejected before anything is built. The global file
  uses the same schema but is not restricted: only the host user writes it,
  and it may also pass `pkgs.<x>` derivations (an argument `pkgs` is given to
  the global file only).
- The existing per-project overrides in the host config
  (`projects."/path".mode`) are replaced by the project file.

### Evaluation and build

`agentbox run` calls `nix build` on agentbox's own expression, which imports
both files, validates them (unknown keys and wrong types are errors), and
builds one derivation per session configuration:

- the package environment (`buildEnv` of `packages`, plus the harness and
  the sandbox tools);
- the harness config (MCP config file, plugin dirs, per harness);
- the policy JSON for the proxy (providers, integrations, hosts, mode).

The result is cached by Nix; an unchanged config starts without a rebuild.
The project file is evaluated restricted: it gets no `pkgs`, may read no path
outside itself (`restrict-eval` or equivalent), and its result is validated
against the schema before any build. So a cloned repo's file can neither run
build steps on the host nor pull host files (e.g.
`~/.config/agentbox/secrets`) into the store or the sandbox. The only things
built from it are nixpkgs packages by name and pinned sources fetched by
agentbox's own fetcher.

### Network

The proxy's provider table (`PROVIDER_HOSTS`) and the integrations use one
shape: name, hosts with methods, optional credential. Built-in model
providers stay built in; integrations and `network.hosts` come from the
policy JSON. Rules stay as today: a host outside the list, a method not
allowed, or a credential that is not a placeholder is a 403 with
`x-agentbox: blocked`. `network.mode` keeps its meaning (`registries` adds
the GET-only registry hosts, `strict` does not).

### Credentials

- `agentbox login <name>` accepts a model provider or an integration name
  from the merged config (of the current directory's project).
- `type = "token"`: the value is read from stdin and stored 0600 like a
  provider token. The config refers to it with `placeholder "<name>"`, a
  fixed string per integration, wherever the server expects it: `mcp.env`,
  `mcp.args` or `mcp.headers` (http servers). agentbox knows no per-server
  conventions (my call). The proxy swaps it on the
  integration's hosts only, in the configured `header`. `scheme = "basic"`
  means the credential is the password of HTTP Basic auth (Azure DevOps
  PATs): the proxy decodes the header, swaps the placeholder, re-encodes.
- `type = "oauth"`: `agentbox login <name>` runs the OAuth flow on the host
  (authorization code with PKCE, loopback redirect, browser on the host; for
  remote MCP servers discovery and dynamic client registration as the MCP
  authorization spec describes). The refresh token stays on the host; the
  proxy keeps a current access token and injects it as `Bearer` on the
  integration's hosts. The rendered MCP config gives the harness a
  placeholder header, so the harness never starts its own OAuth flow.
- Accepted risk (decided 2026-12-04): the proxy cannot tell which process in
  the sandbox sent a request, so the agent itself can use an integration's
  placeholder (e.g. `curl` to `dev.azure.com`) and get the real credential
  swapped in. It never sees the credential, and the request can only reach
  that integration's hosts with its allowed methods. Users limit this with
  narrow tokens (scopes) and `methods`.
- Credentials are keyed by integration name. Two projects that define an
  integration with the same name share its login.

### Harness config, read-only

agentbox renders, per harness, only the files that carry integrations, into
the store, and points the harness at them by flag or env var so nothing
mutable in the home has to change. Verified 2026-12-04 against the pinned
versions (flake nixpkgs `478c831`): claude-code 2.1.332, github-copilot-cli
1.0.114, opencode 2.4.1, pi-coding-agent 1.7.0.

| Harness | MCP | Plugins |
|---|---|---|
| claude-code | `--mcp-config <configs...>` (JSON files or strings) with `--strict-mcp-config` ("only use MCP servers from --mcp-config, ignoring all other MCP configurations"), both exist | `--plugin-dir <path>` (directory or .zip; repeatable), exists |
| copilot | `--additional-mcp-config <json>` (JSON string or `@file`; repeatable). It only *augments* `~/.copilot/mcp-config.json`, there is no strict mode; `--disable-builtin-mcps` drops the built-in github MCP | copilot **has** plugins (`copilot plugin install/list/enable/disable/marketplace`); `--plugin-dir <directory>` loads one from a directory (repeatable) |
| opencode | `OPENCODE_CONFIG=<file>` and `OPENCODE_CONFIG_CONTENT=<inline JSON>` both work and are layered *on top of* the global `~/.config/opencode/opencode.json` and the project `opencode.json`, not instead of them. Use `OPENCODE_CONFIG_CONTENT` for the LiteLLM provider entry (runtime value) and `OPENCODE_CONFIG` for the store file. `OPENCODE_DISABLE_PROJECT_CONFIG=1` skips the project's `opencode.json` (work dir is writable). MCP lives under `mcp.servers.<name>` (`type: local\|remote`, `command` as array) | `plugins: [npm package]` in the same config, so the same store file; no flag for a plugin dir |
| pi | **has MCP** (built in, `pi mcp add/list`, `--no-mcp` turns it off). No flag takes an mcp.json path. Servers come from `~/.pi/agent/mcp.json` (wins) and, in trusted projects, `.pi/mcp.json`. Read-only route: `-e <store file>` extension calling `pi.registerMcpServer(name, config)` (config has the `mcp.json` entry shape; loaded per session, never saved; a same-named `mcp.json` entry takes precedence, so delete the home file). `--agent-dir`/`PI_CODING_AGENT_DIR` moves the whole config dir (not needed). Registration via `-e` read from the docs, not run end to end | pi "packages" (`pi install npm:...\|git:...\|./path`, recorded in `settings.json` `packages`) and extensions (`-e <path>`, `-ne` ignores discovered ones, explicit `-e` still loads) |

An integration that a harness cannot use is skipped for that harness, with a
one-line note at start. Store paths are read-only in every backend, so the
agent cannot change them. The harness's own state (sessions, `~/.claude.json`
onboarding) stays in the writable per-project home.

Installing a plugin or MCP server from inside the sandbox (e.g.
`claude plugin install`, `claude mcp add`) writes only into the writable
home. To keep it from taking effect: the harness is always started with the
flags above, and the files below are deleted (or have only the named keys
removed) at session start (`write_home_files` already rewrites files there).
Only claude has a strict mode; for the others the home files are the only
barrier, so the delete is load-bearing. Checked by running each harness's
install and MCP-add commands against a scratch `HOME` and listing what
changed.

`NEUTRALISE` (relative to the harness home; whole file or directory unless
a key is named):

- claude-code: `.claude/plugins/` (`installed_plugins.json`,
  `known_marketplaces.json`, `marketplaces/`, `cache/`), `.claude/settings.json`
  keys `enabledPlugins` and `extraKnownMarketplaces`, `.claude.json` key
  `mcpServers` (user-scope `claude mcp add`; the project scope writes
  `.mcp.json` in the work dir, which `--strict-mcp-config` ignores).
- copilot: `.copilot/mcp-config.json` (`copilot mcp add`),
  `.copilot/installed-plugins/`, `.copilot/config.json` key
  `installedPlugins`, `.copilot/settings.json` key `enabledPlugins`,
  `.cache/copilot/marketplaces/`.
- opencode: `.config/opencode/opencode.json` (global `mcp add --global` and
  `plugin add` write here; it holds `mcp` and `plugins`),
  `.cache/opencode/npm/` (installed plugin packages). Without `--global`,
  `opencode mcp add` writes `opencode.json` into the *work dir*, covered by
  `OPENCODE_DISABLE_PROJECT_CONFIG=1`. Check `.config/opencode/` for
  auto-loaded `plugin(s)/`, `command/`, `agent/` dirs when building.
- pi: `.pi/agent/mcp.json`, `.pi/agent/settings.json` key `packages`,
  `.pi/agent/npm/`, `.pi/agent/git/`, `.pi/agent/extensions/` (auto-discovered
  extensions; `-ne -e builtin:mcp -e <store file>` is the alternative to
  deleting them).

Not covered by the home, flagged for the builder: Claude's project
`.claude/settings.json` and Copilot's `.mcp.json` / `.github/mcp.json` live in
the writable work dir, so the agent can write them. Claude's `.mcp.json` is
ignored by `--strict-mcp-config`; Copilot has no flag to ignore workspace MCP
config, and pi reads `.pi/mcp.json` only in a trusted project.

`homeSeed` (skills copied in at start, used by the dotfiles for APM skills)
stays as it is.

### Packages and backends

- **bwrap, seatbelt**: the session's package environment is added to `PATH`
  (bwrap binds its store closure; seatbelt can already read the store).
- **microvm**: one guest image per session configuration (packages + harness
  config + tools), built with microvm.nix and cached by Nix, instead of the
  one shared image today. My call: this keeps the two-share limit; sharing
  the host store would need a third share.

### Protecting the config

No trust step. Requirement: nothing written inside the sandbox can change
the effective config of a later `run`. The only file at risk is
`<project>/agentbox.nix` (the project is writable at `/work`); everything
else lives in the store or on the host. My call:

- The path `<project>/agentbox.nix` is read-only inside the sandbox where
  that is cheap: bwrap binds an existing file read-only (binding a
  placeholder for a missing file would create it on the host), seatbelt
  denies `file-write*` on that literal path, existing or not. The microVM
  relies on the backstop alone for now (its session runs as root in the
  guest; an unprivileged session user is the upgrade if needed).
- Backstop for every backend: agentbox hashes the file (or its absence) at
  session start and again after the sandbox exits. A difference means the
  sandbox wrote it: agentbox restores the start state, keeps the sandbox's
  version as `agentbox.nix.rejected`, and prints a warning.
- Files reaching the project from the host (`git clone`, `git pull`, an
  editor) are the host's doing and apply. A cloned customer repo with its own
  `agentbox.nix` therefore configures its own sandbox; the user is told at
  start which project file was loaded and what it adds (integrations, hosts,
  mode), in one line each.
- Changes are made visible, not blocked (decided 2026-12-04): `/work`
  includes `.git`, so the agent can commit an `agentbox.nix` that a later
  `git checkout`/`pull` on the host brings into the working tree. agentbox
  stores, on the host, the hash and a copy of the project file used by the
  last `run` of that project. When the file differs (new, changed or
  removed), `run` prints the diff before starting and then starts; no
  confirmation.

### CLI

```
agentbox init [--global]      write a commented config file (project: ./agentbox.nix)
agentbox login NAME           provider or integration: token from stdin, or OAuth in the browser
agentbox run   [--harness H] [--backend B] [DIR]   build (cached) and start
agentbox shell [same] [-- CMD]
agentbox prefetch [DIR]
agentbox doctor               also: config files found, integrations without login
```

`init` writes a file with every option commented out; it refuses to
overwrite an existing one.

## Changes to the base design

- "A repo-side config file. If one is added later it may only tighten" (non
  goal) and "The project choosing its own isolation level" (anti-goal) are
  replaced: a project file may loosen, and protection comes from the sandbox
  not being able to write it. The remaining risk is a project file that
  arrives through git and is used without review; the start message and the
  diff against the last run make it visible.
- `projects.<path>` overrides in the host config are replaced by
  `agentbox.nix`.
- The home-manager module keeps writing only the host-only settings
  (`config.json`: enabled harnesses, default backend, LiteLLM, `homeSeed`).
  `config.nix` is the user's file, created by `agentbox init --global` and
  edited by hand; it is merged after the host settings (my call: no
  integration options in home-manager, one place for integrations).

## Left to the builder

- The exact Nix interface (function arguments, module system or plain
  attrsets, how validation errors read).
- How `restrict-eval` is applied with flakes, and whether the global file is
  evaluated restricted too.
- How the policy JSON reaches the proxy, and the placeholder format.
- Rendering of each harness's MCP config format.
- The OAuth client details (redirect port, client registration storage,
  refresh timing).
- Phasing: token integrations and packages first, OAuth second is fine.

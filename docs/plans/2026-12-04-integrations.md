# Integrations, project config and toolchains Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** MCP servers, plugins, network access and packages configured in a global `config.nix` and a per-project `agentbox.nix`, built by Nix at `agentbox run`, with integration credentials (token, then OAuth) kept on the host and swapped by the proxy.

**Architecture:** The CLI evaluates the project file restricted (no `pkgs`, only the file itself readable) to JSON, then `nix-build`s `nix/session.nix`, which validates and merges both files and produces one store directory per session configuration: a package environment (`bin/`), `policy.json` for the proxy and `harness/<name>.json` (extra args and env pointing at rendered MCP/plugin files in the store). The proxy's rules grow from a fixed provider table to providers + integrations + extra hosts. Backends take `PATH` and harness args from that directory; the microVM gets a guest image built per configuration.

**Tech Stack:** Python 3 (mitmproxy addon, CLI), Nix (nixpkgs, microvm.nix, nixosTest), pytest.

**Spec:** `docs/specs/2026-12-04-integrations-design.md` (extends `docs/specs/2026-12-03-agentbox-design.md`)

## Global Constraints

- Global config `~/.config/agentbox/config.nix` (under `AGENTBOX_CONFIG_DIR` when set); project config `agentbox.nix` in the project root. Both merged: lists concatenate, `integrations` merge by name (project wins), project scalars override; `harness`, `backend` global only.
- Project file is data only: no `pkgs` argument, packages are nixpkgs attribute names, plugin sources `{ github; rev; hash; }`; a derivation, path or unknown key is rejected before anything is built.
- Config files receive `placeholder`; `placeholder "<name>"` is exactly `agentbox-<name>-placeholder`.
- Host entries: a string means GET/HEAD only; `{ host; methods = "any"; }` allows every method; `*.example.com` matches any subdomain, never `example.com` itself.
- Credentials: `type = "token"` (stdin, 0600) or `type = "oauth"`; `header` (default `authorization`); `scheme = "basic"` swaps the password inside HTTP Basic.
- No real token, refresh token or client secret in the store, the sandbox, logs or argv.
- Blocked requests: 403 with header `x-agentbox: blocked` (unchanged).
- microVM stays at two virtiofs shares (work, home).
- No `trust` command and no confirmation prompt anywhere.
- Commits: `agentbox: <what changed>` (docs: `docs:`), body says why, no attribution trailers.

## Review Focus

- `agentbox.nix` that is a symlink (e.g. to `~/.config/agentbox/secrets/anthropic`): `run` refuses with a message naming the file; nothing is evaluated. Test in Task 4.
- Project file with a syntax error or a key outside the schema: one error naming `agentbox.nix` and the key, no build, no sandbox. Tests in Tasks 3 and 4.
- Integration named like a provider (`anthropic`, `github-copilot`, `litellm`) or with characters outside `[a-z0-9-]`: rejected at validation. Tests in Tasks 1 and 3.
- Wildcard host `*.visualstudio.com`: matches `x.visualstudio.com` and `a.b.visualstudio.com`, not `visualstudio.com` or `evilvisualstudio.com`. Test in Task 1.
- Integration declared but never logged in: the session starts with one warning line per such integration, and its placeholder is blocked (403), never forwarded. Tests in Tasks 1 and 6.

---

### Task 1: Verify the harness interfaces

Everything later renders against these flags; check them on the harness versions this flake pins before writing code.

**Files:**
- Modify: `docs/specs/2026-12-04-integrations-design.md` (the harness table)

**Interfaces:**
- Produces: the verified table, plus `NEUTRALISE` paths per harness (files in the home through which an install from inside the sandbox would take effect), used by Task 6.

- [ ] **Step 1: Check each flag against the pinned packages**

Run: `nix shell path:.#packages.x86_64-linux.default -c bash -c 'claude --help; copilot --help; opencode --help; pi --help' 2>&1 | grep -n -i -E 'mcp|plugin|config'`
Confirm or replace: Claude Code `--mcp-config`, `--strict-mcp-config`, `--plugin-dir`; Copilot `--additional-mcp-config` (and whether it has plugins); opencode `OPENCODE_CONFIG` / `OPENCODE_CONFIG_CONTENT` (inline JSON; needed to merge the LiteLLM provider at runtime); pi MCP support.

- [ ] **Step 2: Find where each harness persists installs**

For each harness, run an install inside `agentbox shell --backend bwrap` (dummy login) and list what changed under the session home: `find ~/.local/state/agentbox/*/<harness> -newer <marker>`. Record the paths (e.g. `.claude/plugins`, `.claude/settings.json` `enabledPlugins`, `.copilot/mcp-config.json`, `.config/opencode/opencode.json`).

- [ ] **Step 3: Update the spec table and add the `NEUTRALISE` list**

- [ ] **Step 4: Commit**

```bash
git add docs/specs/2026-12-04-integrations-design.md
git commit -m "docs: harness flags and install paths verified for integrations"
```

### Task 2: Proxy rules for integrations and extra hosts

**Files:**
- Modify: `src/agentbox/rules.py`
- Modify: `src/agentbox/addon.py` (`from_env`)
- Test: `tests/test_rules.py`

**Interfaces:**
- Produces (in `rules.py`):
  - `NAME_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")`
  - `def placeholder(name: str) -> str` → `f"agentbox-{name}-placeholder"`
  - `@dataclass(frozen=True) class HostRule: host: str; methods: frozenset[str] | None` (None = any) with `def matches(self, host: str) -> bool`
  - `def host_rule(entry: str | dict) -> HostRule` (`"x"` → GET/HEAD; `{"host","methods":"any"|"read"}`)
  - `@dataclass(frozen=True) class Credential: type: str; header: str = "authorization"; scheme: str | None = None`
  - `@dataclass(frozen=True) class Integration: name: str; hosts: tuple[HostRule, ...]; credential: Credential | None`
  - `Policy` gains `integrations: tuple[Integration, ...] = ()` and `hosts: tuple[HostRule, ...] = ()`
  - `def policy_from_json(d: dict) -> Policy` (keys: `providers`, `mode`, `litellm_host`, `integrations`, `hosts`; the shape of `policy.json` from Task 3 plus the runtime keys)
  - `decide(policy, req, secrets, minted)` unchanged signature; `secrets` keys are provider or integration names.
- Consumes: nothing new.

- [ ] **Step 1: Write the failing tests**

```python
ADO = Integration("azure-devops", (host_rule({"host": "dev.azure.com", "methods": "any"}),),
                  Credential("token", "authorization", "basic"))
NUGET = host_rule("api.nuget.org")
POL = Policy(providers=("anthropic",), mode="strict", integrations=(ADO,), hosts=(NUGET,))
SEC = {**SECRETS, "azure-devops": "REALPAT"}

def basic(user, pw): return "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()

def test_integration_basic_password_swapped():
    v = decide(POL, req("dev.azure.com", "POST", [("Authorization", basic("", placeholder("azure-devops")))]), SEC, {})
    assert v.allow and hdr(v, "authorization") == [basic("", "REALPAT")]

def test_integration_placeholder_not_swapped_on_other_host():
    v = decide(POL, req("api.anthropic.com", "POST", [("Authorization", "Bearer " + placeholder("azure-devops"))]), SEC, {})
    assert not v.allow

def test_integration_without_login_blocked():
    v = decide(POL, req("dev.azure.com", "GET", [("Authorization", basic("", placeholder("azure-devops")))]), SECRETS, {})
    assert not v.allow and "placeholder" in v.reason

def test_extra_host_read_only_in_strict_mode():
    assert decide(POL, req("api.nuget.org"), SEC, {}).allow
    assert not decide(POL, req("api.nuget.org", "POST"), SEC, {}).allow

def test_extra_host_drops_foreign_credentials():
    assert not decide(POL, req("api.nuget.org", "GET", [("Authorization", "Bearer x")]), SEC, {}).allow

@pytest.mark.parametrize("host,ok", [("x.visualstudio.com", True), ("a.b.visualstudio.com", True),
                                     ("visualstudio.com", False), ("evilvisualstudio.com", False)])
def test_wildcard_host(host, ok):
    assert host_rule("*.visualstudio.com").matches(host) is ok

def test_custom_header_swapped():
    i = Integration("gl", (host_rule({"host": "gitlab.example", "methods": "any"}),), Credential("token", "private-token"))
    v = decide(Policy((), "strict", integrations=(i,)), req("gitlab.example", "GET", [("Private-Token", placeholder("gl"))]), {"gl": "R"}, {})
    assert v.allow and hdr(v, "private-token") == ["R"]

def test_policy_from_json_roundtrip():
    p = policy_from_json({"providers": ["anthropic"], "mode": "strict", "hosts": ["api.nuget.org"],
                          "integrations": [{"name": "azure-devops", "hosts": [{"host": "dev.azure.com", "methods": "any"}],
                                            "credential": {"type": "token", "header": "authorization", "scheme": "basic"}}]})
    assert p.integrations[0] == ADO and p.hosts == (NUGET,)

def test_placeholder_format():
    assert placeholder("azure-devops") == "agentbox-azure-devops-placeholder"
```

- [ ] **Step 2: Run to verify they fail**

Run: `nix develop -c pytest tests/test_rules.py -q`
Expected: ImportError for `Integration`/`host_rule`/`placeholder`.

- [ ] **Step 3: Implement in `rules.py`**

Order in `_route`: providers, then integrations, then `policy.hosts`, then registries (`registries` mode). An integration's credential header is checked in addition to `CRED_HEADERS`; only that integration's own placeholder is swapped there; any other credential in a credential header blocks. Hosts without a credential (extra hosts, registries) block any credential header and drop cookies, as registries do today. For `scheme == "basic"` decode `Basic <b64>`, swap a password equal to the placeholder, re-encode; anything else in that header blocks. `addon.from_env` builds the policy with `policy_from_json`.

- [ ] **Step 4: Run the whole suite**

Run: `nix develop -c pytest -q`
Expected: all pass (existing provider tests unchanged).

- [ ] **Step 5: Commit**

```bash
git add src/agentbox/rules.py src/agentbox/addon.py tests/test_rules.py
git commit -m "agentbox: proxy rules for integrations and extra hosts"
```

### Task 3: Nix config layer (`nix/config-lib.nix`, `nix/session.nix`)

**Files:**
- Create: `nix/config-lib.nix`, `nix/session.nix`
- Modify: `nix/microvm.nix` (take `tools` from an argument instead of `sandbox-tools.nix`), `flake.nix` (checks)
- Test: `nix/tests/config-lib.nix` (flake check `config-lib`)

**Interfaces:**
- Produces (`nix/config-lib.nix`, `{ lib }:` →):
  - `placeholder :: string -> string` (`"agentbox-${name}-placeholder"`)
  - `checkProject :: attrs -> [string]` and `checkGlobal :: attrs -> [string]`: error messages (`"agentbox.nix: unknown key integrations.x.foo"`); empty list = valid. Project: only strings/lists/attrsets/bools; `harness`/`backend` not allowed; packages strings; plugin `{ github; rev; hash; }`. Global: additionally packages may be derivations and `plugin` a derivation or path. Both: integration names match `[a-z0-9][a-z0-9-]*` and are not `anthropic`, `github-copilot`, `litellm`; `credential.type` in `token`/`oauth`; `oauth` needs `mcp.url`; `methods` in `read`/`any`; `network.mode` in `registries`/`strict`.
  - `merge :: global -> project -> attrs` (rules in Global Constraints)
- Produces (`nix/session.nix`):
  `{ nixpkgs, system, globalConfig ? null, projectJson ? "null", defaultMode ? "registries", microvm ? null }` → `{ env; vm; }`, where `env` is a directory:
  - `bin/` — `buildEnv` of `sandbox-tools.nix` + merged packages (strings resolved as `pkgs.${name}`, an unknown name is an error naming it)
  - `policy.json` — `{ "mode": ..., "hosts": [...], "integrations": [{ "name", "hosts": [{ "host", "methods" }], "credential": null | { "type", "header", "scheme" } }] }`
  - `harness/<name>.json` for `claude-code`, `copilot`, `opencode`, `pi` — `{ "args": [...], "env": { ... }, "skipped": [integration names] }` using the flags Task 1 verified; MCP config files and plugin dirs are store paths it references
  - `vm` — the microvm.nix runner with `tools = [ env ]`, only when `microvm` (a path to the microvm.nix source) is given
  The global file is called with `{ pkgs, placeholder }`; the project comes in as JSON (already evaluated by Task 4). Any `check*` error throws with all messages joined.

- [ ] **Step 1: Write the failing flake check `nix/tests/config-lib.nix`**

Assertions (each `assert ...;` on `lib = import ../config-lib.nix { inherit (pkgs) lib; }`):
- `lib.placeholder "x" == "agentbox-x-placeholder"`
- `lib.checkProject { packages = [ "cmake" ]; } == [ ]`
- `lib.checkProject { harness = "pi"; } != [ ]`
- `lib.checkProject { packages = [ pkgs.cmake ]; } != [ ]` (a derivation)
- `lib.checkProject { integrations.anthropic.hosts = [ "x" ]; } != [ ]`
- `lib.checkProject { integrations."Bad_Name".hosts = [ "x" ]; } != [ ]`
- `lib.checkProject { integrations.w.credential.type = "oauth"; } != [ ]` (no `mcp.url`)
- `lib.checkGlobal { packages = [ pkgs.cmake ]; } == [ ]`
- `(lib.merge { packages = [ "a" ]; network.mode = "registries"; integrations.x.hosts = [ "g" ]; } { packages = [ "b" ]; network.mode = "strict"; integrations.x.hosts = [ "p" ]; })` equals `{ packages = [ "a" "b" ]; network.mode = "strict"; integrations.x.hosts = [ "p" ]; }`
- building `session.nix` with a fixture global (`{ pkgs, placeholder, ... }: { packages = [ pkgs.hello ]; integrations.ado = { mcp = { command = "npx"; env.TOKEN = placeholder "ado"; }; hosts = [ { host = "dev.azure.com"; methods = "any"; } ]; credential = { type = "token"; scheme = "basic"; }; }; }`) and project JSON `{"packages":["jq"],"network":{"mode":"strict"}}`: `env/bin/hello` and `env/bin/jq` exist; `policy.json` has mode `strict` and the `ado` integration; `harness/claude-code.json` args contain the MCP config path, and that file contains `agentbox-ado-placeholder` and no other credential; `harness/pi.json` lists `ado` in `skipped` (if Task 1 found pi has no MCP).

- [ ] **Step 2: Run to verify it fails**

Run: `nix build path:.#checks.x86_64-linux.config-lib`
Expected: error, `config-lib.nix` not found.

- [ ] **Step 3: Implement `config-lib.nix`, `session.nix`, and parametrize `microvm.nix`**

`microvm.nix` becomes `{ tools }: { pkgs, lib, ... }: …` with `path = tools`; `flake.nix`'s `vmFor` passes `import ./nix/sandbox-tools.nix pkgs` until Task 8 removes it. Register `config-lib` in `checks`.

- [ ] **Step 4: Run the checks**

Run: `nix build path:.#checks.x86_64-linux.config-lib path:.#checks.x86_64-linux.pytest`
Expected: both build.

- [ ] **Step 5: Commit**

```bash
git add nix/config-lib.nix nix/session.nix nix/microvm.nix nix/tests/config-lib.nix flake.nix
git commit -m "agentbox: Nix layer that validates, merges and builds session configs"
```

### Task 4: Loading the config from the CLI (`config_eval.py`)

**Files:**
- Create: `src/agentbox/config_eval.py`
- Modify: `nix/package.nix` (wrapper env), `flake.nix` (pass `nixpkgs`/`microvm` sources to the package)
- Test: `tests/test_config_eval.py`

**Interfaces:**
- Consumes: `nix/session.nix` (Task 3), `rules.placeholder` (Task 2).
- Produces:
  - `PROJECT_FILE = "agentbox.nix"`; `def global_config_path() -> Path` (`config_dir() / "config.nix"`)
  - `class ConfigError(Exception)`
  - `def eval_project(project: Path) -> dict | None` — None when no file; raises `ConfigError` for a symlink, an eval error (message names `agentbox.nix`), or a result that is not an attrset. Copies the file alone into a private temp dir and runs `nix-instantiate --eval --strict --json --option restrict-eval true --option allowed-uris "" -I cfg=<tmpdir> --expr '(import <cfg/agentbox.nix>) { placeholder = n: "agentbox-${n}-placeholder"; }'`.
  - `@dataclass(frozen=True) class Build: out: Path; vm: Path | None; project: dict | None` with `policy -> dict` (reads `out/policy.json`), `harness(name: str) -> dict` (reads `out/harness/<name>.json`)
  - `def build(project: Path, backend: str, default_mode: str) -> Build` — `eval_project`, then `nix-build --no-out-link $AGENTBOX_NIX/session.nix --arg nixpkgs $AGENTBOX_NIXPKGS --argstr system <system> --arg globalConfig <path|null> --argstr projectJson <json> --argstr defaultMode <mode> -A env` (and `-A vm --arg microvm $AGENTBOX_MICROVM` for microvm). `AGENTBOX_SESSION_BUILD=<out>` skips the `nix-build` (test seam for the nixosTest, which cannot build offline); the project file is still evaluated.
  - `def integration_names(b: Build) -> list[str]`
- Wrapper env in `package.nix`: `AGENTBOX_NIX` (store copy of `nix/`), `AGENTBOX_NIXPKGS`, `AGENTBOX_MICROVM` (Linux only).

- [ ] **Step 1: Write the failing tests** (subprocess stubbed with `monkeypatch` where `nix` is not run; the eval tests run real `nix-instantiate` and are skipped when it is not on PATH, which is the case inside the pytest derivation)

```python
def test_no_project_file(tmp_path): assert eval_project(tmp_path) is None

def test_symlinked_project_file_refused(tmp_path):
    (tmp_path / "secret").write_text("x"); (tmp_path / "agentbox.nix").symlink_to(tmp_path / "secret")
    with pytest.raises(ConfigError, match="agentbox.nix"): eval_project(tmp_path)

@needs_nix
def test_project_evaluates_with_placeholder(tmp_path):
    (tmp_path / "agentbox.nix").write_text('{ placeholder, ... }: { integrations.a.mcp.env.T = placeholder "a"; }')
    assert eval_project(tmp_path) == {"integrations": {"a": {"mcp": {"env": {"T": "agentbox-a-placeholder"}}}}}

@needs_nix
def test_project_cannot_read_host_files(tmp_path):
    (tmp_path / "agentbox.nix").write_text('{ ... }: { x = builtins.readFile /etc/passwd; }')
    with pytest.raises(ConfigError, match="agentbox.nix"): eval_project(tmp_path)

@needs_nix
def test_project_syntax_error_names_file(tmp_path):
    (tmp_path / "agentbox.nix").write_text("{ broken")
    with pytest.raises(ConfigError, match="agentbox.nix"): eval_project(tmp_path)

def test_build_command(tmp_path, monkeypatch):  # asserts argv: session.nix, -A env, projectJson, no -A vm for bwrap
def test_build_seam_skips_nix_build(tmp_path, monkeypatch):  # AGENTBOX_SESSION_BUILD → Build(out=that path)
```

- [ ] **Step 2: Run to verify they fail**

Run: `nix develop -c pytest tests/test_config_eval.py -q`
Expected: ImportError.

- [ ] **Step 3: Implement `config_eval.py` and the wrapper env**

- [ ] **Step 4: Run tests and the package build**

Run: `nix develop -c pytest -q && nix build path:.#packages.x86_64-linux.default`
Expected: pass; the wrapper (`result/bin/agentbox`) sets the three env vars.

- [ ] **Step 5: Commit**

```bash
git add src/agentbox/config_eval.py tests/test_config_eval.py nix/package.nix flake.nix
git commit -m "agentbox: load global and project config through Nix at run"
```

### Task 5: Named credentials (`agentbox login <integration>`, token)

**Files:**
- Modify: `src/agentbox/secrets.py`, `src/agentbox/cli.py` (`login`), `src/agentbox/addon.py` (load integration secrets)
- Test: `tests/test_secrets.py`, `tests/test_cli.py`

**Interfaces:**
- Consumes: `rules.NAME_RE`, `config_eval.build`/`eval_project` (Task 4).
- Produces:
  - `secrets.store(name: str, value: str)` accepts a provider or any `NAME_RE` name; `secrets.load_all(names: Iterable[str] = ()) -> dict[str, str]` loads providers plus those names.
  - CLI `login NAME [DIR]`: a provider as today; otherwise NAME must be an integration of the merged config for DIR (default `.`), and for `type = "token"` the value is read like today. Unknown name: error listing the integrations found. `oauth`: error "OAuth login comes in Task 10" until then.
  - The proxy env (`session.proxy_env`) carries the integration names; `addon.from_env` loads `load_all(names)`.

- [ ] **Step 1: Write the failing tests**

```python
def test_store_integration_name(home): secrets.store("azure-devops", "PAT"); assert secrets.load_all(["azure-devops"])["azure-devops"] == "PAT"
def test_store_rejects_bad_name(home): pytest.raises(ValueError, secrets.store, "../x", "v")
def test_load_all_without_names_loads_providers_only(home): ...
def test_login_integration_from_project(home, monkeypatch, tmp_path):  # build stubbed to a Build whose policy lists "ado" (token) → value stored
def test_login_unknown_name_lists_integrations(...):  # stderr names "ado"
```

- [ ] **Step 2: Run to verify they fail** — `nix develop -c pytest tests/test_secrets.py tests/test_cli.py -q`
- [ ] **Step 3: Implement**
- [ ] **Step 4: Run the suite** — `nix develop -c pytest -q`, all pass
- [ ] **Step 5: Commit** — `agentbox: login stores credentials for integrations`

### Task 6: Sessions run from the build

**Files:**
- Modify: `src/agentbox/config.py` (`Session.build`, drop `projects`), `src/agentbox/cli.py` (`_start`), `src/agentbox/session.py` (`proxy_env`, neutralise), `src/agentbox/backends/__init__.py`, `backends/bwrap.py`, `backends/seatbelt.py`, `src/agentbox/harness.py` (opencode LiteLLM merge)
- Test: `tests/test_cli.py`, `tests/test_bwrap.py`, `tests/test_seatbelt.py`, `tests/test_config.py`, `tests/test_litellm.py`

**Interfaces:**
- Consumes: `config_eval.Build` (Task 4), `NEUTRALISE` (Task 1).
- Produces:
  - `Session.build: Build | None = None`; `resolve(cfg, project, harness, backend, mode)` unchanged signature, `HostConfig.projects` removed (`load_config` ignores a stale `projects` key).
  - `def harness_command(s: Session) -> list[str]` (in `harness.py`): `list(h.command) + build.harness(h.name)["args"]`.
  - `sandbox_env` adds `build.harness(h.name)["env"]`; `bwrap.sandbox_path()` and seatbelt use `str(build.out / "bin")` when a build is present.
  - `proxy_env` merges `build.policy` (`hosts`, `integrations`) into `AGENTBOX_POLICY`.
  - Session start removes the `NEUTRALISE` paths from the session home (no-follow, like `write_home_files`).
  - `cli._start`: `--mode` flag, else `build.policy["mode"]`; prints one line per integration from the project file and per integration without a login (`agentbox: integration ado has no login; run agentbox login ado`); `skipped` integrations get one line each.

- [ ] **Step 1: Write the failing tests**

```python
def test_bwrap_path_from_build(...):    # argv --setenv PATH <out>/bin
def test_harness_args_from_build(...):  # claude command + ["--mcp-config", "<file>", "--strict-mcp-config"]
def test_policy_env_has_integrations(...)
def test_neutralise_removes_home_installs(tmp_path):  # .claude/plugins planted in state dir → gone after start; a symlink planted there is removed, its target untouched
def test_missing_login_warns_and_starts(...):  # stderr line, session still launched
def test_opencode_litellm_merged_into_config_content(...):  # env OPENCODE_CONFIG_CONTENT (or the mechanism Task 1 found) has both mcp and the litellm provider
def test_stale_projects_key_ignored(...)
```

- [ ] **Step 2: Run to verify they fail** — `nix develop -c pytest -q`
- [ ] **Step 3: Implement**
- [ ] **Step 4: Run the suite** — all pass
- [ ] **Step 5: Commit** — `agentbox: sessions take tools, harness config and policy from the build`

### Task 7: Protecting `agentbox.nix` and showing changes

**Files:**
- Create: `src/agentbox/guard.py`
- Modify: `backends/bwrap.py`, `backends/seatbelt.py`, `cli.py` (`_start`)
- Test: `tests/test_guard.py`, `tests/test_bwrap.py`, `tests/test_seatbelt.py`

**Interfaces:**
- Produces (`guard.py`):
  - `def snapshot(path: Path) -> bytes | None`
  - `def restore_if_changed(path: Path, before: bytes | None) -> bool` — on a difference writes the sandbox's version to `agentbox.nix.rejected` (or nothing if it was deleted), restores `before` (or removes a new file), returns True; the CLI prints a warning.
  - `def last_run_diff(record: Path, current: bytes | None) -> str` (unified diff, empty when equal) and `def remember(record: Path, current: bytes | None) -> None`; `record = state_dir.parent / "agentbox.nix.last"`.
- bwrap: `--ro-bind <project>/agentbox.nix /work/agentbox.nix` after the `/work` bind when the file exists (a missing file is covered by the backstop; binding a placeholder would create the file on the host). Seatbelt: `(deny file-write* (literal "<project>/agentbox.nix"))` as the profile's last line. microVM: backstop only. `shortcut:` comment there: the guest session runs as root; move it to an unprivileged user and bind the path read-only if the backstop ever proves insufficient.
- `_start` order: `last_run_diff` print → `remember` → `snapshot` → launch → `restore_if_changed`.

- [ ] **Step 1: Write the failing tests**

```python
def test_restore_changed_file(tmp_path):    # before b"a", file now b"b" → restored b"a", .rejected == b"b", True
def test_remove_new_file(tmp_path):         # before None, file created → removed, .rejected has it
def test_restore_deleted_file(tmp_path):    # before b"a", file deleted → restored
def test_unchanged_is_noop(tmp_path)
def test_last_run_diff_shows_change(tmp_path)  # "-old" / "+new" lines; empty on first run with no file
def test_bwrap_ro_binds_existing_project_file(...)
def test_seatbelt_denies_write_to_project_file(...)
```

- [ ] **Step 2–4:** fail, implement, `nix develop -c pytest -q` all pass
- [ ] **Step 5: Commit** — `agentbox: the sandbox cannot change agentbox.nix; changes since the last run are shown`

### Task 8: microVM guest image per configuration

**Files:**
- Modify: `src/agentbox/backends/microvm.py`, `flake.nix` (drop the fixed `vmRunner` and `AGENTBOX_VM_RUNNER` default), `nix/package.nix`
- Test: `tests/test_microvm.py`, `nix/tests/microvm-smoke.sh`

**Interfaces:**
- Consumes: `Build.vm` (Task 4).
- Produces: `microvm_cmd` uses `f"{session.build.vm}/bin/microvm-run"`; without a build or `vm` it raises `MicrovmError("no microVM image was built for this session")`. `AGENTBOX_VM_RUNNER` stays as an override for tests.

- [ ] **Step 1: Failing test** `test_runner_from_build` (runner path from `Build.vm`) and `test_no_vm_in_build_errors`
- [ ] **Step 2–4:** fail, implement, `nix develop -c pytest -q`
- [ ] **Step 5: Manual check on a KVM host**: `agentbox shell --backend microvm proj -- which cmake` with `packages = [ "cmake" ]` in `proj/agentbox.nix` prints a store path; a second run starts without rebuilding.
- [ ] **Step 6: Commit** — `agentbox: microVM guest image built per session configuration`

### Task 9: `init`, `doctor`, home-manager module

**Files:**
- Create: `src/agentbox/templates/config.nix`, `src/agentbox/templates/agentbox.nix` (commented templates; package data in `pyproject.toml`)
- Modify: `src/agentbox/cli.py`, `nix/hm-module.nix` (remove `projects` option and its assertion), `flake.nix` (`hm-litellm` and `e2e-bwrap` no longer use `projects`)
- Test: `tests/test_cli.py`

**Interfaces:**
- Produces: `agentbox init [--global] [DIR]` writes the template, refuses to overwrite (`exists, not overwritten`), exit 0/2. `doctor` adds: `config global: <path> (found|missing)`, `config project: <path> (found|missing)`, `integration <name>: login stored|missing|oauth` for the merged config of the current directory (skipped with a note when `nix` is unavailable).
- Every option in the templates is commented out, so an untouched template evaluates to `{ }` (global: `{ pkgs, placeholder, ... }: { }`, project: `{ placeholder, ... }: { }`).

- [ ] **Step 1: Failing tests** `test_init_project_writes_template`, `test_init_refuses_overwrite`, `test_init_global_uses_config_dir`, `test_doctor_lists_configs_and_logins`
- [ ] **Step 2–4:** fail, implement, `nix develop -c pytest -q` and `nix build path:.#checks.x86_64-linux.hm-litellm`
- [ ] **Step 5: Commit** — `agentbox: init writes configs; doctor shows them; projects option gone`

### Task 10: OAuth integrations

**Files:**
- Create: `src/agentbox/oauth.py`
- Modify: `src/agentbox/cli.py` (`login` for `oauth`), `src/agentbox/addon.py` (access token per OAuth integration), `src/agentbox/secrets.py` (JSON record)
- Test: `tests/test_oauth.py` (stub authorization server: `http.server` in a thread)

**Interfaces:**
- Produces (`oauth.py`):
  - `def login(name: str, resource_url: str, open_browser=webbrowser.open) -> dict` — protected resource metadata (RFC 9728) from the 401 `WWW-Authenticate: resource_metadata=` of `resource_url`, else `<origin>/.well-known/oauth-protected-resource`; authorization server metadata (RFC 8414); dynamic client registration (RFC 7591) with redirect `http://127.0.0.1:<free port>/callback`; authorization code + PKCE (S256); `state` checked. Returns the record `{ "token_endpoint", "client_id", "refresh_token", "access_token", "expires_at" }`, stored as JSON with `secrets.store`.
  - `def access_token(name: str, now: float) -> str` — refreshes when less than 60 s are left, stores the rotated record, returns the access token.
- addon: for an `oauth` integration, `secrets[name] = oauth.access_token(name, time.time())` at decide time; the placeholder goes in `Authorization: Bearer <placeholder>` (session.nix renders that header into the http MCP config).
- The browser opens on the host; the URL is also printed for a host without a browser.

- [ ] **Step 1: Failing tests** against the stub: `test_login_discovers_registers_and_exchanges`, `test_state_mismatch_rejected`, `test_access_token_refreshes_when_expiring` (stub sees `grant_type=refresh_token`; rotated refresh token stored), `test_refresh_failure_blocks_request` (decide → 403, nothing forwarded), `test_record_never_in_logs` (proxy.log lines contain no token)
- [ ] **Step 2–4:** fail, implement, `nix develop -c pytest -q`
- [ ] **Step 5: Manual check**: an OAuth MCP server (e.g. `https://mcp.wix.com/mcp`) declared with `credential.type = "oauth"`; `agentbox login wix` completes in the host browser; inside `agentbox run`, Claude Code lists the server's tools without asking for a login.
- [ ] **Step 6: Commit** — `agentbox: OAuth logins for integrations, refreshed on the host`

### Task 11: End-to-end test and docs

**Files:**
- Modify: `nix/tests/bwrap.nix`, `nix/tests/stub-upstream.py` (host `mcp.corp.example`), `flake.nix` (prebuilt session for the test via `session.nix`, passed as `AGENTBOX_SESSION_BUILD`), `README.md`

**Interfaces:**
- Consumes: everything above.

- [ ] **Step 1: Extend the nixosTest**

Replace the `projects."/home/alice/customer".mode = "strict"` part with `customer/agentbox.nix` containing `network.mode = "strict"`. Add a project with integration `corp` (`hosts = [ { host = "mcp.corp.example"; methods = "any"; } ]`, `credential.type = "token"`). Assert:
- `echo REALCORP | agentbox login corp` then `curl -H "Authorization: Bearer agentbox-corp-placeholder" https://mcp.corp.example/x` → 200, stub log has `auth=Bearer REALCORP`;
- the same with `Bearer stolen` → 403;
- `agentbox shell proj -- sh -c "echo '{ ... }: { network.mode = \"registries\"; }' > agentbox.nix"` fails to write or is restored: afterwards `proj/agentbox.nix` is unchanged and `proj/agentbox.nix.rejected` exists (bwrap: write fails with read-only; when no file existed: new file removed, `.rejected` present);
- a host-side edit of `proj/agentbox.nix` shows a diff on the next `agentbox shell` (stderr contains `+` line) and the shell starts.

- [ ] **Step 2: Run the check**

Run: `nix build -L path:.#checks.x86_64-linux.e2e-bwrap`
Expected: builds; test log shows every assert passing.

- [ ] **Step 3: README**

Replace the `projects."/path".mode` section with the two config files, `init`, `login <integration>`, the merge rules, data-only project files, and the accepted risk from the spec (an integration's placeholder is usable by anything in the sandbox, on that integration's hosts).

- [ ] **Step 4: Full verification**

Run: `nix flake check -L path:.`
Expected: all checks pass.

- [ ] **Step 5: Commit** — `agentbox: end-to-end test for integrations and project config; README`

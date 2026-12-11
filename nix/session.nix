# One store directory per session configuration: validates and merges the
# global config (a Nix file) and the project config (JSON, data only), then
# builds the package environment, the proxy policy and per-harness args/env.
#   nix-build session.nix --arg nixpkgs <path> --argstr system x86_64-linux \
#     --arg globalConfig <path|null> --argstr projectJson <json> -A env
{ nixpkgs, system, globalConfig ? null, projectJson ? "null", defaultMode ? "registries", microvm ? null }:
let
  pkgs = import nixpkgs { inherit system; config.allowUnfree = true; };
  inherit (pkgs) lib;
  cl = import ./config-lib.nix { inherit lib; };
  inherit (cl) placeholder;

  global = if globalConfig == null then { } else
    let f = import globalConfig; in if lib.isFunction f then f { inherit pkgs placeholder; } else f;
  project = let p = builtins.fromJSON projectJson; in if p == null then { } else p;
  errors = cl.checkGlobal global ++ cl.checkProject project;
  cfg = if errors != [ ] then throw (lib.concatStringsSep "\n" errors) else cl.merge global project;

  package = p:
    if lib.isDerivation p then p
    else if lib.isDerivation (pkgs.${p} or null) then pkgs.${p}
    else throw "agentbox: unknown package ${p} (not a nixpkgs attribute)";
  path = pkgs.buildEnv {
    name = "agentbox-path";
    paths = import ./sandbox-tools.nix pkgs ++ map package (cfg.packages or [ ]);
    pathsToLink = [ "/bin" ];
    ignoreCollisions = true; # the sandbox tools come first and win
  };

  hostEntry = h: if builtins.isString h then { host = h; methods = "read"; } else { methods = "read"; } // h;
  integrations = lib.mapAttrsToList (name: i: i // { inherit name; }) (cfg.integrations or { });
  policy = {
    mode = cfg.network.mode or defaultMode;
    hosts = map hostEntry (cfg.network.hosts or [ ]);
    integrations = map (i: {
      inherit (i) name;
      hosts = map hostEntry (i.hosts or [ ]);
      harnesses = i.harnesses or cl.harnesses;
      credential = if i ? credential then {
        inherit (i.credential) type;
        header = lib.toLower (i.credential.header or "authorization");
        scheme = i.credential.scheme or null;
      } else null;
    } // lib.optionalAttrs ((i.credential.type or null) == "oauth" && i.mcp ? url) { resource = i.mcp.url; }) integrations;
  };

  # The MCP server of an integration in a neutral shape; oauth gets the
  # placeholder as Bearer so the harness never starts its own OAuth flow.
  server = i: if i.mcp ? url then {
    http = true;
    inherit (i.mcp) url;
    headers = i.mcp.headers or { }
      // lib.optionalAttrs ((i.credential.type or null) == "oauth") { Authorization = "Bearer ${placeholder i.name}"; };
  } else {
    http = false;
    inherit (i.mcp) command;
    args = i.mcp.args or [ ];
    env = i.mcp.env or { };
  };
  pluginSrc = p:
    if p ? github then
      let parts = lib.splitString "/" p.github; in
      pkgs.fetchFromGitHub { owner = lib.head parts; repo = lib.last parts; inherit (p) rev hash; }
    else "${p}";

  json = name: v: pkgs.writeText name (builtins.toJSON v);
  # Per harness: how its MCP servers are written, the args/env pointing at
  # the file, and whether it loads plugin directories (spec "Harness config").
  harnesses = {
    claude-code = {
      entry = s: if s.http then { type = "http"; inherit (s) url headers; } else { inherit (s) command args env; };
      render = servers: plugins: {
        # Strict even without integrations: MCP servers added in the home or work dir never load.
        args = [ "--strict-mcp-config" "--mcp-config" (json "claude-mcp.json" { mcpServers = servers; }) ]
          ++ lib.concatMap (d: [ "--plugin-dir" d ]) plugins;
        env = { };
      };
      plugins = true;
    };
    copilot = {
      entry = s: { tools = [ "*" ]; } // (if s.http then { type = "http"; inherit (s) url headers; } else { type = "local"; inherit (s) command args env; });
      render = servers: plugins: {
        args = lib.optionals (servers != { }) [ "--additional-mcp-config" "@${json "copilot-mcp.json" { mcpServers = servers; }}" ]
          ++ lib.concatMap (d: [ "--plugin-dir" d ]) plugins;
        env = { };
      };
      plugins = true;
    };
    opencode = {
      entry = s: if s.http then { type = "remote"; inherit (s) url headers; oauth = false; }
        else { type = "local"; command = [ s.command ] ++ s.args; environment = s.env; };
      render = servers: _: {
        args = [ ];
        # The LiteLLM provider is layered on at runtime via OPENCODE_CONFIG_CONTENT.
        env = { OPENCODE_DISABLE_PROJECT_CONFIG = "1"; }
          // lib.optionalAttrs (servers != { }) { OPENCODE_CONFIG = json "opencode.json" { mcp.servers = servers; }; };
      };
      plugins = false; # opencode plugins are npm packages, no plugin dir
    };
    pi = {
      entry = s: if s.http then { inherit (s) url headers; } else { inherit (s) command args env; };
      # shortcut: pi 1.7.0 loads this and registers the servers (checked by hand); a live MCP connection through it is untested, the e2e test in Task 11 should cover it.
      render = servers: _: {
        args = lib.optionals (servers != { }) [ "-e" (pkgs.writeText "agentbox-mcp.js" ''
          export default function (pi) {
          ${lib.concatStrings (lib.mapAttrsToList (n: c: "  pi.registerMcpServer(${builtins.toJSON n}, ${builtins.toJSON c});\n") servers)}}
        '') ];
        env = { };
      };
      plugins = false; # pi packages are installed into settings.json, no plugin dir
    };
  };
  harnessJson = name: h:
    let
      used = lib.filter (i: lib.elem name (i.harnesses or [ name ])) integrations;
      servers = lib.listToAttrs (map (i: lib.nameValuePair i.name (h.entry (server i))) (lib.filter (i: i ? mcp) used));
      withPlugin = lib.filter (i: i ? plugin) used;
    in
    h.render servers (lib.optionals h.plugins (map (i: pluginSrc i.plugin) withPlugin))
    // { skipped = lib.optionals (!h.plugins) (map (i: i.name) (lib.filter (i: !(i ? mcp)) withPlugin)); };

  env = pkgs.runCommand "agentbox-session" { } ''
    mkdir -p $out/harness
    ln -s ${path}/bin $out/bin
    cp ${json "policy.json" policy} $out/policy.json
    cp ${json "mounts.json" (cfg.mounts or [ ])} $out/mounts.json
    ${lib.concatStrings (lib.mapAttrsToList (n: h: "cp ${json "${n}.json" (harnessJson n h)} $out/harness/${n}.json\n") harnesses)}
  '';
in
{
  inherit env;
  vm = if microvm == null then null else (import "${nixpkgs}/nixos/lib/eval-config.nix" {
    system = null;
    modules = [
      "${microvm}/nixos-modules/microvm"
      (import ./microvm.nix { tools = [ env ]; })
      { nixpkgs.hostPlatform = system; }
    ];
  }).config.microvm.declaredRunner;
}

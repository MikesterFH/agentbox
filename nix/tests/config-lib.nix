# Validation and merging (evaluated), then one session build checked on disk.
{ pkgs, nixpkgs }:
let
  lib = import ../config-lib.nix { inherit (pkgs) lib; };
  session = import ../session.nix {
    nixpkgs = nixpkgs.outPath;
    system = pkgs.stdenv.hostPlatform.system;
    globalConfig = builtins.toFile "config.nix" ''
      { pkgs, placeholder, ... }: {
        packages = [ pkgs.hello ];
        integrations.ado = {
          mcp = { command = "npx"; env.TOKEN = placeholder "ado"; };
          hosts = [ { host = "dev.azure.com"; methods = "any"; } ];
          credential = { type = "token"; scheme = "basic"; };
        };
        integrations.wix = {
          mcp.url = "https://mcp.wix.com/mcp";
          hosts = [ "mcp.wix.com" ];
          credential.type = "oauth";
        };
        integrations.both = { plugin = pkgs.hello; mcp.command = "x"; harnesses = [ "opencode" ]; };
        integrations.skills = { plugin = pkgs.hello; harnesses = [ "claude-code" "opencode" ]; };
      }
    '';
    projectJson = ''{"packages":["jq"],"network":{"mode":"strict"}}'';
  };
in
assert lib.placeholder "x" == "agentbox-x-placeholder";
assert lib.checkProject { packages = [ "cmake" ]; } == [ ];
assert lib.checkProject { harness = "pi"; } != [ ];
assert lib.checkProject { packages = [ pkgs.cmake ]; } != [ ];
assert lib.checkProject { integrations.anthropic.hosts = [ "x" ]; } != [ ];
assert lib.checkProject { integrations."Bad_Name".hosts = [ "x" ]; } != [ ];
assert lib.checkProject { integrations.w.credential.type = "oauth"; } != [ ];
assert lib.checkProject { integrations.x.foo = 1; } == [ "agentbox.nix: unknown key integrations.x.foo" ];
assert lib.checkProject { integrations.p.plugin = ./.; } != [ ];
assert lib.checkProject { integrations.p.plugin = { github = "o/r"; rev = "v1"; hash = "sha256-x"; }; } == [ ];
assert lib.checkProject { integrations.p.plugin = { github = "not-a-repo"; rev = "v1"; hash = "sha256-x"; }; } != [ ];
assert lib.checkProject { network.hosts = [ { host = "a"; methods = "all"; } ]; } != [ ];
assert lib.checkProject { network.mode = "open"; } != [ ];
assert lib.checkProject { mounts = [ "~/src/lib" { source = "/srv/data"; target = "/data"; mode = "rw"; } ]; } == [ ];
assert lib.checkProject { mounts = [ { source = "/x"; mode = "write"; } ]; } != [ ];
assert lib.checkProject { mounts = [ { target = "/x"; } ]; } != [ ];
assert lib.merge { mounts = [ "a" ]; } { mounts = [ "b" ]; } == { mounts = [ "a" "b" ]; };
assert lib.checkGlobal { packages = [ pkgs.cmake ]; } == [ ];
assert lib.checkGlobal { integrations.p.plugin = ./.; } == [ ];
assert lib.checkGlobal { backend = "bwrap"; } == [ "config.nix: unknown key backend" ];
assert lib.checkGlobal { harness = "pi"; } == [ "config.nix: unknown key harness" ];
assert lib.merge
  { packages = [ "a" ]; network.mode = "registries"; integrations.x.hosts = [ "g" ]; }
  { packages = [ "b" ]; network.mode = "strict"; integrations.x.hosts = [ "p" ]; }
  == { packages = [ "a" "b" ]; network.mode = "strict"; integrations.x.hosts = [ "p" ]; };
pkgs.runCommand "config-lib" { nativeBuildInputs = [ pkgs.jq ]; } ''
  set -eu
  env=${session.env}
  test -x $env/bin/hello && test -x $env/bin/jq && test -x $env/bin/git
  jq -e '.mode == "strict" and .hosts == []' $env/policy.json
  jq -e '. == []' $env/mounts.json
  jq -e '.integrations[] | select(.name == "ado") | .hosts == [{"host":"dev.azure.com","methods":"any"}]
    and .credential == {"type":"token","header":"authorization","scheme":"basic"}' $env/policy.json
  jq -e '.integrations[] | select(.name == "wix") | .credential.type == "oauth"' $env/policy.json

  jq -e '(.integrations[] | select(.name == "skills") | .harnesses) == ["claude-code","opencode"]
    and (.integrations[] | select(.name == "ado") | .harnesses) == ["claude-code","copilot","opencode","pi"]' $env/policy.json

  claude=$env/harness/claude-code.json
  jq -e '.args[0] == "--strict-mcp-config" and .args[1] == "--mcp-config" and (.args | index("--plugin-dir")) and .skipped == []' $claude
  mcp=$(jq -r '.args[2]' $claude)
  jq -e '.mcpServers.ado == {"command":"npx","args":[],"env":{"TOKEN":"agentbox-ado-placeholder"}}' $mcp
  jq -e '.mcpServers.wix.headers.Authorization == "Bearer agentbox-wix-placeholder"' $mcp
  # No credential but placeholders: every quoted value that looks like a token is one of ours.
  ! grep -v -e agentbox-ado-placeholder -e agentbox-wix-placeholder $mcp | grep -q placeholder

  jq -e '(.args | index("--additional-mcp-config")) and (.args | index("--plugin-dir") | not) and .skipped == []' $env/harness/copilot.json
  oc=$env/harness/opencode.json
  jq -e '.env.OPENCODE_DISABLE_PROJECT_CONFIG == "1" and .skipped == ["skills"]' $oc
  jq -e '.mcp.servers.ado.command == ["npx"] and .mcp.servers.wix.type == "remote"' $(jq -r .env.OPENCODE_CONFIG $oc)
  pi=$env/harness/pi.json
  jq -e '.args[0] == "-e" and .skipped == []' $pi
  grep -q 'registerMcpServer("ado"' $(jq -r '.args[1]' $pi)
  touch $out
''

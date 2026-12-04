# The guest has no host store: its closure must contain the session env and
# every /nix/store path the harness args/env point at (MCP configs, plugins).
{ pkgs, nixpkgs, microvm }:
let
  session = import ../session.nix {
    nixpkgs = nixpkgs.outPath;
    system = pkgs.stdenv.hostPlatform.system;
    inherit microvm;
    globalConfig = builtins.toFile "config.nix" ''
      { pkgs, placeholder, ... }: {
        integrations.wix = { mcp.url = "https://mcp.wix.com/mcp"; hosts = [ "mcp.wix.com" ]; credential.type = "oauth"; };
        integrations.skills = { plugin = pkgs.hello; harnesses = [ "claude-code" ]; };
      }
    '';
  };
in
pkgs.runCommand "microvm-closure" {
  closure = pkgs.closureInfo { rootPaths = [ session.vm ]; };
  sessionEnv = session.env;
} ''
  paths=$closure/store-paths
  grep -qx "$sessionEnv" $paths || { echo "env $sessionEnv not in the guest closure"; exit 1; }
  n=0
  for p in $(grep -ohE '/nix/store/[a-z0-9]{32}-[^"/ ]+' $sessionEnv/harness/*.json | sort -u); do
    grep -qx "$p" $paths || { echo "$p (harness arg/env) not in the guest closure"; exit 1; }
    n=$((n+1))
  done
  [ $n -ge 2 ] || { echo "expected store paths in the harness files, found $n"; exit 1; }
  touch $out
''

# Evaluates the home-manager module against stub options (no home-manager input needed)
# and returns the config.json it writes.
{ pkgs, module, settings }:
let
  stub = { lib, ... }: {
    options = {
      home.packages = lib.mkOption { type = lib.types.listOf lib.types.package; default = [ ]; };
      xdg.configFile = lib.mkOption {
        type = lib.types.attrsOf (lib.types.submodule { options.text = lib.mkOption { type = lib.types.str; }; });
        default = { };
      };
      assertions = lib.mkOption { type = lib.types.listOf lib.types.attrs; default = [ ]; };
    };
  };
  eval = pkgs.lib.evalModules {
    modules = [ stub module { programs.agentbox = settings; } ];
    specialArgs = { inherit pkgs; };
  };
  failed = builtins.filter (a: !a.assertion) eval.config.assertions;
in
assert failed == [ ] || throw (builtins.head failed).message;
pkgs.writeText "config.json" eval.config.xdg.configFile."agentbox/config.json".text

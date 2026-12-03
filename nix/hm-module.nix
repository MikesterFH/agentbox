# Host config for agentbox. Written by Nix, never by a project (spec: Host config).
self:
{ config, lib, pkgs, ... }:
let
  cfg = config.programs.agentbox;
  harness = lib.types.enum [ "claude-code" "pi" "copilot" "opencode" ];
  mode = lib.types.enum [ "registries" "strict" ];
in
{
  options.programs.agentbox = {
    enable = lib.mkEnableOption "agentbox, isolated AI agent sessions";
    package = lib.mkOption {
      type = lib.types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
    };
    harnesses = lib.mkOption {
      type = lib.types.listOf harness;
      default = [ "claude-code" "pi" "copilot" "opencode" ];
      description = "Harnesses this host may start.";
    };
    defaultHarness = lib.mkOption { type = harness; default = "claude-code"; };
    defaultBackend = lib.mkOption { type = lib.types.enum [ "microvm" "bwrap" ]; default = "microvm"; };
    defaultMode = lib.mkOption { type = mode; default = "registries"; };
    projects = lib.mkOption {
      type = lib.types.attrsOf (lib.types.submodule {
        options = {
          mode = lib.mkOption { type = lib.types.nullOr mode; default = null; };
          harness = lib.mkOption { type = lib.types.nullOr harness; default = null; };
        };
      });
      default = { };
      example = { "/home/me/dev/client/acme".mode = "strict"; };
      description = "Per-project overrides, keyed by absolute path.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      { assertion = lib.elem cfg.defaultHarness cfg.harnesses;
        message = "programs.agentbox.defaultHarness (${cfg.defaultHarness}) must be one of programs.agentbox.harnesses"; }
      { assertion = lib.all (lib.hasPrefix "/") (lib.attrNames cfg.projects);
        message = "programs.agentbox.projects keys must be absolute paths"; }
    ];
    home.packages = [ cfg.package ];
    xdg.configFile."agentbox/config.json".text = builtins.toJSON {
      inherit (cfg) harnesses defaultHarness defaultBackend defaultMode;
      projects = lib.mapAttrs (_: p: lib.filterAttrs (_: v: v != null) p) cfg.projects;
    };
  };
}

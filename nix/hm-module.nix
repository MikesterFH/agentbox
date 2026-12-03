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
    defaultBackend = lib.mkOption {
      type = lib.types.enum [ "microvm" "bwrap" "seatbelt" ];
      # shortcut: no microVM image for macOS yet, so a Mac starts with seatbelt.
      default = if pkgs.stdenv.hostPlatform.isDarwin then "seatbelt" else "microvm";
      defaultText = lib.literalExpression ''if isDarwin then "seatbelt" else "microvm"'';
    };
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
    litellm = lib.mkOption {
      type = lib.types.nullOr (lib.types.submodule {
        options = {
          url = lib.mkOption { type = lib.types.str; description = "LiteLLM base URL, without /v1."; };
          caFile = lib.mkOption {
            type = lib.types.nullOr lib.types.path; default = null;
            description = "Company CA (PEM) added to the public ones for every upstream.";
          };
        };
      });
      default = null;
      example = { url = "https://litellm.corp.example"; };
      description = "A company LiteLLM gateway for pi and opencode; its key: agentbox login litellm.";
    };
    homeSeed = lib.mkOption {
      type = lib.types.nullOr lib.types.str; default = null;
      example = "/home/me/.apm/agentbox-seed";
      description = ''
        Absolute host directory copied into every sandbox home at session start, e.g. skills and
        instructions for the harnesses. Copied, not mounted; never put credentials in it.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      { assertion = lib.elem cfg.defaultHarness cfg.harnesses;
        message = "programs.agentbox.defaultHarness (${cfg.defaultHarness}) must be one of programs.agentbox.harnesses"; }
      { assertion = lib.all (lib.hasPrefix "/") (lib.attrNames cfg.projects);
        message = "programs.agentbox.projects keys must be absolute paths"; }
      { assertion = cfg.homeSeed == null || lib.hasPrefix "/" cfg.homeSeed;
        message = "programs.agentbox.homeSeed must be an absolute path"; }
    ];
    home.packages = [ cfg.package ];
    xdg.configFile."agentbox/config.json".text = builtins.toJSON ({
      inherit (cfg) harnesses defaultHarness defaultBackend defaultMode;
      projects = lib.mapAttrs (_: p: lib.filterAttrs (_: v: v != null) p) cfg.projects;
    } // lib.optionalAttrs (cfg.homeSeed != null) {
      inherit (cfg) homeSeed;
    } // lib.optionalAttrs (cfg.litellm != null) {
      litellm = { inherit (cfg.litellm) url; }
        // lib.optionalAttrs (cfg.litellm.caFile != null) { caFile = "${cfg.litellm.caFile}"; };
    });
  };
}

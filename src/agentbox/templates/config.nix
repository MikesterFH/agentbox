# agentbox global config (~/.config/agentbox/config.nix). Always applies; a project's agentbox.nix
# is merged on top. Everything below is an example; remove the leading # to use it.
# Unlike the project file, this one may use `pkgs` (derivations).
{ pkgs, placeholder, ... }: {
  # harness = "claude-code";                      # default harness
  # backend = "microvm";                          # microvm | bwrap | seatbelt

  # packages = [ "ripgrep" pkgs.jq ];             # nixpkgs names or derivations

  # network = {
  #   mode = "registries";                        # registries | strict
  #   hosts = [
  #     "api.nuget.org"                           # string: GET/HEAD only
  #     { host = "internal.example"; methods = "any"; }
  #   ];
  # };

  # integrations.azure-devops = {                 # then: agentbox login azure-devops
  #   mcp = {
  #     command = "npx"; args = [ "-y" "@azure-devops/mcp@2.11.0" "myorg" ];
  #     env.ADO_MCP_AUTH_TOKEN = placeholder "azure-devops";
  #   };
  #   hosts = [ { host = "dev.azure.com"; methods = "any"; } ];
  #   credential = { type = "token"; header = "authorization"; scheme = "basic"; };
  # };

  # integrations.wix = {                          # http MCP server with OAuth
  #   mcp.url = "https://mcp.wix.com/mcp";
  #   hosts = [ { host = "mcp.wix.com"; methods = "any"; } ];
  #   credential.type = "oauth";
  # };

  # integrations.superpowers = {                  # plugin, pinned
  #   plugin = { github = "obra/superpowers"; rev = "v7.0.2"; hash = "sha256-..."; };
  #   harnesses = [ "claude-code" ];
  # };
}

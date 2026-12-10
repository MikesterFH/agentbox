# agentbox project config. Merged with ~/.config/agentbox/config.nix on every `agentbox run`.
# Data only: nixpkgs names, strings, lists, pinned plugin sources. Everything below is an example;
# remove the leading # to use it.
{ placeholder, ... }: {
  # packages = [ "cmake" "gcc" ];                 # nixpkgs attribute names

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

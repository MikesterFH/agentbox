{
  description = "agentbox: isolated AI agent sessions behind a credential-swapping proxy";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" "aarch64-darwin" ];
      # mitmproxy needs aioquic < 1.3, as nixpkgs' own top-level mitmproxy does.
      python = pkgs: pkgs.python3.override { packageOverrides = f: _: { aioquic = f.aioquic_1_2; }; };
      forAll = f: nixpkgs.lib.genAttrs systems (system: f (import nixpkgs { inherit system; config.allowUnfree = true; }));
    in {
      devShells = forAll (pkgs: {
        default = pkgs.mkShell {
          packages = [ ((python pkgs).withPackages (ps: [ ps.mitmproxy ps.pytest ])) ];
        };
      });
    };
}

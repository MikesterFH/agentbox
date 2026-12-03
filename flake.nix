{
  description = "agentbox: isolated AI agent sessions behind a credential-swapping proxy";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";

  outputs = { self, nixpkgs }:
    let
      lib = nixpkgs.lib;
      systems = [ "x86_64-linux" "aarch64-linux" "aarch64-darwin" ];
      # mitmproxy needs aioquic < 1.3, as nixpkgs' own top-level mitmproxy does.
      overlay = final: prev: {
        python3 = prev.python3.override { packageOverrides = f: _: { aioquic = f.aioquic_1_2; }; };
        python3Packages = final.python3.pkgs;
      };
      pkgsFor = system: import nixpkgs {
        inherit system;
        config.allowUnfree = true; # claude-code, github-copilot-cli
        overlays = [ overlay ];
      };
      forAll = f: lib.genAttrs systems (system: f (pkgsFor system));
    in {
      homeManagerModules.default = import ./nix/hm-module.nix self;

      packages = forAll (pkgs: { default = pkgs.callPackage ./nix/package.nix { }; });

      checks = forAll (pkgs:
        let agentbox = self.packages.${pkgs.stdenv.hostPlatform.system}.default; in
        { pytest = agentbox; }
        // lib.optionalAttrs pkgs.stdenv.isLinux {
          e2e-bwrap = import ./nix/tests/bwrap.nix {
            inherit pkgs agentbox;
            hostConfig = import ./nix/tests/hm-eval.nix {
              inherit pkgs;
              module = self.homeManagerModules.default;
              settings = {
                enable = true;
                harnesses = [ "claude-code" "copilot" ];
                defaultBackend = "bwrap";
                projects."/home/alice/customer".mode = "strict";
              };
            };
          };
        });

      devShells = forAll (pkgs: {
        default = pkgs.mkShell {
          packages = [ (pkgs.python3.withPackages (ps: [ ps.mitmproxy ps.pytest ])) pkgs.bubblewrap pkgs.socat ];
        };
      });
    };
}

{
  description = "agentbox: isolated AI agent sessions behind a credential-swapping proxy";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
  inputs.microvm = {
    url = "github:microvm-nix/microvm.nix";
    inputs.nixpkgs.follows = "nixpkgs";
  };

  outputs = { self, nixpkgs, microvm }:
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

      packages = forAll (pkgs: {
        default = pkgs.callPackage ./nix/package.nix {
          nixpkgsSrc = nixpkgs.outPath;
          microvmSrc = microvm.outPath;
        };
      });

      checks = forAll (pkgs:
        let agentbox = self.packages.${pkgs.stdenv.hostPlatform.system}.default; in
        { pytest = agentbox;
          paseo-plugin = pkgs.runCommand "paseo-plugin-test" { nativeBuildInputs = [ pkgs.nodejs ]; } ''
            node --experimental-strip-types --test ${./paseo-plugin}/server/wrap.test.ts && touch $out
          '';
          config-lib = import ./nix/tests/config-lib.nix { inherit pkgs nixpkgs; };
          # LiteLLM settings reach config.json; without them the key is absent.
          hm-litellm = let
            cfgFor = settings: builtins.fromJSON (builtins.unsafeDiscardStringContext (builtins.readFile (import ./nix/tests/hm-eval.nix {
              inherit pkgs settings; module = self.homeManagerModules.default; })));
            on = cfgFor { enable = true; litellm = { url = "https://litellm.corp.example"; caFile = ./nix/tests/stub-upstream.py; }; };
            off = cfgFor { enable = true; };
            seeded = cfgFor { enable = true; homeSeed = "/home/alice/.apm/agentbox-seed"; };
          in assert on.litellm.url == "https://litellm.corp.example";
             assert lib.hasPrefix "/nix/store/" on.litellm.caFile;
             assert !(off ? litellm);
             assert seeded.homeSeed == "/home/alice/.apm/agentbox-seed" && !(off ? homeSeed);
             pkgs.runCommand "hm-litellm" { } "touch $out";
        }
        // lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
          microvm-closure = import ./nix/tests/microvm-closure.nix { inherit pkgs nixpkgs microvm; };
          e2e-bwrap = import ./nix/tests/bwrap.nix {
            inherit pkgs nixpkgs agentbox;
            hostConfig = import ./nix/tests/hm-eval.nix {
              inherit pkgs;
              module = self.homeManagerModules.default;
              settings = {
                enable = true;
                harnesses = [ "claude-code" "copilot" ];
                defaultBackend = "bwrap";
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

{ lib, python3Packages, bubblewrap, socat, bashInteractive, coreutils, curl, git, gnugrep, gnused, findutils, gawk, which, nodejs, pnpm, uv, python3, claude-code, pi-coding-agent, github-copilot-cli, opencode }:

python3Packages.buildPythonApplication {
  pname = "agentbox";
  version = "0.1.0";
  pyproject = true;
  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [ ../pyproject.toml ../src ../tests ];
  };
  build-system = [ python3Packages.setuptools ];
  dependencies = [ python3Packages.mitmproxy ];
  nativeCheckInputs = [ python3Packages.pytestCheckHook ];

  makeWrapperArgs = [
    "--prefix" "PATH" ":" "${lib.makeBinPath [ bubblewrap socat ]}"
    # PATH inside the sandbox: the harnesses plus a minimal shell userland.
    "--set-default" "AGENTBOX_SANDBOX_PATH" (lib.makeBinPath [
      claude-code pi-coding-agent github-copilot-cli opencode
      bashInteractive coreutils socat curl git gnugrep gnused findutils gawk which
      nodejs pnpm uv python3 # prefetch and the usual project toolchains
    ])
  ];

  meta.mainProgram = "agentbox";
}

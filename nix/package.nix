{ lib, python3Packages, bubblewrap, socat, claude-code, pi-coding-agent, github-copilot-cli, opencode }:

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

  # Host tools and the pinned harnesses; the sandbox gets this PATH's store paths.
  makeWrapperArgs = [
    "--prefix" "PATH" ":" "${lib.makeBinPath [ bubblewrap socat claude-code pi-coding-agent github-copilot-cli opencode ]}"
  ];

  meta.mainProgram = "agentbox";
}

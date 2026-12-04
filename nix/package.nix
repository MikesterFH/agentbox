{ lib, stdenv, python3Packages, pkgs, bubblewrap, socat, virtiofsd, vmRunner ? null, nixpkgsSrc, microvmSrc }:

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
    "--prefix" "PATH" ":" "${lib.makeBinPath ([ socat ] ++ lib.optional stdenv.hostPlatform.isLinux bubblewrap)}"
    # PATH inside the sandbox: the harnesses plus a minimal shell userland.
    "--set-default" "AGENTBOX_SANDBOX_PATH" (lib.makeBinPath (import ./sandbox-tools.nix pkgs))
    # session.nix and its imports, evaluated at run time against the same nixpkgs.
    "--set" "AGENTBOX_NIX" "${./.}"
    "--set" "AGENTBOX_NIXPKGS" "${nixpkgsSrc}"
  ] ++ lib.optionals stdenv.hostPlatform.isLinux [ "--set" "AGENTBOX_MICROVM" "${microvmSrc}" ] ++ lib.optionals (vmRunner != null) [
    "--set-default" "AGENTBOX_VM_RUNNER" "${vmRunner}"
    "--set-default" "AGENTBOX_VIRTIOFSD" "${lib.getExe virtiofsd}"
  ];

  meta.mainProgram = "agentbox";
}

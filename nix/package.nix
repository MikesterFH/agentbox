{ lib, stdenv, rustPlatform, makeWrapper, pkg-config, aws-lc, zstd, cacert, pkgs, bubblewrap, socat, virtiofsd, git, util-linux, nixpkgsSrc, microvmSrc }:

rustPlatform.buildRustPackage {
  pname = "agentbox";
  version = "0.2.0";
  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [ ../Cargo.toml ../Cargo.lock ../src ../tests ../templates ../third_party ];
  };
  cargoLock.lockFile = ../Cargo.lock;
  nativeBuildInputs = [ makeWrapper pkg-config ];
  buildInputs = [ aws-lc zstd ]; # rustls' crypto, hudsucker's decompression (system builds under Nix)
  # the tests drive git and `script` (a terminal for approval); the proxy needs a CA bundle
  nativeCheckInputs = [ git cacert ] ++ lib.optional stdenv.hostPlatform.isLinux util-linux;

  postInstall = ''
    wrapProgram $out/bin/agentbox ${lib.escapeShellArgs ([
      "--prefix" "PATH" ":" "${lib.makeBinPath ([ socat ] ++ lib.optional stdenv.hostPlatform.isLinux bubblewrap)}"
      # PATH inside the sandbox: the harnesses plus a minimal shell userland.
      "--set-default" "AGENTBOX_SANDBOX_PATH" (lib.makeBinPath (import ./sandbox-tools.nix pkgs))
      # session.nix and its imports, evaluated at run time against the same nixpkgs.
      "--set" "AGENTBOX_NIX" "${./.}"
      "--set" "AGENTBOX_NIXPKGS" "${nixpkgsSrc}"
    ] ++ lib.optionals stdenv.hostPlatform.isLinux [
      "--set" "AGENTBOX_MICROVM" "${microvmSrc}"
      "--set-default" "AGENTBOX_VIRTIOFSD" "${lib.getExe virtiofsd}"
    ])}
  '';

  meta.mainProgram = "agentbox";
}

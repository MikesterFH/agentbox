# Everything on PATH inside a sandbox (bwrap) or guest (microvm).
pkgs: with pkgs; [
  claude-code pi-coding-agent github-copilot-cli opencode
  bashInteractive coreutils socat curl git gnugrep gnused findutils gawk which
  nodejs pnpm uv python3 # prefetch and the usual project toolchains
]

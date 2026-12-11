# Cloning (`run --repo`)

The supervisor clones on the host into `~/.local/state/agentbox/clones/<name>` (outside every
`RESERVED` path) before the session starts. SSH forms of GitHub URLs are cloned over HTTPS. For
`https://github.com/...` the GitHub login is used through a one-time credential helper whose token
lives only in that git process's environment (`-c credential.helper=...`, nothing written to the
clone); the user's git config is ignored (`GIT_CONFIG_GLOBAL=/dev/null`). `origin` is the HTTPS URL
without a token.

`--name` (default: the repo name), `--branch`. `run <name>` / `shell <name>` reopen a clone.
A clone is then a project like a mounted folder: same rules, its `agentbox.nix` needs approval,
`sandbox.json` records `kind: clone`. `rm` of a clone refuses uncommitted changes, stashes or commits
on no remote unless `--force`; `prune` never touches clones.

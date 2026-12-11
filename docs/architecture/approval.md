# Approval of agentbox.nix

A project's `agentbox.nix` takes effect only once approved. The record is
`~/.config/agentbox/allowed/<id of the file path>`: the file path, the evaluated config and its hash
(sha256 of the canonical JSON). No sandbox mounts the config dir. Any change to the evaluation asks
again; the global `config.nix` is trusted and never asks.

- `run`/`shell` on a terminal: the CLI gets `not_approved` from the daemon, shows what the file adds
  (hosts, mounts with `rw` in red, integrations, packages; against an earlier approval `+`/`-`), asks,
  stores the approval on yes and retries.
- No terminal (`shell` from scripts, Paseo): refused with
  "agentbox.nix in <dir> is not approved: run agentbox allow <dir>"; the API error is `not_approved`.
- `agentbox allow <dir>`: the same view against the approved state, asks.
- A project without `agentbox.nix` starts without a question. Clones need the same approval.

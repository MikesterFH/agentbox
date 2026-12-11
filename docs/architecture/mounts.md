# Project mounts

`config.nix` and `agentbox.nix` may list `mounts` (lists concatenate): `"path"` (same path inside,
read-only) or `{ source; target ? source; mode ? "ro" | "rw"; }`. `config-lib.nix` checks the shape,
`session.nix` writes the merged list to `mounts.json` in the session build, `mounts::from_build`
checks each entry before anything starts:

- `~` expanded, then every symlink resolved; a path that cannot be resolved is refused.
- Refused when it is, contains or lies below a blocked path: the agentbox config, state and runtime
  dirs, `~/.ssh`, `~/.gnupg`, `~/.config/gh`, `~/.aws`, `~/.netrc` and the other credential stores in
  `mounts::BLOCKED_IN_HOME`; also `$HOME` and `/` themselves.
- The target must not be a reserved sandbox path nor overlap the project.

Backends: bwrap `--ro-bind` / `--bind` after the project; Seatbelt `file-read*` or
`file-read* file-write*` on the subpath; microvm refuses mounts with a message (shortcut: one more
virtiofs share per mount).

**Guard in rw mounts.** Every git repo in a `rw` mount (the mount and every repo below it, at any depth; symlinked dirs are not followed) gets
the same treatment as the project: protected files read-only in the sandbox (`repo_binds`,
`repo_denies`) and restored after it (`Guarded.extra_roots`). `.envrc` is protected everywhere.

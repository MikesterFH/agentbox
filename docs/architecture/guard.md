# Guard

Files that configure the agent or the host's tools are protected (`guard::READ_ONLY_FILES`, git hooks,
`.envrc`, `agentbox.nix`). The backends bind them read-only; the guard is the second line:

1. `enter`: the first session on a project snapshots every protected path (`guard.state`, flock'd).
   A joining session shares the snapshot.
2. The sandbox runs.
3. `leave`: the last session out compares and restores: changed files go back, the sandbox's version
   is kept as `<name>.rejected`; dirs/symlinks planted on the path are removed without following them.
   New nested repos are disarmed (config, hooks, commondir). `.git/config` is always restored.
4. A failed restore writes `restore-failed`; the next start refuses until the user checked it.
5. A session that died (no `leave`) is recovered at the next start, before its files are evaluated.

rw mounts (#33) that hold repos get the same treatment (`Guarded.extra_roots`).

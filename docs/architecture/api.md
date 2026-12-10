# Daemon and API

`agentbox daemon` (agentboxd): one per user (flock on `<runtime>/agentboxd.lock`), started by the first
CLI call that needs it, stateless (everything is read from the registry), exits after 10 minutes
without a connection (`AGENTBOX_DAEMON_IDLE`, seconds). A restart or crash ends no session.

**Socket:** `$XDG_RUNTIME_DIR/agentbox/agentboxd.sock`, dir `0700`, socket `0600`; each connection's
peer UID (SO_PEERCRED / getpeereid) must be the daemon's, else it is closed. No sandbox mounts the
runtime dir (the mount blocklist refuses it; backends bind only the proxy socket file).

**Protocol:** JSON-RPC 2.0, one object per line. `hello` → `{"api": 1, "version": ...}`; a client
checks `api` before anything else. Errors: JSON-RPC codes (`-32601`, `-32602`, `-32700`) or `1` with
`error.data.kind`: `not_approved` (`data.path`: the dir whose `agentbox.nix` needs `agentbox allow`),
`refused` (the message says why, e.g. no login), `not_found`.

| Method | Params | Result |
|---|---|---|
| `hello` | | `{api, version}` |
| `harnesses.list` | | `[{name, default, providers, usable, missing_logins}]` |
| `models.list` | `harness?` | `[{provider, models, error?, note?}]` |
| `logins.status` | | `{provider: bool}` |
| `sandboxes.list` | | `[{id, project, kind, clone_name, clone_url, last_used, last_harness, harnesses, bytes, orphaned, restore_failed, sessions}]` |
| `sandboxes.remove` | `target` (id, clone name, path), `harness?`, `force?` | `{removed}` |
| `sandboxes.check` | `dir` | `{approved: true, file}` or error `not_approved` (read-only; approving is CLI only) |
| `sandboxes.prune` | `dry_run?` | `{dry_run, removed: [{what, path}]}` |
| `sessions.list` | | `[{id, project, harness, backend, started, detached, tty, pid}]` |
| `sessions.create` | `args: {dir, harness?, backend?, mode?, model?, cmd?}`, `tty`, `detach?`, `rows?`, `cols?`, `repo?`, `name?`, `branch?`, `env?`, `cwd?` | `{id, socket}` |
| `sessions.attach` | `id` | `{socket}` |
| `sessions.resize` | `id, rows, cols` | `{ok}` |
| `sessions.detach` | `id` | `{ok}` |
| `sessions.stop` | `id` | `{ok}` |

`sessions.create` without `tty` needs stdin, stdout and stderr sent with the request (SCM_RIGHTS);
the sandbox gets them directly (binary-safe, no copy). `env` is the environment the session runs
with (the CLI sends its own, so a session behaves as if the CLI ran it); default: the daemon's.

**Attach** (deviation: the stream runs on the supervisor's socket, not the daemon connection, so a
daemon restart does not cut an attached terminal): connect to the `socket` from `sessions.attach`,
send `{"op":"attach","rows":R,"cols":C}`, read `{"ok":true}`; from then on the connection is raw
bytes: scrollback (256 KiB), then live output; what you write goes to the PTY. A client also sends
`{"op":"wait"}` on a second connection: it answers `{"exit": code}` when the session ends.

Logins (`agentbox login`) and approvals (`agentbox allow`) never go through the API.

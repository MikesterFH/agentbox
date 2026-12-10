# Sessions, supervisors and the registry

```
CLI ──sessions.create──▶ daemon ──spawn (setsid)──▶ supervisor ──▶ guard ▶ proxy ▶ sandbox/VM
 │                                                     ▲   control socket <runtime>/sup/<id>.sock
 └────────── wait / attach / resize / detach ──────────┘
```

**Supervisor** (`agentbox supervisor`, one per session, own process session): reads its parameters
from `AGENTBOX_SUPERVISOR`, runs `start::prepare` (approval without a terminal: `not_approved`),
writes its registry entry, answers the daemon on fd 3 (`{id, socket}` or `{error, data}`), then runs
the session with `start::run` (guard, proxy, backend). At the end: guard restore, proxy and VM
stopped, socket and registry entry removed, waiting clients get the exit code.

- **PTY sessions** (`run`, `shell` on a terminal): the supervisor opens a PTY; the slave is its
  stdin/stdout/stderr (not its controlling terminal, so ^C never reaches it; with seatbelt it is,
  for job control). Output goes to a 256 KiB scrollback and every attached stream. microvm: the VM's
  serial console is that PTY.
- **stdio sessions** (`shell` without a terminal, Paseo): the client's descriptors are the
  supervisor's stdio and the sandbox's. Not detachable, not attachable.

**Lifecycle.** A session that is not detached starts its sandbox only once its first client is
there (`wait` or `attach`, 30 s at most), so no output or exit code is missed. It ends when its last
client is gone. A detached session (`run --detach`, Ctrl-] in the client, `sessions.detach`) ends
only with its harness or `stop`. Detached stays detached when re-attached.

**Registry** (on disk; the daemon keeps nothing):
- `<state>/<project id>/sandbox.json`: project path, kind (`mount` | `clone`), clone URL and name,
  first and last start, last backend and harness.
- `<state>/<project id>/sessions/<id>.json`: id, supervisor pid, socket, project, harness, backend,
  start, detached, tty. Running means: the pid lives and the supervisor answers `ping` on its socket.

**Several sessions on a project.** The last one to leave restores (guard.state members, flock'd);
the registry shows which sessions run.

**rm / prune** (`sandboxes.remove`, `sandboxes.prune`): deletion is dir-fd based with `O_NOFOLLOW`
(`fsx::remove_below`) and stays below the state dir or the clone area. `rm` refuses while a session
runs and while `restore-failed` exists (it names the files). Orphaned: a `mount` sandbox whose
project path is gone; clones are never orphaned. `prune` also removes entries of dead supervisors and
stale sockets; sandboxes without `sandbox.json` (older versions) are listed as "project unknown" and
only removed by `rm <id>`.

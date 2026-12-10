# Decisions and deviations

- **No interim step with mitmproxy.** The spec's sequence had a Rust CLI still driving mitmproxy
  first. The proxy contract (v1, env vars, see proxy.md) was written first and the Rust proxy
  implements it directly, so the interim step would only have been thrown away.
- **`.git/config` is writable in the sandbox and restored after it** (#35): `git remote add`,
  `git config` work; whatever the agent leaves there (fsmonitor, hooksPath, a new remote) is undone.
  Nested repos keep a read-only `.git/config`.
- **`.envrc` is protected** (#33) like `agentbox.nix`, at the top and in nested dirs.
- **New fingerprint format** of `protected.state` (`{"version":2,...}`): the first run after the port
  does not compare against the Python record (no "changed since the last session" warning once).
- **A Python `guard.state`** (repr format) is refused with "check by hand" instead of parsed.
  shortcut: only matters for a session that crashed right before the upgrade.

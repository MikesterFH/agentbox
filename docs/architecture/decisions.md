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
- **hudsucker is vendored and patched** (`third_party/hudsucker`, diff in `third_party/hudsucker.patch`):
  upstream tunnels a CONNECT raw when the first bytes are neither TLS nor HTTP, or when TLS is not
  intercepted. That would let a sandbox talk any protocol to an allowed host past the rules, so the
  patch closes such connections. Upgrading hudsucker means re-applying the patch.
- **Python removed** (#25): `nix/package.nix` builds the crate with `rustPlatform.buildRustPackage`
  (same wrapper env as before), `cargo test` runs in its check phase; the templates moved to
  `templates/`. The proxy is the same binary (`agentbox proxy`), so mitmproxy and the aioquic overlay
  are gone.
- **Approval in the e2e test** goes through `script` (a terminal): `agentbox allow` never approves
  without one, so an agent with a shell cannot approve its own project.
- **Default-branch fast-forward via the pushed pack plus Compare** (#35) instead of Compare on
  `old...new` alone: the new commits are not on GitHub before the push. Unknown default branch →
  every branch protected (fail closed).
- **Editing own comments** (`PATCH issues/comments/{id}`) is allowed with commenting (#36): an agent
  fixing its comment should not need a second one.
- **`sandboxes.check`** (read-only approval check) was added to the API for the Paseo plugin (#37):
  the plugin fails a launch with the hint before Paseo starts anything.
- **The daemon exits after 10 idle minutes** (no session, no client): it is started on demand by
  any CLI call, so nothing stays resident for nothing.
- **HTTP/1.1 to the upstreams** (#26): the proxy's upstream client has only the `http1` feature;
  streamed answers (SSE, chunked) and WebSockets are tested through it (`tests/proxy.rs`), HTTP/2 is
  not negotiated. shortcut: enable `http2` in hyper-rustls/hyper-util if a provider requires it.

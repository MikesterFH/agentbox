# A session

`start::prepare` (all checks, no side effects but the image build), then `start::run`:

1. `config::resolve`: project path, harness, backend, mode; reserved paths refused.
2. Restore marker present → refused. Backend vs. host OS, `/dev/kvm`, strict+microvm checked.
3. `guard::recover` a dead session.
4. `agentbox.nix`: nearest file evaluated (`nixeval`), then approved (`approval::require`): on a
   terminal the user is asked, else `not_approved`.
5. Session image built (`nixeval::build_from`), policy and harness parts read from it.
6. Mounts checked (`mounts::from_build`).
7. Providers: harness providers with a login; LiteLLM also needs its model list.
8. `--model provider/id` checked; `LaunchSpec` composed.
9. git: with a GitHub login, `origin` is read now and fixed for the session; the sandbox home gets
   an insteadOf + credential helper that only knows the placeholder.
10. `guard::run_guarded` → `session::run_session`: lock, home, proxy (contract v1), backend.

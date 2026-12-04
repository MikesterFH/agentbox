"""agentbox command line."""
import argparse
import getpass
import json
import os
import shutil
import sys
from pathlib import Path

from . import secrets
from .config import BACKENDS, MODES, default_config_path, load_config, resolve


def install_signal_handlers() -> None:
    """SIGTERM/SIGHUP unwind like Ctrl-C, so every finally block stops the proxy, VM and virtiofsd."""
    import signal

    def _raise(signum, _frame):
        raise SystemExit(128 + signum)

    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, _raise)


def kvm_available() -> bool:
    return os.access("/dev/kvm", os.R_OK | os.W_OK)


HOST = sys.platform  # a module attribute, so tests can pin the platform
PLATFORM = {"bwrap": "linux", "seatbelt": "darwin"}


def weaker() -> str:
    """The backend a host is told about when its chosen one cannot run."""
    return "seatbelt" if HOST == "darwin" else "bwrap"


def _session_flags(p):
    p.add_argument("--harness")
    p.add_argument("--backend", choices=BACKENDS)
    p.add_argument("--mode", choices=MODES)
    p.add_argument("dir", nargs="?", default=".")


def _parser():
    ap = argparse.ArgumentParser(prog="agentbox", description="Run an AI agent isolated behind a credential proxy.")
    sub = ap.add_subparsers(dest="command", required=True)
    _session_flags(sub.add_parser("run", help="start the harness on DIR"))
    sh = sub.add_parser("shell", help="a shell (or CMD after --) with the same isolation")
    _session_flags(sh)
    sh.add_argument("cmd", nargs=argparse.REMAINDER)
    _session_flags(sub.add_parser("build", help="only build DIR's session image (no session), e.g. to warm the store"))
    pf = sub.add_parser("prefetch", help="strict mode: fill DIR's dependency cache")
    pf.add_argument("dir", nargs="?", default=".")
    lg = sub.add_parser("login", help="store a real credential on this host (read from stdin)")
    lg.add_argument("provider", metavar="NAME")
    lg.add_argument("dir", nargs="?", default=".")
    it = sub.add_parser("init", help="write a commented config template (DIR/agentbox.nix, or the global one)")
    it.add_argument("--global", dest="global_", action="store_true")
    it.add_argument("dir", nargs="?", default=".")
    sub.add_parser("doctor", help="backends and credentials available here")
    return ap


def _err(msg: str) -> int:
    print(f"agentbox: {msg}", file=sys.stderr)
    return 2


def _show_binding(i: dict, project_integrations: dict, project: str) -> None:
    c = i["credential"]
    src = f"{Path(project) / 'agentbox.nix'} (project file)" if i["name"] in project_integrations else "the global config"
    hosts = ", ".join(h if isinstance(h, str) else f"{h['host']} ({h.get('methods', 'read')})" for h in i["hosts"])
    print(f"agentbox: the {i['name']} token will be sent only to: {hosts}\n"
          f"  header {c.get('header', 'authorization')}, scheme {c.get('scheme')}; defined in {src}", file=sys.stderr)


def _login(provider: str, project: str = ".") -> int:
    i_ = None
    if provider not in secrets.PROVIDERS:
        from . import config_eval
        try:
            b = config_eval.build(Path(project), "bwrap", "registries")
            found = b.policy["integrations"]
        except config_eval.ConfigError as e:
            return _err(str(e))
        i = next((i for i in found if i["name"] == provider), None)
        if i is None:
            return _err(f"unknown login {provider!r}; providers: {', '.join(secrets.PROVIDERS)}; "
                        f"integrations: {', '.join(sorted(i['name'] for i in found)) or 'none'}")
        if not i.get("credential"):
            return _err(f"integration {provider} has no credential")
        _show_binding(i, (b.project or {}).get("integrations", {}), project)
        if i["credential"]["type"] == "oauth":
            from . import oauth
            if not i.get("resource"):
                return _err(f"integration {provider} has no mcp.url to log in to")
            try:
                secrets.store_oauth(i, oauth.login(provider, i["resource"]))
            except (oauth.OAuthError, ValueError) as e:
                return _err(str(e))
            return 0
        provider, i_ = i["name"], i
    value = getpass.getpass(f"{provider} credential: ") if sys.stdin.isatty() else sys.stdin.read()
    try:
        secrets.store_integration(i_, value) if i_ else secrets.store(provider, value)
    except ValueError as e:
        return _err(str(e))
    return 0


def _init(args) -> int:
    from importlib.resources import files

    from . import config_eval
    name = "config.nix" if args.global_ else config_eval.PROJECT_FILE
    target = config_eval.global_config_path() if args.global_ else Path(args.dir) / name
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        # O_EXCL refuses an existing file and, even a dangling, symlink.
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    except FileExistsError:
        return _err(f"{target} exists, not overwritten")
    except OSError as e:
        return _err(f"{target}: {e.strerror}")
    with os.fdopen(fd, "w") as f:
        f.write(files("agentbox").joinpath("templates", name).read_text())
    print(f"agentbox: wrote {target}")
    return 0


def _doctor() -> int:
    have = secrets.load_all()
    print(f"config: {default_config_path()}")
    print(f"backend microvm: {'available' if kvm_available() else 'no /dev/kvm'}")
    print(f"backend bwrap: {'available' if shutil.which('bwrap') else 'bwrap not found'}")
    print(f"backend seatbelt: {'available' if os.path.exists('/usr/bin/sandbox-exec') else 'macOS only'}")
    for p in secrets.PROVIDERS:
        print(f"login {p}: {'stored' if p in have else 'missing'}")
    cfg = load_config(default_config_path())
    if cfg.litellm:
        print(f"litellm: {cfg.litellm['url']}")
    from . import config_eval
    g, p = config_eval.global_config_path(), Path(config_eval.PROJECT_FILE).absolute()
    for kind, f in (("global", g), ("project", p)):
        print(f"config {kind}: {f} ({'found' if f.is_file() else 'missing'})")
    if not shutil.which("nix-build"):
        print("integrations: skipped (nix not found)")
        return 0
    try:
        found = config_eval.build(Path("."), "bwrap", cfg.default_mode).policy["integrations"]
    except (KeyError, config_eval.ConfigError) as e:
        print(f"integrations: cannot evaluate the config ({str(e).splitlines()[0] if str(e) else e!r})")
        return 0
    stored, warn = secrets.integration_secrets(found)
    for i in found:
        c, n = i.get("credential"), i["name"]
        if not c:
            print(f"integration {n}: no credential")
        elif c["type"] == "oauth":
            print(f"integration {n}: oauth")
        elif n in stored:
            print(f"integration {n}: login stored")
        elif any(w.startswith(f"hosts of {n} ") for w in warn):
            print(f"integration {n}: login binding changed (run agentbox login {n})")
        else:
            print(f"integration {n}: login missing")
    return 0


def activate(s):
    """The session with LiteLLM's model list filled in (or dropped), and the providers it may use:
    those of the harness with a login here; LiteLLM also needs its URL in the host config."""
    from dataclasses import replace

    from . import litellm
    have = secrets.load_all()
    providers = [p for p in s.harness.providers if p in have and (p != "litellm" or s.litellm)]
    if "litellm" in providers:
        try:
            models = litellm.fetch_models(s.litellm["url"], have["litellm"], s.litellm.get("caFile"))
            s = replace(s, litellm={**s.litellm, "models": models})
        except Exception as e:  # unreachable without VPN, for one: the other provider still works
            print(f"agentbox: litellm unavailable at {s.litellm['url']}/v1/models ({e}); starting without it",
                  file=sys.stderr)
            providers.remove("litellm")
    if "litellm" not in providers:
        s = replace(s, litellm=None)
    return s, tuple(providers)


def _start(args, cmd) -> int:
    cfg = load_config(default_config_path())
    try:
        s = resolve(cfg, Path(args.dir), args.harness, args.backend, args.mode)
    except ValueError as e:
        return _err(str(e))
    if restore_marker(s).exists():
        return _err(f"an earlier session could not restore protected files: check the files listed in "
                    f"{restore_marker(s)}, then delete it")
    if s.backend in PLATFORM and not HOST.startswith(PLATFORM[s.backend]):
        return _err(f"backend {s.backend} does not run on {HOST}; use --backend {weaker()}")
    if s.backend == "microvm" and not kvm_available():
        return _err(f"backend microvm needs /dev/kvm, which this host lacks; use --backend {weaker()} "
                    "(weaker isolation: a shared kernel)")
    if s.backend == "microvm" and (args.mode or cfg.default_mode) == "strict":  # before the image build; a project's own mode is caught after
        return _err("strict mode is not supported by the microvm backend yet; use --backend bwrap")
    from dataclasses import replace

    from . import config_eval
    try:
        b = config_eval.build(s.project, s.backend, cfg.default_mode, root=s.state_dir.parent)
    except config_eval.ConfigError as e:
        return _err(str(e))
    s = replace(s, build=b, mode=args.mode or b.policy["mode"])
    if s.backend == "seatbelt" and s.mode == "strict":
        return _err("strict mode is not supported by the seatbelt backend yet")
    proj = b.project or {}
    if proj:
        net = proj.get("network", {})
        hosts = [h if isinstance(h, str) else h["host"] for h in net.get("hosts", [])]
        print(f"agentbox: loaded {s.project / 'agentbox.nix'}: integrations "
              f"{', '.join(proj.get('integrations', {})) or 'none'}; hosts {', '.join(hosts) or 'none'}"
              + (f"; mode {net['mode']}" if "mode" in net else ""), file=sys.stderr)
    skipped = set(b.harness(s.harness.name)["skipped"])
    for i in sorted(skipped):
        print(f"agentbox: integration {i} has no plugin support in {s.harness.name}; skipped", file=sys.stderr)
    pi = proj.get("integrations", {})
    active = [i for i in b.policy["integrations"] if i["name"] not in skipped
              and s.harness.name in (pi.get(i["name"], {}).get("harnesses") or [s.harness.name])]
    for w in secrets.integration_secrets(active)[1]:
        print(f"agentbox: {w}", file=sys.stderr)
    s, providers = activate(s)
    if not providers:
        return _err("no usable provider; run one of: "
                    + ", ".join(f"agentbox login {p}" for p in s.harness.providers))
    from .harness import harness_command
    cmd = cmd or harness_command(s)
    return _run_guarded(s, lambda: _launch(s, cmd, providers))


def _run_guarded(s, run) -> int:
    from . import guard
    record = s.state_dir.parent / "agentbox.nix.last"
    nix = s.project / "agentbox.nix"
    now = guard.snapshot(nix)
    diff = guard.last_run_diff(record, now)
    if diff:
        print(f"agentbox: agentbox.nix changed since the last run:\n{diff}", file=sys.stderr)
    guard.remember(record, now)
    before = {rel: guard.snapshot_state(s.project, rel) for rel in guard.PROTECTED_PATHS}
    fp_file = s.state_dir.parent / "protected.state"
    if fp_file.exists():  # a process the last session left behind (or you) may have changed them since
        try:
            old = json.loads(fp_file.read_text())
        except ValueError:
            old = {}
        for rel, fp in guard.fingerprints(s.project).items():
            if old.get(rel, fp) != fp or "unknown" in (fp, old.get(rel)):
                print(f"agentbox: {rel} changed since the last session ended (by you or a process left from it)",
                      file=sys.stderr)
    for rel, b in before.items():
        if any(c[0] == "link" for c in b):
            print(f"agentbox: {rel} is a symlink; only the link is guarded", file=sys.stderr)
        elif b[-1][0] == "other":
            print(f"agentbox: {rel} is not a regular file or unreadable; not guarded", file=sys.stderr)
    try:
        return run()
    finally:
        failed = []
        for rel, b in before.items():
            try:
                note = guard.restore_if_changed(s.project, rel, b)
            except Exception as e:  # keep restoring the other paths
                failed.append(f"{rel}: {e}")
                print(f"agentbox: ERROR could not restore {rel}: {e}", file=sys.stderr)
                continue
            if note:
                print(f"agentbox: the sandbox changed {rel}; restored it; {note}. An edit you made on the "
                      "host during the session is reverted too (it is in the .rejected copy, if one was kept)",
                      file=sys.stderr)
        if failed:
            marker = restore_marker(s)
            marker.write_text("\n".join(failed) + "\n")
            print(f"agentbox: NOT restored, check these files, then delete {marker}:\n" + "\n".join(failed),
                  file=sys.stderr)
        try:
            fp_file.write_text(json.dumps(guard.fingerprints(s.project)))
        except Exception as e:
            print(f"agentbox: could not record the protected files' state: {e}", file=sys.stderr)


def restore_marker(s) -> Path:
    return s.state_dir.parent / "restore-failed"


def _launch(s, cmd, providers) -> int:
    from .session import run_session
    if s.backend == "bwrap":
        import subprocess

        from .backends.bwrap import bwrap_argv
        from .prefetch import cache_dir
        cache = cache_dir(s) if s.mode == "strict" else None
        return run_session(s, cmd, lambda sess, sock, ca, c: subprocess.call(bwrap_argv(sess, sock, ca, [], c, cache=cache)),
                           providers=providers)
    if s.backend == "seatbelt":
        from .backends import seatbelt
        return run_session(s, cmd, seatbelt.launch, providers=providers)
    from .backends import microvm
    try:
        microvm.microvm_cmd(s, Path("/nonexistent"))  # fail before the proxy starts
    except microvm.MicrovmError as e:
        return _err(str(e))
    return run_session(s, cmd, microvm.launch, providers=providers)


def _build_only(args) -> int:
    from . import config_eval
    cfg = load_config(default_config_path())
    try:
        s = resolve(cfg, Path(args.dir), args.harness, args.backend, args.mode)
        b = config_eval.build(s.project, s.backend, cfg.default_mode, root=s.state_dir.parent)
    except (ValueError, config_eval.ConfigError) as e:
        return _err(str(e))
    print(b.vm or b.out)
    return 0


def main(argv=None) -> int:
    install_signal_handlers()
    args = _parser().parse_args(argv)
    if args.command == "login":
        return _login(args.provider, args.dir)
    if args.command == "build":
        return _build_only(args)
    if args.command == "init":
        return _init(args)
    if args.command == "doctor":
        return _doctor()
    if args.command == "prefetch":
        from .prefetch import main as prefetch_main
        return prefetch_main(args)
    cmd = []
    if args.command == "shell":
        cmd = args.cmd[1:] if args.cmd[:1] == ["--"] else args.cmd
        cmd = cmd or ["bash"]
    return _start(args, cmd)


if __name__ == "__main__":
    sys.exit(main())

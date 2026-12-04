import os

from agentbox.guard import last_run_diff, remember, restore_if_changed, snapshot, snapshot_state


def _guard(root, rel, mutate):
    """Snapshot, let the 'sandbox' mutate, restore; returns the restore note."""
    before = snapshot_state(root, rel)
    mutate()
    return restore_if_changed(root, rel, before)


def _proj(tmp_path):
    p = tmp_path / "p"; p.mkdir()
    return p


def test_restore_changed_file(tmp_path):
    p = _proj(tmp_path); f = p / "agentbox.nix"; f.write_bytes(b"a")
    assert _guard(p, "agentbox.nix", lambda: f.write_bytes(b"b"))
    assert f.read_bytes() == b"a" and (p / "agentbox.nix.rejected").read_bytes() == b"b"


def test_remove_new_file(tmp_path):
    p = _proj(tmp_path); f = p / "agentbox.nix"
    assert _guard(p, "agentbox.nix", lambda: f.write_bytes(b"x"))
    assert not f.exists() and (p / "agentbox.nix.rejected").read_bytes() == b"x"


def test_restore_deleted_file(tmp_path):
    p = _proj(tmp_path); f = p / "agentbox.nix"; f.write_bytes(b"a")
    assert _guard(p, "agentbox.nix", f.unlink)
    assert f.read_bytes() == b"a"


def test_unchanged_is_noop(tmp_path):
    p = _proj(tmp_path); f = p / "agentbox.nix"; f.write_bytes(b"a")
    assert _guard(p, "agentbox.nix", lambda: None) is False
    assert not (p / "agentbox.nix.rejected").exists()


def test_last_run_diff_shows_change(tmp_path):
    rec = tmp_path / "agentbox.nix.last"
    assert last_run_diff(rec, None) == ""
    remember(rec, b"old\n")
    d = last_run_diff(rec, b"new\n")
    assert "-old" in d and "+new" in d
    assert last_run_diff(rec, b"old\n") == ""


def test_symlink_to_host_secret(tmp_path):
    host = tmp_path / "host"; host.mkdir(); secret = host / "secret"; secret.write_bytes(b"HOSTSECRET")
    p = _proj(tmp_path); f = p / "agentbox.nix"; f.write_bytes(b"a")

    def evil():
        f.unlink(); f.symlink_to(secret)
    assert _guard(p, "agentbox.nix", evil)
    assert not f.is_symlink() and f.read_bytes() == b"a" and secret.read_bytes() == b"HOSTSECRET"
    assert b"HOSTSECRET" not in (p / "agentbox.nix.rejected").read_bytes()


def test_rejected_planted_symlink(tmp_path):
    victim = tmp_path / "victim"; victim.write_bytes(b"keep")
    p = _proj(tmp_path); f = p / "agentbox.nix"; f.write_bytes(b"a")

    def evil():
        f.write_bytes(b"b"); (p / "agentbox.nix.rejected").symlink_to(victim)
    assert _guard(p, "agentbox.nix", evil)
    assert victim.read_bytes() == b"keep" and (p / "agentbox.nix.rejected").read_bytes() == b"b"


def _evil_dir(d):
    d.mkdir()
    (d / "x").write_text("evil")
    (d / "sub").mkdir(); (d / "sub/y").write_text("evil"); (d / "sub").chmod(0o500)


def test_rejected_planted_as_nonempty_dir(tmp_path):
    p = _proj(tmp_path); f = p / "agentbox.nix"

    def evil():
        f.write_bytes(b"evil"); _evil_dir(p / "agentbox.nix.rejected")
    assert _guard(p, "agentbox.nix", evil)
    assert not f.exists()


def test_path_replaced_by_dir_with_readonly_subdir(tmp_path):
    p = _proj(tmp_path); f = p / "agentbox.nix"; f.write_bytes(b"a")

    def evil():
        f.unlink(); _evil_dir(f)
    note = _guard(p, "agentbox.nix", evil)
    assert f.read_bytes() == b"a" and "discarded" in note
    assert not [x for x in p.iterdir() if "aside" in x.name]


def test_parent_replaced_by_file(tmp_path):
    p = _proj(tmp_path); (p / ".claude").mkdir(); f = p / ".claude/settings.json"; f.write_bytes(b"a")

    def evil():
        f.unlink(); (p / ".claude").rmdir(); (p / ".claude").write_text("not a dir")
    assert _guard(p, ".claude/settings.json", evil)
    assert f.read_bytes() == b"a"


def test_parent_replaced_by_symlink_to_host_leaves_host_alone(tmp_path):
    host = tmp_path / "host"; host.mkdir(); (host / "settings.json").write_bytes(b"HOST")
    p = _proj(tmp_path); (p / ".claude").mkdir(); f = p / ".claude/settings.json"; f.write_bytes(b"a")

    def evil():
        f.unlink(); (p / ".claude").rmdir(); (p / ".claude").symlink_to(host)
    assert _guard(p, ".claude/settings.json", evil)
    assert not (p / ".claude").is_symlink() and f.read_bytes() == b"a"
    assert [x.name for x in host.iterdir()] == ["settings.json"] and (host / "settings.json").read_bytes() == b"HOST"


def test_planted_parent_symlink_over_missing_dir(tmp_path):
    host = tmp_path / "host"; host.mkdir(); (host / "settings.json").write_bytes(b"HOST")
    p = _proj(tmp_path)
    assert _guard(p, ".claude/settings.json", lambda: (p / ".claude").symlink_to(host))
    assert not (p / ".claude").exists() and (host / "settings.json").read_bytes() == b"HOST"


def test_equal_link_text_under_planted_parent_link(tmp_path):
    # committed: .github/mcp.json -> m.json (a dir); the sandbox plants .github -> x/evil holding an equal link
    p = _proj(tmp_path); (p / ".github").mkdir(); (p / ".github/mcp.json").symlink_to("m.json")
    (p / "x/evil").mkdir(parents=True); 

    def evil():
        (p / ".github/mcp.json").unlink(); (p / ".github").rmdir()
        (p / "x/evil/mcp.json").symlink_to("m.json"); (p / ".github").symlink_to("x/evil")
    assert _guard(p, ".github/mcp.json", evil)
    assert not (p / ".github").is_symlink() and os.readlink(p / ".github/mcp.json") == "m.json"


def test_committed_symlink_left_alone(tmp_path):
    p = _proj(tmp_path); (p / "config").mkdir(); (p / "config/mcp.json").write_text("{}")
    (p / ".mcp.json").symlink_to("config/mcp.json")
    assert _guard(p, ".mcp.json", lambda: (p / "config/mcp.json").write_text("target not guarded")) is False
    assert (p / ".mcp.json").is_symlink()


def test_retargeted_link_restored(tmp_path):
    p = _proj(tmp_path); (p / ".mcp.json").symlink_to("config/mcp.json")

    def evil():
        (p / ".mcp.json").unlink(); (p / ".mcp.json").symlink_to("/etc/passwd")
    assert _guard(p, ".mcp.json", evil)
    assert os.readlink(p / ".mcp.json") == "config/mcp.json"


def test_symlinked_parent_committed_and_host_untouched(tmp_path):
    host = tmp_path / "host"; host.mkdir(); (host / "settings.json").write_bytes(b"HOST")
    p = _proj(tmp_path); (p / "shared/.claude").mkdir(parents=True)
    (p / "shared/.claude/settings.json").write_text("{}")
    (p / ".claude").symlink_to("shared/.claude")
    assert _guard(p, ".claude/settings.json", lambda: None) is False

    def evil():
        (p / ".claude").unlink(); (p / ".claude").symlink_to(host)
    assert _guard(p, ".claude/settings.json", evil)
    assert os.readlink(p / ".claude") == "shared/.claude" and (host / "settings.json").read_bytes() == b"HOST"


def test_dir_at_protected_path_is_not_deleted_on_benign_run(tmp_path):
    p = _proj(tmp_path); (p / "agentbox.nix").mkdir(); (p / "agentbox.nix/keep").write_text("k")
    assert _guard(p, "agentbox.nix", lambda: None) is False
    assert (p / "agentbox.nix/keep").read_text() == "k"


def test_unreadable_file_left_alone(tmp_path):
    p = _proj(tmp_path); f = p / ".mcp.json"; f.write_text("a"); f.chmod(0)
    try:
        if os.access(f, os.R_OK):
            return  # running as root
        assert _guard(p, ".mcp.json", lambda: None) is False and f.exists()
    finally:
        f.chmod(0o644)


def test_readonly_parent_dir_is_fixed_for_restore(tmp_path):
    p = _proj(tmp_path); (p / ".claude").mkdir(); f = p / ".claude/settings.json"; f.write_bytes(b"a")

    def evil():
        f.write_bytes(b"b"); (p / ".claude").chmod(0o500)
    try:
        assert _guard(p, ".claude/settings.json", evil)
        assert f.read_bytes() == b"a"
    finally:
        (p / ".claude").chmod(0o755)


def test_record_decoded_with_replace(tmp_path):
    rec = tmp_path / "r"; rec.write_bytes(b"\xff\xfe\n")
    assert last_run_diff(rec, b"x\n")


def test_snapshot_symlink_untrusted(tmp_path):
    t = tmp_path / "t"; t.write_bytes(b"x")
    (tmp_path / "l").symlink_to(t)
    assert snapshot(tmp_path / "l") is None and snapshot(t) == b"x" and snapshot(tmp_path / "no") is None


def test_benign_session_keeps_new_dirs_and_their_files(tmp_path):
    p = _proj(tmp_path)

    def work():
        (p / ".github/workflows").mkdir(parents=True); (p / ".github/workflows/ci.yml").write_text("ci")
        (p / ".claude/commands").mkdir(parents=True); (p / ".claude/commands/x.md").write_text("x")
        (p / ".claude/settings.local.json").write_text("evil")
        (p / ".pi").mkdir()
    for rel in (".github/mcp.json", ".claude/settings.local.json", ".claude/settings.json", ".pi/mcp.json"):
        pass
    before = {rel: snapshot_state(p, rel) for rel in (".github/mcp.json", ".claude/settings.local.json", ".pi/mcp.json")}
    work()
    notes = {rel: restore_if_changed(p, rel, b) for rel, b in before.items()}
    assert (p / ".github/workflows/ci.yml").read_text() == "ci" and (p / ".claude/commands/x.md").read_text() == "x"
    assert not (p / ".claude/settings.local.json").exists() and notes[".github/mcp.json"] is False
    assert (p / ".pi").is_dir()


def test_inaccessible_parent_dir_is_opened_and_restored(tmp_path):
    p = _proj(tmp_path); (p / ".claude").mkdir(); f = p / ".claude/settings.json"; f.write_bytes(b"a")

    def evil():
        f.write_bytes(b"b"); (p / ".claude").chmod(0)
    try:
        assert _guard(p, ".claude/settings.json", evil)
        assert f.read_bytes() == b"a"
    finally:
        (p / ".claude").chmod(0o755)


def test_huge_file_is_rejected_without_keeping_bytes(tmp_path):
    p = _proj(tmp_path); f = p / "agentbox.nix"; f.write_bytes(b"a")
    note = _guard(p, "agentbox.nix", lambda: f.write_bytes(b"x" * (2 << 20)))
    assert f.read_bytes() == b"a" and "discarded" in note and not (p / "agentbox.nix.rejected").exists()


def test_inaccessible_dir_gets_exactly_0700(tmp_path):
    p = _proj(tmp_path); (p / ".claude").mkdir(); f = p / ".claude/settings.json"; f.write_bytes(b"a")

    def evil():
        f.write_bytes(b"b"); (p / ".claude").chmod(0o077)  # no owner access; mode | 0o700 would be 0o777
    assert _guard(p, ".claude/settings.json", evil)
    assert (p / ".claude").stat().st_mode & 0o777 == 0o700


def test_dir_replacing_committed_link_is_kept_as_rejected(tmp_path):
    p = _proj(tmp_path); (p / "shared/.claude").mkdir(parents=True)
    (p / ".claude").symlink_to("shared/.claude")
    (p / ".claude.rejected").mkdir()

    def evil():
        (p / ".claude").unlink(); (p / ".claude").mkdir(); (p / ".claude/x").write_text("sandbox")
    note = _guard(p, ".claude/settings.json", evil)
    assert os.readlink(p / ".claude") == "shared/.claude"
    assert (p / ".claude.rejected.1/x").read_text() == "sandbox" and ".claude.rejected.1" in note
    assert not [x for x in p.iterdir() if "aside" in x.name]


def test_huge_file_not_hashed_when_size_differs(tmp_path, monkeypatch):
    import hashlib
    p = _proj(tmp_path); f = p / "agentbox.nix"; f.write_bytes(b"a")
    before = snapshot_state(p, "agentbox.nix")
    with open(f, "wb") as fh:
        fh.truncate(8 << 30)  # sparse
    called = []
    real = hashlib.sha256
    monkeypatch.setattr(hashlib, "sha256", lambda *a: called.append(1) or real(*a))
    assert restore_if_changed(p, "agentbox.nix", before) and not called

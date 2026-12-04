import os

from agentbox.guard import last_run_diff, remember, restore_if_changed, snapshot


def test_restore_changed_file(tmp_path):
    f = tmp_path / "agentbox.nix"; f.write_bytes(b"b")
    assert restore_if_changed(f, b"a")
    assert f.read_bytes() == b"a" and (tmp_path / "agentbox.nix.rejected").read_bytes() == b"b"


def test_remove_new_file(tmp_path):
    f = tmp_path / "agentbox.nix"; f.write_bytes(b"x")
    assert restore_if_changed(f, None)
    assert not f.exists() and (tmp_path / "agentbox.nix.rejected").read_bytes() == b"x"


def test_restore_deleted_file(tmp_path):
    f = tmp_path / "agentbox.nix"
    assert restore_if_changed(f, b"a")
    assert f.read_bytes() == b"a"


def test_unchanged_is_noop(tmp_path):
    f = tmp_path / "agentbox.nix"; f.write_bytes(b"a")
    assert restore_if_changed(f, b"a") is False
    assert not (tmp_path / "agentbox.nix.rejected").exists()


def test_last_run_diff_shows_change(tmp_path):
    rec = tmp_path / "agentbox.nix.last"
    assert last_run_diff(rec, None) == ""
    remember(rec, b"old\n")
    d = last_run_diff(rec, b"new\n")
    assert "-old" in d and "+new" in d
    assert last_run_diff(rec, b"old\n") == ""


def test_symlink_to_host_secret(tmp_path):
    secret = tmp_path / "secret"; secret.write_bytes(b"HOSTSECRET")
    proj = tmp_path / "p"; proj.mkdir()
    f = proj / "agentbox.nix"; f.write_bytes(b"a")
    f.unlink(); f.symlink_to(secret)
    assert restore_if_changed(f, b"a", proj)
    assert not f.is_symlink() and f.read_bytes() == b"a"
    assert secret.read_bytes() == b"HOSTSECRET"
    assert b"HOSTSECRET" not in (proj / "agentbox.nix.rejected").read_bytes()


def test_rejected_planted_symlink(tmp_path):
    victim = tmp_path / "victim"; victim.write_bytes(b"keep")
    proj = tmp_path / "p"; proj.mkdir()
    f = proj / "agentbox.nix"; f.write_bytes(b"b")
    (proj / "agentbox.nix.rejected").symlink_to(victim)
    assert restore_if_changed(f, b"a", proj)
    assert victim.read_bytes() == b"keep"
    assert (proj / "agentbox.nix.rejected").read_bytes() == b"b"


def test_parent_dir_replaced_by_symlink(tmp_path):
    host = tmp_path / "host"; host.mkdir(); (host / "settings.json").write_bytes(b"HOST")
    proj = tmp_path / "p"; (proj / ".claude").mkdir(parents=True)
    f = proj / ".claude/settings.json"; f.write_bytes(b"a")
    (proj / ".claude/settings.json").unlink(); (proj / ".claude").rmdir()
    (proj / ".claude").symlink_to(host)
    assert restore_if_changed(f, b"a", proj)
    assert not (proj / ".claude").is_symlink() and f.read_bytes() == b"a"
    assert (host / "settings.json").read_bytes() == b"HOST" and not (host / "settings.json.rejected").exists()


def test_snapshot_symlink_untrusted(tmp_path):
    t = tmp_path / "t"; t.write_bytes(b"x")
    (tmp_path / "l").symlink_to(t)
    assert snapshot(tmp_path / "l") is None and snapshot(t) == b"x" and snapshot(tmp_path / "no") is None


def _evil_dir(d):
    d.mkdir()
    (d / "x").write_text("evil")
    (d / "sub").mkdir(); (d / "sub/y").write_text("evil"); (d / "sub").chmod(0o500)


def test_rejected_planted_as_nonempty_dir(tmp_path):
    f = tmp_path / "agentbox.nix"; f.write_bytes(b"evil")
    _evil_dir(tmp_path / "agentbox.nix.rejected")
    assert restore_if_changed(f, None, tmp_path)
    assert not f.exists()


def test_path_replaced_by_dir_with_readonly_subdir(tmp_path):
    f = tmp_path / "agentbox.nix"
    _evil_dir(f)
    msg = restore_if_changed(f, b"a", tmp_path)
    assert f.read_bytes() == b"a" and "discarded" in msg
    assert not [p for p in tmp_path.iterdir() if "aside" in p.name]


def test_parent_replaced_by_file(tmp_path):
    (tmp_path / ".claude").write_text("not a dir")
    f = tmp_path / ".claude/settings.json"
    assert restore_if_changed(f, b"a", tmp_path)
    assert f.read_bytes() == b"a"


def test_rejected_message_only_when_written(tmp_path):
    f = tmp_path / "agentbox.nix"; f.write_bytes(b"b")
    assert "agentbox.nix.rejected" in restore_if_changed(f, b"a", tmp_path)


def test_committed_symlink_left_alone(tmp_path):
    from agentbox.guard import snapshot_state
    (tmp_path / "config").mkdir(); (tmp_path / "config/mcp.json").write_text("{}")
    (tmp_path / ".mcp.json").symlink_to("config/mcp.json")
    before = snapshot_state(tmp_path, ".mcp.json")
    assert restore_if_changed(tmp_path / ".mcp.json", before, tmp_path) is False
    (tmp_path / "config/mcp.json").write_text("changed target content is not guarded")
    assert restore_if_changed(tmp_path / ".mcp.json", before, tmp_path) is False
    assert (tmp_path / ".mcp.json").is_symlink()


def test_retargeted_link_restored(tmp_path):
    from agentbox.guard import snapshot_state
    (tmp_path / ".mcp.json").symlink_to("config/mcp.json")
    before = snapshot_state(tmp_path, ".mcp.json")
    (tmp_path / ".mcp.json").unlink(); (tmp_path / ".mcp.json").symlink_to("/etc/passwd")
    assert restore_if_changed(tmp_path / ".mcp.json", before, tmp_path)
    assert os.readlink(tmp_path / ".mcp.json") == "config/mcp.json"


def test_symlinked_parent_committed(tmp_path):
    from agentbox.guard import snapshot_state
    (tmp_path / "shared/.claude").mkdir(parents=True)
    (tmp_path / "shared/.claude/settings.json").write_text("{}")
    (tmp_path / ".claude").symlink_to("shared/.claude")
    f = tmp_path / ".claude/settings.json"
    before = snapshot_state(tmp_path, ".claude/settings.json")
    assert restore_if_changed(f, before, tmp_path) is False
    (tmp_path / ".claude").unlink(); (tmp_path / ".claude").symlink_to("/tmp")
    assert restore_if_changed(f, before, tmp_path)
    assert os.readlink(tmp_path / ".claude") == "shared/.claude"


def test_record_decoded_with_replace(tmp_path):
    rec = tmp_path / "r"; rec.write_bytes(b"\xff\xfe\n")
    assert last_run_diff(rec, b"x\n")

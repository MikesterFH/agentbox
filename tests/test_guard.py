import os

from agentbox.guard import last_run_diff, remember, restore_if_changed, snapshot


def test_restore_changed_file(tmp_path):
    f = tmp_path / "agentbox.nix"; f.write_bytes(b"b")
    assert restore_if_changed(f, b"a") is True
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

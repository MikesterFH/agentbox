"""SIGTERM to agentbox must take the VM and virtiofsd down with it."""
import os
import signal
import subprocess
import sys
import textwrap
import time
from pathlib import Path


def test_sigterm_stops_vm_and_virtiofsd(tmp_path):
    runner = tmp_path / "runner"
    (runner / "bin").mkdir(parents=True)
    (runner / "bin/microvm-run").write_text(f"#!/bin/sh\necho $$ > {tmp_path}/vm.pid\nexec sleep 300\n")
    fake_fsd = tmp_path / "virtiofsd"
    fake_fsd.write_text("#!/bin/sh\nfor a; do case $a in --socket-path=*) touch ${a#--socket-path=};; esac; done\n"
                        f"echo $$ >> {tmp_path}/fsd.pids\nexec sleep 300\n")
    for f in (runner / "bin/microvm-run", fake_fsd):
        f.chmod(0o755)
    (tmp_path / "proj").mkdir()
    env = {**os.environ, "HOME": str(tmp_path / "h"), "XDG_RUNTIME_DIR": str(tmp_path / "rt"),
           "AGENTBOX_VM_RUNNER": str(runner), "AGENTBOX_VIRTIOFSD": str(fake_fsd),
           "PYTHONPATH": os.pathsep.join(sys.path)}
    code = textwrap.dedent(f"""
        from pathlib import Path
        from agentbox.cli import install_signal_handlers
        from agentbox.config import load_config, resolve
        from agentbox.backends.microvm import launch
        install_signal_handlers()
        s = resolve(load_config(Path("/none")), Path("{tmp_path}/proj"), None, "microvm", None)
        (Path("{tmp_path}")/"ca.pem").write_text("C")
        launch(s, Path("{tmp_path}/proxy.sock"), Path("{tmp_path}/ca.pem"), ["true"])
    """)
    p = subprocess.Popen([sys.executable, "-c", code], env=env)
    for _ in range(100):
        if (tmp_path / "vm.pid").exists():
            break
        time.sleep(0.05)
    else:
        p.kill()
        raise AssertionError("fake VM never started")
    p.send_signal(signal.SIGTERM)
    p.wait(timeout=10)
    pids = [int((tmp_path / "vm.pid").read_text())] + [int(x) for x in (tmp_path / "fsd.pids").read_text().split()]
    time.sleep(0.3)
    alive = [pid for pid in pids if Path(f"/proc/{pid}").exists() and "Z" not in Path(f"/proc/{pid}/stat").read_text().split()[2]]
    assert alive == [], f"still running: {alive}"

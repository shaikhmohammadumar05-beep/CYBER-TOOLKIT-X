"""Kali launcher: banner/menu, PID safety, port checks, diagnostics."""
import json
import os
import socket
import subprocess
import sys
import time

import launcher
from conftest import ROOT


def test_banner_and_menu_text(capsys):
    launcher.banner()
    out = capsys.readouterr().out
    assert "CYBER TOOLKIT X" in out and "ETHICAL HACKING & WEB SECURITY TOOLKIT" in out and "VERSION 2.0.0" in out
    src = open(os.path.join(ROOT, "launcher.py")).read()
    for item in ("Start Web Dashboard", "Check Dependencies", "Initialize Database", "Run System Diagnostics",
                 "View Application Status", "Stop Application", "Exit"):
        assert item in src


def test_stop_never_kills_unrelated_process(tmp_path, monkeypatch):
    decoy = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        pid_file = tmp_path / "ctx.pid"
        monkeypatch.setattr(launcher, "PID_FILE", str(pid_file))
        pid_file.write_text(json.dumps({"pid": decoy.pid, "start_ticks": launcher._proc_start_ticks(decoy.pid)}))
        assert launcher.read_pid() is None           # cmdline is not our app.py -> stale
        assert not pid_file.exists()
        pid_file.write_text(json.dumps({"pid": decoy.pid, "start_ticks": 1}))
        assert launcher.stop() == 0
        time.sleep(0.2)
        assert decoy.poll() is None                  # still alive
    finally:
        decoy.kill()


def test_port_free():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(1)
    try:
        assert launcher.port_free("127.0.0.1", s.getsockname()[1]) is False
    finally:
        s.close()


def test_cli_commands():
    out = subprocess.run([sys.executable, os.path.join(ROOT, "launcher.py"), "deps"], capture_output=True, text=True)
    assert out.returncode == 0 and "Flask" in out.stdout
    out = subprocess.run([sys.executable, os.path.join(ROOT, "launcher.py"), "bogus"], capture_output=True, text=True)
    assert out.returncode != 0

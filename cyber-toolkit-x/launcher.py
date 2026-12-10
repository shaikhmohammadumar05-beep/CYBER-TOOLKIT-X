#!/usr/bin/env python3
"""CYBER TOOLKIT X - terminal launcher for Kali Linux.

Interactive menu:   python3 launcher.py
Sub-commands:       python3 launcher.py start [--no-browser] | stop | status | deps | init-db | diagnose
run.sh / stop.sh call the start / stop sub-commands.

Process safety: the server PID is written to run/ctx.pid together with the process start
time and command line. `stop` only signals a process whose /proc entry still matches
both, so it can never kill an unrelated Python/Flask process that reused the PID.
"""
import argparse
import importlib
import json
import os
import platform
import shutil
import signal
import socket
import subprocess
import sys
import time
import urllib.request

BASE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE)
from config import APP_NAME, APP_TAGLINE, APP_VERSION, Config  # noqa: E402

APP_PY = os.path.join(BASE, "app.py")
PID_FILE = os.path.join(Config.RUN_DIR, "ctx.pid")
SERVER_LOG = os.path.join(Config.LOG_DIR, "server.log")
URL = f"http://{Config.HOST}:{Config.PORT}"

try:
    from colorama import Fore, Style, init as _cinit
    _cinit()
    G, B, Y, R, C, X = Fore.GREEN, Style.BRIGHT, Fore.YELLOW, Fore.RED, Fore.CYAN, Style.RESET_ALL
except ImportError:  # plain ANSI fallback
    G, B, Y, R, C, X = "\033[32m", "\033[1m", "\033[33m", "\033[31m", "\033[36m", "\033[0m"
if not sys.stdout.isatty() or os.environ.get("NO_COLOR"):
    G = B = Y = R = C = X = ""

BANNER = r"""
  ______   ______  _____ ____    _____ ___   ___  _     _  _____ _____  __  __
 / ___\ \ / / __ )| ____|  _ \  |_   _/ _ \ / _ \| |   | |/ /_ _|_   _| \ \/ /
| |    \ V /|  _ \|  _| | |_) |   | || | | | | | | |   | ' / | |  | |    \  /
| |___  | | | |_) | |___|  _ <    | || |_| | |_| | |___| . \ | |  | |    /  \
 \____| |_| |____/|_____|_| \_\   |_| \___/ \___/|_____|_|\_\___| |_|   /_/\_\
"""

REQUIRED = [("flask", "Flask"), ("requests", "requests"), ("reportlab", "ReportLab")]
OPTIONAL = [("colorama", "colorama (terminal colours)"), ("pytest", "pytest (test suite)")]


def ok(m):
    print(f"  {G}[+]{X} {m}")


def warn(m):
    print(f"  {Y}[!]{X} {m}")


def bad(m):
    print(f"  {R}[x]{X} {m}")


def info(m):
    print(f"  {C}[*]{X} {m}")


def banner():
    print(G + B + BANNER + X)
    print(f"{G}{B}{' ' * 18}{APP_NAME}{X}")
    print(f"{G}{' ' * 10}{APP_TAGLINE}{X}")
    print(f"{G}{' ' * 22}VERSION {APP_VERSION}{X}\n")
    running = read_pid()
    print(f"  {G}Python{X}   {platform.python_version()}    {G}Nmap{X} {'installed' if shutil.which('nmap') else 'not installed'}"
          f"    {G}Status{X} {'RUNNING (pid %s)' % running['pid'] if running else 'stopped'}")
    deps = all(_importable(m) for m, _ in REQUIRED)
    print(f"  {G}Deps{X}     {'OK' if deps else 'MISSING - run bash install.sh'}    {G}URL{X} {URL}")
    print(f"  {Y}Authorized use only - test systems you own or have written permission to assess.{X}\n")


def _importable(mod):
    try:
        importlib.import_module(mod)
        return True
    except Exception:
        return False


# ---------------------------------------------------------------- process mgmt --
def _proc_start_ticks(pid):
    try:
        with open(f"/proc/{pid}/stat") as f:
            data = f.read()
        return int(data.rsplit(")", 1)[1].split()[19])  # field 22: starttime
    except (OSError, IndexError, ValueError):
        return None


def _proc_cmdline(pid):
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            return [p.decode(errors="replace") for p in f.read().split(b"\0") if p]
    except OSError:
        return []


def _is_ours(rec):
    pid = rec.get("pid")
    if not isinstance(pid, int) or pid <= 1:
        return False
    if _proc_start_ticks(pid) != rec.get("start_ticks"):
        return False
    return APP_PY in _proc_cmdline(pid)


def read_pid():
    """Return the PID record if (and only if) it still refers to our server process."""
    try:
        with open(PID_FILE) as f:
            rec = json.load(f)
    except (OSError, ValueError):
        return None
    if _is_ours(rec):
        return rec
    try:  # stale file
        os.remove(PID_FILE)
    except OSError:
        pass
    return None


def port_free(host, port):
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(fam, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind((host, port))
            return True
        except OSError:
            return False


def http_ready(timeout=1.5):
    try:
        with urllib.request.urlopen(URL + "/api/status", timeout=timeout) as r:
            return json.loads(r.read()).get("app") == APP_NAME
    except Exception:
        return False


def start(open_browser=True, wait=20):
    rec = read_pid()
    if rec:
        warn(f"Already running (pid {rec['pid']}) at {URL}")
        return 0
    if Config.HOST not in ("127.0.0.1", "::1", "localhost"):
        bad("Refusing to start: HOST is not a loopback address.")
        return 1
    if not port_free(Config.HOST, Config.PORT):
        bad(f"Port {Config.PORT} on {Config.HOST} is already in use by another program. "
            f"Free it or set CTX_PORT=<port>.")
        return 1
    missing = [n for m, n in REQUIRED if not _importable(m)]
    if missing:
        bad("Missing dependencies: " + ", ".join(missing) + " - run: bash install.sh")
        return 1
    os.makedirs(Config.RUN_DIR, exist_ok=True)
    os.makedirs(Config.LOG_DIR, exist_ok=True)
    info("Initialising / checking database")
    init_db(quiet=True)
    log = open(SERVER_LOG, "ab")
    proc = subprocess.Popen([sys.executable, APP_PY], cwd=BASE, stdout=log, stderr=subprocess.STDOUT,
                            stdin=subprocess.DEVNULL, start_new_session=True, close_fds=True)
    time.sleep(0.2)
    rec = {"pid": proc.pid, "start_ticks": _proc_start_ticks(proc.pid), "cmd": [sys.executable, APP_PY],
           "url": URL, "started": time.strftime("%Y-%m-%d %H:%M:%S")}
    tmp = PID_FILE + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(rec, f)
    os.replace(tmp, PID_FILE)
    info(f"Starting web dashboard (pid {proc.pid}), logs: {os.path.relpath(SERVER_LOG, BASE)}")
    for _ in range(int(wait / 0.5)):
        if proc.poll() is not None:
            bad(f"Server exited with code {proc.returncode}. Last log lines:")
            _tail(SERVER_LOG)
            read_pid()
            return 1
        if http_ready():
            ok(f"{APP_NAME} is running at {B}{URL}{X}")
            if open_browser:
                _open_browser()
            return 0
        time.sleep(0.5)
    warn("Server started but did not answer yet - check logs/server.log")
    return 0


def _open_browser():
    if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        info(f"No graphical display detected - open {URL} in your browser.")
        return
    try:
        if shutil.which("xdg-open"):
            subprocess.Popen(["xdg-open", URL], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             start_new_session=True)
        else:
            import webbrowser
            webbrowser.open(URL)
        ok("Opened the dashboard in your browser")
    except Exception:
        info(f"Open {URL} in your browser.")


def _tail(path, n=15):
    try:
        with open(path, errors="replace") as f:
            for line in f.readlines()[-n:]:
                print("    " + line.rstrip())
    except OSError:
        pass


def stop():
    rec = read_pid()
    if not rec:
        warn("CYBER TOOLKIT X is not running (no valid PID file). Nothing was stopped.")
        return 0
    pid = rec["pid"]
    info(f"Stopping CYBER TOOLKIT X server (pid {pid})")
    try:
        os.kill(pid, signal.SIGTERM)
        for _ in range(50):
            if not _is_ours(rec):
                break
            time.sleep(0.1)
        else:
            warn("Did not exit after SIGTERM - sending SIGKILL")
            if _is_ours(rec):
                os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except PermissionError:
        bad("Permission denied - the server was started by another user.")
        return 1
    try:
        os.remove(PID_FILE)
    except OSError:
        pass
    ok("Stopped. PID file removed.")
    return 0


# ---------------------------------------------------------------- checks -------
def deps():
    print(f"{B}Dependency check{X}")
    v = sys.version_info
    (ok if v >= (3, 9) else bad)(f"Python {platform.python_version()} ({sys.executable})")
    in_venv = sys.prefix != getattr(sys, "base_prefix", sys.prefix)
    (ok if in_venv else warn)("Virtual environment active" if in_venv else "Not running inside the project venv (run.sh activates it)")
    missing = 0
    for mod, name in REQUIRED:
        if _importable(mod):
            ok(f"{name}")
        else:
            bad(f"{name} missing")
            missing += 1
    for mod, name in OPTIONAL:
        (ok if _importable(mod) else warn)(f"{name}" + ("" if _importable(mod) else " (optional, not installed)"))
    nm = shutil.which("nmap")
    (ok if nm else warn)(f"Nmap: {nm}" if nm else "Nmap not installed (optional) - sudo apt install nmap")
    for tool in ("xdg-open",):
        (ok if shutil.which(tool) else warn)(f"{tool} {'found' if shutil.which(tool) else 'not found (browser will not auto-open)'}")
    rock = Config.PASSWORD_DICTIONARY
    (ok if os.path.isfile(rock) else info)(f"Password dictionary {rock} " + ("found" if os.path.isfile(rock) else
                                            "not present (optional; on Kali: sudo gunzip /usr/share/wordlists/rockyou.txt.gz)"))
    return 1 if missing else 0


def init_db(quiet=False):
    from core import db
    os.makedirs(os.path.dirname(Config.DB_PATH), exist_ok=True)
    v = db.init_db(Config.DB_PATH)
    if not quiet:
        ok(f"Database ready: {os.path.relpath(Config.DB_PATH, BASE)} (schema v{v})")
    return 0


def diagnose():
    print(f"{B}System diagnostics{X}")
    rc = deps()
    print()
    for d in (Config.INSTANCE_DIR, Config.LOG_DIR, Config.WORDLIST_DIR, Config.REPORT_DIR, Config.RUN_DIR):
        os.makedirs(d, exist_ok=True)
        (ok if os.access(d, os.W_OK) else bad)(f"Writable: {os.path.relpath(d, BASE)}/")
    try:
        init_db()
    except Exception as e:
        bad(f"Database error: {e}")
        rc = 1
    try:
        from app import create_app
        from core.web import MODULES
        app = create_app()
        c = app.test_client()
        codes = [c.get("/" + slug, headers={"Host": "127.0.0.1"}).status_code for _, slug, *_ in MODULES]
        (ok if all(x == 200 for x in codes) else bad)(f"{len(MODULES)} module pages render ({codes.count(200)}/{len(codes)} OK)")
        (ok if len(MODULES) == 10 else bad)(f"Module count: {len(MODULES)}")
    except Exception as e:
        bad(f"Application import failed: {type(e).__name__}: {e}")
        rc = 1
    (ok if Config.HOST in ("127.0.0.1", "::1", "localhost") else bad)(f"Bind address {Config.HOST}:{Config.PORT}")
    rec = read_pid()
    if rec:
        (ok if http_ready() else warn)(f"Server pid {rec['pid']} " + ("answering" if http_ready() else "not answering"))
    else:
        (ok if port_free(Config.HOST, Config.PORT) else warn)(f"Port {Config.PORT} " + ("free" if port_free(Config.HOST, Config.PORT) else "in use by another program"))
    return rc


def status():
    rec = read_pid()
    print(f"{B}Application status{X}")
    if not rec:
        warn("Stopped")
        return 1
    ok(f"Running - pid {rec['pid']} since {rec.get('started')}")
    if http_ready():
        with urllib.request.urlopen(URL + "/api/stats", timeout=2) as r:
            s = json.loads(r.read())
        ok(f"Dashboard {URL} answering - {s['total_scans']} scans recorded, {s['running_jobs']} job(s) running")
    else:
        warn("Process alive but HTTP not answering yet")
    return 0


def menu():
    actions = {"1": ("Start Web Dashboard", lambda: start(True)), "2": ("Check Dependencies", deps),
               "3": ("Initialize Database", init_db), "4": ("Run System Diagnostics", diagnose),
               "5": ("View Application Status", status), "6": ("Stop Application", stop), "7": ("Exit", None)}
    while True:
        os.system("clear") if sys.stdout.isatty() and os.environ.get("TERM") else None
        banner()
        for k, (label, _) in actions.items():
            print(f"   {G}[{k}]{X} {label}")
        try:
            choice = input(f"\n  {G}ctx>{X} ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        if choice == "7" or choice.lower() in ("q", "exit", "quit"):
            print(f"  {G}Goodbye. The web dashboard keeps running until you choose 'Stop' or run bash stop.sh.{X}")
            return 0
        if choice in actions:
            print()
            actions[choice][1]()
        else:
            warn("Choose 1-7")
        try:
            input(f"\n  {C}Press Enter to return to the menu...{X}")
        except (EOFError, KeyboardInterrupt):
            return 0


def main(argv=None):
    p = argparse.ArgumentParser(description=f"{APP_NAME} {APP_VERSION} launcher")
    p.add_argument("command", nargs="?", default="menu",
                   choices=["menu", "start", "stop", "status", "deps", "init-db", "diagnose"])
    p.add_argument("--no-browser", action="store_true", help="do not open a browser after start")
    p.add_argument("--quiet", action="store_true", help="no banner")
    a = p.parse_args(argv)
    if a.command == "menu":
        return menu()
    if not a.quiet and a.command == "start":
        banner()
    return {"start": lambda: start(not a.no_browser), "stop": stop, "status": status, "deps": deps,
            "init-db": init_db, "diagnose": diagnose}[a.command]()


if __name__ == "__main__":
    sys.exit(main())

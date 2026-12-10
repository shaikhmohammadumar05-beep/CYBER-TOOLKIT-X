#!/usr/bin/env bash
# CYBER TOOLKIT X 2.0.0 - one-time installer for Kali Linux / Debian-based systems.
# Usage: bash install.sh
# Creates ./venv, installs Python requirements, prepares folders and the SQLite database.
# It never runs sudo by itself; it tells you which apt command to run if something is missing.
set -u
cd "$(dirname "$(readlink -f "$0")")" || exit 1
G="\033[32m"; Y="\033[33m"; R="\033[31m"; B="\033[1m"; X="\033[0m"
ok(){ echo -e "  ${G}[+]${X} $*"; }
warn(){ echo -e "  ${Y}[!]${X} $*"; }
bad(){ echo -e "  ${R}[x]${X} $*"; }
step(){ echo -e "\n${G}${B}==> $*${X}"; }
fail(){ bad "$*"; echo -e "\n${R}Installation failed.${X} Fix the issue above and run: bash install.sh"; exit 1; }

echo -e "${G}${B}"
echo "   CYBER TOOLKIT X  -  ETHICAL HACKING & WEB SECURITY TOOLKIT  -  v2.0.0"
echo -e "   Installer${X}\n"

step "1/13 Detecting operating system"
if [ -r /etc/os-release ]; then . /etc/os-release; fi
OS_ID="${ID:-unknown}"; OS_LIKE="${ID_LIKE:-}"
if [ "$OS_ID" = "kali" ]; then ok "Kali Linux detected (${PRETTY_NAME:-})"
elif [[ "$OS_ID" = "debian" || "$OS_ID" = "ubuntu" || "$OS_LIKE" == *debian* ]]; then ok "Debian-based Linux detected (${PRETTY_NAME:-}) - supported"
else warn "Unrecognised OS '${OS_ID}'. CYBER TOOLKIT X targets Kali Linux; continuing anyway."; fi
if [ "$(id -u)" -eq 0 ]; then warn "Running as root is not required. A normal user account is recommended."; fi

step "2/13 Checking Python 3"
command -v python3 >/dev/null 2>&1 || fail "python3 not found. Install with: sudo apt update && sudo apt install python3"
PYV=$(python3 -c 'import sys;print("%d.%d"%sys.version_info[:2])')
python3 -c 'import sys;sys.exit(0 if sys.version_info>=(3,9) else 1)' || fail "Python $PYV found; 3.9+ is required."
ok "Python $PYV"

step "3/13 Checking pip and venv"
python3 -m venv --help >/dev/null 2>&1 || fail "The venv module is missing. Install with: sudo apt install python3-venv"
ok "python3 -m venv available"
if python3 -m pip --version >/dev/null 2>&1; then ok "pip available ($(python3 -m pip --version | cut -d' ' -f2))"
else warn "System pip not found (fine - the virtual environment brings its own). If venv creation fails: sudo apt install python3-pip"; fi

step "4/13 Checking required system tools"
for t in bash ps; do command -v $t >/dev/null 2>&1 && ok "$t" || warn "$t not found"; done

step "5/13 Checking Nmap (optional)"
if command -v nmap >/dev/null 2>&1; then ok "$(nmap --version | head -n1)"
else warn "Nmap not installed - the Python port-scan engine still works. To enable Nmap: sudo apt install nmap"; fi

step "6/13 Checking optional dependencies"
command -v xdg-open >/dev/null 2>&1 && ok "xdg-open (browser auto-open)" || warn "xdg-open not found - open the URL manually"
if [ -f /usr/share/wordlists/rockyou.txt ]; then ok "rockyou.txt available for deep password dictionary checks"
elif [ -f /usr/share/wordlists/rockyou.txt.gz ]; then warn "rockyou.txt.gz found. Optional deep password checks: sudo gunzip -k /usr/share/wordlists/rockyou.txt.gz"
else warn "No large password dictionary (optional)"; fi

step "7/13 Creating virtual environment (./venv)"
if [ ! -x venv/bin/python ]; then python3 -m venv venv || fail "Could not create venv (sudo apt install python3-venv)"; ok "venv created"
else ok "venv already exists"; fi
VPY="venv/bin/python"

step "8/13 Installing Python requirements"
$VPY -m pip install --upgrade pip >/dev/null 2>&1 || warn "pip self-upgrade skipped"
if $VPY -m pip install --retries 2 --timeout 20 -r requirements.txt; then ok "requirements installed"
else
  warn "pip install failed (offline or PyPI blocked). Falling back to Kali/Debian system packages..."
  rm -rf venv && python3 -m venv --system-site-packages venv && touch venv/.syssite
  if venv/bin/python -c "import flask, requests, reportlab" 2>/dev/null; then
    ok "Using system packages through the virtual environment (--system-site-packages)"
  else
    fail "Install the packages with: sudo apt install python3-flask python3-requests python3-reportlab python3-colorama python3-pytest  - then re-run: bash install.sh"
  fi
fi

step "9/13 Creating application directories"
for d in instance logs reports uploads wordlists run docs; do mkdir -p "$d"; done
chmod 700 instance run 2>/dev/null
ok "instance/ logs/ reports/ uploads/ wordlists/ run/"

step "10/13 Initialising SQLite database"
$VPY launcher.py init-db || fail "Database initialisation failed"

step "11/13 Verifying imports"
$VPY -c "import flask, requests, reportlab; import app; print('ok')" >/dev/null 2>&1 \
  && ok "flask, requests, reportlab and the application import cleanly" \
  || fail "Import check failed - see: $VPY -c 'import app'"

step "12/13 Running basic diagnostics"
$VPY launcher.py diagnose || warn "Diagnostics reported problems (see above)"

step "13/13 Done"
chmod +x run.sh stop.sh launcher.py 2>/dev/null
echo -e "\n${G}${B}Installation complete.${X}"
echo -e "  Start:     ${B}bash run.sh${X}          (opens http://127.0.0.1:5000)"
echo -e "  Stop:      ${B}bash stop.sh${X}"
echo -e "  Menu:      ${B}venv/bin/python launcher.py${X}"
echo -e "  Tests:     ${B}venv/bin/python -m pytest${X}"
echo -e "${Y}  Use only on systems you own or are explicitly authorized to test.${X}\n"

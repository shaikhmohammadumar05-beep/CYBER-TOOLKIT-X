#!/usr/bin/env bash
# CYBER TOOLKIT X - start the web dashboard on 127.0.0.1 (default port 5000).
# Usage: bash run.sh [--no-browser]       Port: CTX_PORT=5050 bash run.sh
set -u
cd "$(dirname "$(readlink -f "$0")")" || exit 1
if [ -x venv/bin/python ]; then
  # shellcheck disable=SC1091
  . venv/bin/activate
  PY=python
else
  echo -e "\033[33m[!]\033[0m No ./venv found - run 'bash install.sh' first. Trying system python3..."
  PY=python3
fi
mkdir -p logs run instance
$PY -c "import flask, requests, reportlab" 2>/dev/null || { echo -e "\033[31m[x]\033[0m Missing dependencies. Run: bash install.sh"; exit 1; }
exec $PY launcher.py start "$@"

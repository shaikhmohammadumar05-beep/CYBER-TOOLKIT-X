#!/usr/bin/env bash
# CYBER TOOLKIT X - stop only the server process this toolkit started (PID file + /proc identity check).
set -u
cd "$(dirname "$(readlink -f "$0")")" || exit 1
PY=python3; [ -x venv/bin/python ] && PY=venv/bin/python
exec $PY launcher.py stop

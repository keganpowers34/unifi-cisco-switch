#!/bin/sh
# All tests run on a normal computer: needs tclsh, python3 and "pip install -r tests/requirements.txt"
set -e
cd "$(dirname "$0")"
PY=${PYTHON:-python3}
$PY test_crypto.py
$PY test_reports.py
$PY test_loop.py
d=$(mktemp -d); trap 'rm -r "$d"' EXIT
tclsh settings.tcl "$d"

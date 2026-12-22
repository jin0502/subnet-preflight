#!/usr/bin/env bash
# Demo: clean fixture passes, seeded violation fails with its code.
set -u
cd "$(dirname "$0")"
echo "== clean fixture (expect pass, exit 0) =="
python3 subnet_preflight.py --format text fixtures/clean
echo "exit=$?"
echo
echo "== unbounded-reward fixture (expect SP003, exit 1) =="
python3 subnet_preflight.py --format text fixtures/violations/sp003-unbounded-reward
echo "exit=$?"
echo
echo "== all violation fixtures, JSON codes =="
for d in fixtures/violations/*/; do
  python3 subnet_preflight.py "$d" | python3 -c \
    'import json,sys; r=json.load(sys.stdin); print(r["files"][0]["path"], r["summary"]["codes"])'
done

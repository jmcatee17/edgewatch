#!/usr/bin/env bash
# One-time setup and data load on macOS. Run from the project folder:
#   bash scripts/first_run.sh
# Safe to re-run: every step resumes or skips work already done.
set -euo pipefail
cd "$(dirname "$0")/.."

PY=${PYTHON:-python3}
if [ ! -d .venv ]; then
  echo "==> Creating virtual environment"
  "$PY" -m venv .venv
fi
source .venv/bin/activate
# Make the project importable even if macOS hides the editable-install .pth file
# (Python 3.13 skips hidden .pth files).
export PYTHONPATH="$PWD${PYTHONPATH:+:$PYTHONPATH}"
echo "==> Installing EdgeWatch"
pip install -q --upgrade pip
pip install -q -e ".[dev]"

if [ ! -f .env ]; then cp .env.example .env; fi
if ! grep -q '^NVD_API_KEY=.\+' .env; then
  echo
  echo "No NVD API key in .env. Without one the NVD steps take several hours."
  echo "Get a free key at https://nvd.nist.gov/developers/request-an-api-key"
  read -r -p "Paste your NVD API key (or press Enter to continue without): " KEY
  if [ -n "$KEY" ]; then
    sed -i '' "s/^NVD_API_KEY=.*/NVD_API_KEY=$KEY/" .env
  fi
fi

echo "==> Tests";            pytest -q
echo "==> KEV catalog";      edgewatch kev
echo "==> NVD backfill";     edgewatch backfill
echo "==> KEV gap fill";     edgewatch fill-gaps
echo "==> EPSS at publication"; edgewatch epss || echo "    EPSS step failed; continuing (re-run later with: edgewatch epss)"
echo "==> Labels";           edgewatch labels
echo "==> Publication snapshots (longest step; safe to stop with Ctrl-C and re-run later)"
edgewatch snapshots || true
edgewatch labels
echo
edgewatch status
echo
echo "Start the dashboard with:  source .venv/bin/activate && edgewatch serve"

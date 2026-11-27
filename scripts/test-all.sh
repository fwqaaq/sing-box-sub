#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "[1/4] Checking shell syntax..."
bash -n install.sh scripts/install.sh scripts/uninstall.sh scripts/test-all.sh scripts/test-install-docker.sh

echo "[2/4] Compiling Python modules..."
python3 -m py_compile backend/*.py tests/*.py

echo "[3/4] Running installer dry-run preflight..."
bash ./install.sh --dry-run --non-interactive --domain dryrun.example.com --public-ip 203.0.113.10 --self-signed-cert --skip-firewall --no-cf-refresh

echo "[4/4] Running unittest suite..."
python3 -m unittest discover -s tests -v

echo "ALL_TIER1_TESTS_PASSED"

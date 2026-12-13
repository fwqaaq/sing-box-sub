#!/usr/bin/env bash
set -euo pipefail

PURGE=0
INSTALL_DIR=""

usage() {
  cat <<'EOF'
Usage: sudo ./scripts/uninstall.sh [--install-dir DIR] [--purge]
  --install-dir DIR   Target application dir (default: auto-detect)
  --purge             Also delete data/, meta.json, cf_ips_cache.json and /etc/sing-box/config.json
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --install-dir) INSTALL_DIR="${2:-}"; shift 2 ;;
    --purge) PURGE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown flag: $1" >&2; exit 2 ;;
  esac
done

[[ "$EUID" -eq 0 ]] || { echo "Run as root (sudo)" >&2; exit 1; }

if [[ -z "$INSTALL_DIR" ]]; then
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  INSTALL_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
fi

for unit in sing-box-sub.service sing-box-sync.service sing-box-sub-cf.timer sing-box-sub-cf.service; do
  systemctl disable --now "$unit" >/dev/null 2>&1 || true
  rm -f "/etc/systemd/system/$unit"
done
if command -v docker >/dev/null 2>&1; then
  docker rm -f vpngate-gw >/dev/null 2>&1 || true
fi

systemctl daemon-reload || true

rm -f /usr/local/bin/subctl
rm -f /etc/nginx/conf.d/sing-box-sub-ratelimit.conf
rm -f /etc/nginx/sites-enabled/sub.*
if command -v nginx >/dev/null 2>&1 && nginx -t >/dev/null 2>&1; then
  systemctl reload nginx >/dev/null 2>&1 || true
fi

if [[ "$PURGE" -eq 1 ]]; then
  systemctl disable --now sing-box >/dev/null 2>&1 || true
  rm -rf "${INSTALL_DIR}/data" "${INSTALL_DIR}/meta.json" "${INSTALL_DIR}/cf_ips_cache.json"
  rm -f /etc/sing-box/config.json
  echo "Uninstalled and purged data/configs."
else
  echo "Stopped services & removed systemd/nginx wiring. Preserved data/ and /etc/sing-box/config.json."
fi

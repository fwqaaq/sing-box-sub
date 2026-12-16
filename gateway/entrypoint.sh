#!/bin/sh
set -u
DIR=/data
harvest() {
  flock -n /run/vpngate-harvest.lock python3 /opt/vpngate-gw/harvest.py \
    --dir "$DIR" --mihomo /opt/vpngate-gw/mihomo --no-restart \
    --public-host "${PUBLIC_HOST:?set PUBLIC_HOST}" \
    --country "${COUNTRY:-JP,KR}" \
    --ss-port "${SS_PORT:-2053}" --pin-port "${PIN_PORT:-2054}" \
    --pin-count "${PIN_COUNT:-3}"
  rc=$?
  chmod 644 "$DIR/harvest.log" "$DIR/harvest_state.json" 2>/dev/null
  return $rc
}
harvest
while [ ! -f "$DIR/config.yaml" ]; do
  echo "no config yet, retry harvest in 60s" >&2
  sleep 60; harvest
done
/opt/vpngate-gw/mihomo -d "$DIR" -f "$DIR/config.yaml" &
MIHOMO_PID=$!
python3 /opt/vpngate-gw/auto_watchdog.py &
trap 'kill "$MIHOMO_PID" 2>/dev/null; exit 0' TERM INT
while sleep 1800; do
  if harvest; then
    kill "$MIHOMO_PID" 2>/dev/null; wait "$MIHOMO_PID" 2>/dev/null
    /opt/vpngate-gw/mihomo -d "$DIR" -f "$DIR/config.yaml" &
    MIHOMO_PID=$!
  fi
done

#!/usr/bin/env bash
# Install / refresh the VPN Gate JP/KR home-broadband gateway and wire it into
# sing-box-sub (deep merge: same subscription link, gateway ports loopback-only).
#
# Usage: sudo ./scripts/install-vpngate.sh [--install-dir DIR] [--public-ip IP]
#          [--service-user USER] [--dry-run]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

INSTALL_DIR=""
PUBLIC_IP=""
SERVICE_USER=""
DRY_RUN=0
MIHOMO_VERSION="v1.19.35"

log()  { printf '\033[1;34m[info]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[warn]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[error]\033[0m %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
Usage: sudo ./scripts/install-vpngate.sh [OPTIONS]

Installs the VPN Gate JP/KR home-broadband gateway (Docker) and enables it in
sing-box-sub meta.json. Subscription gains 日韩家宽-自动池 / 日本家宽-钉死×3 /
韩国家宽-钉死 nodes on the same link; gateway SS ports bind 127.0.0.1 only.

Options:
  --install-dir DIR   sing-box-sub install dir (default: repo root / /opt/sing-box-sub)
  --public-ip IP      Server public IPv4 (default: from meta.json, else auto-detect)
  --service-user USER Owner of gateway runtime files (default: meta service_user / SUDO_USER)
  --dry-run           Print planned actions without changing anything
  -h, --help          Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --install-dir) INSTALL_DIR="${2:-}"; shift 2 ;;
    --public-ip) PUBLIC_IP="${2:-}"; shift 2 ;;
    --service-user) SERVICE_USER="${2:-}"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "Unknown option: $1 (see --help)" ;;
  esac
done

if [[ -z "$INSTALL_DIR" ]]; then
  if [[ -f "$REPO_ROOT/meta.json" || "$REPO_ROOT" == /opt/sing-box-sub || "$REPO_ROOT" == /home/*/sing-box-sub ]]; then
    INSTALL_DIR="$REPO_ROOT"
  else
    INSTALL_DIR="/opt/sing-box-sub"
  fi
fi
META_FILE="${INSTALL_DIR}/meta.json"
GW_RUNTIME="${INSTALL_DIR}/data/vpngate-gw"
GW_SRC="${INSTALL_DIR}/gateway"
[[ -d "$GW_SRC" ]] || GW_SRC="${REPO_ROOT}/gateway"

meta_get() {
  python3 - "$META_FILE" "$1" <<'PY' 2>/dev/null || true
import json, sys
try:
    print(json.load(open(sys.argv[1])).get(sys.argv[2], "") or "")
except Exception:
    print("")
PY
}

[[ -n "$PUBLIC_IP" ]] || PUBLIC_IP="$(meta_get public_ip)"
if [[ -z "$PUBLIC_IP" ]]; then
  PUBLIC_IP="$(curl -4fsSL --max-time 5 https://api.ipify.org 2>/dev/null || true)"
fi
[[ -n "$SERVICE_USER" ]] || SERVICE_USER="$(meta_get service_user)"
[[ -n "$SERVICE_USER" ]] || SERVICE_USER="${SUDO_USER:-ubuntu}"

if [[ "$DRY_RUN" -eq 1 ]]; then
  log "DRY_RUN_OK vpngate install_dir=$INSTALL_DIR public_ip=${PUBLIC_IP:-auto} service_user=$SERVICE_USER runtime=$GW_RUNTIME src=$GW_SRC mihomo=$MIHOMO_VERSION"
  exit 0
fi

[[ "$EUID" -eq 0 ]] || die "Run as root (sudo)"
[[ -f "$META_FILE" ]] || die "meta.json not found at $META_FILE — install sing-box-sub first"
[[ -d "$GW_SRC" ]] || die "gateway/ sources not found (looked in $GW_SRC)"
[[ "$PUBLIC_IP" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "Public IPv4 required (pass --public-ip)"
[[ -e /dev/net/tun ]] || die "/dev/net/tun missing — this host/container cannot run the OpenVPN gateway"

# --- Docker ---------------------------------------------------------------
if ! command -v docker >/dev/null 2>&1; then
  log "Docker 未安装，尝试通过 apt 安装 docker.io..."
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq docker.io docker-compose-v2 || apt-get install -y -qq docker.io docker-compose-plugin \
    || die "Docker 安装失败，请手动安装 Docker 与 compose 插件后重试"
  systemctl enable --now docker || true
fi
docker compose version >/dev/null 2>&1 || die "docker compose 插件不可用，请安装 docker-compose-v2"

# --- Mihomo binary (pinned version + sha256) ------------------------------
case "$(uname -m)" in
  aarch64|arm64)
    MIHOMO_ASSET="mihomo-linux-arm64-${MIHOMO_VERSION}.gz"
    MIHOMO_SHA256="c905e5b269be631c0b0335ea23e26693d168f01ffc6bedcd818f6e7fa86fcf94" ;;
  x86_64|amd64)
    MIHOMO_ASSET="mihomo-linux-amd64-compatible-${MIHOMO_VERSION}.gz"
    MIHOMO_SHA256="798912cbd19709af3851cfa774870c60750f6475d78dbf3379b56c68cd81ed6f" ;;
  *) die "Unsupported architecture: $(uname -m)" ;;
esac

mkdir -p "$GW_RUNTIME/data" "$GW_RUNTIME/secrets" "$GW_RUNTIME/build/scripts"
cp "$GW_SRC/Dockerfile" "$GW_SRC/entrypoint.sh" "$GW_RUNTIME/build/"
cp "$GW_SRC/scripts/harvest.py" "$GW_SRC/scripts/build_clash.py" "$GW_RUNTIME/build/scripts/"
cp "$GW_SRC/docker-compose.yml" "$GW_RUNTIME/docker-compose.yml"
printf 'PUBLIC_HOST=%s\n' "$PUBLIC_IP" > "$GW_RUNTIME/.env"

if [[ ! -x "$GW_RUNTIME/build/mihomo" ]]; then
  log "下载 Mihomo ${MIHOMO_VERSION} (${MIHOMO_ASSET})..."
  tmp_gz="$(mktemp)"
  curl -fsSL --max-time 300 -o "$tmp_gz" \
    "https://github.com/MetaCubeX/mihomo/releases/download/${MIHOMO_VERSION}/${MIHOMO_ASSET}" \
    || die "Mihomo 下载失败"
  echo "${MIHOMO_SHA256}  ${tmp_gz}" | sha256sum -c - >/dev/null || die "Mihomo SHA-256 校验失败"
  gzip -dc "$tmp_gz" > "$GW_RUNTIME/build/mihomo"
  rm -f "$tmp_gz"
  chmod 0755 "$GW_RUNTIME/build/mihomo"
fi

# --- Secrets (reuse gateway data passwords when present) -------------------
gen_secret() {
  local dest="$1" existing="$2"
  if [[ -s "$dest" ]]; then return; fi
  if [[ -s "$existing" ]]; then
    cp "$existing" "$dest"
  else
    python3 -c 'import secrets; print(secrets.token_urlsafe(18))' > "$dest"
  fi
  chmod 0600 "$dest"
}
gen_secret "$GW_RUNTIME/secrets/jp_auto.txt" "$GW_RUNTIME/data/sspass.txt"
gen_secret "$GW_RUNTIME/secrets/jp_pin.txt"  "$GW_RUNTIME/data/sspass-pinned.txt"
gen_secret "$GW_RUNTIME/secrets/kr_pin.txt"  "$GW_RUNTIME/data/sspass-pinned-kr.txt"
gen_secret "$GW_RUNTIME/secrets/jp_pin2.txt" "$GW_RUNTIME/data/sspass-pinned-jp2.txt"
gen_secret "$GW_RUNTIME/secrets/jp_pin3.txt" "$GW_RUNTIME/data/sspass-pinned-jp3.txt"
gen_secret "$GW_RUNTIME/secrets/kr_pin2.txt" "$GW_RUNTIME/data/sspass-pinned-kr2.txt"
gen_secret "$GW_RUNTIME/secrets/kr_pin3.txt" "$GW_RUNTIME/data/sspass-pinned-kr3.txt"
# Seed gateway data passwords so the SS inbounds match sing-box outbounds.
seed_data_secret() {
  local src="$1" dest="$2"
  [[ -s "$dest" ]] || cp "$src" "$dest"
  chmod 0600 "$dest"
}
seed_data_secret "$GW_RUNTIME/secrets/jp_auto.txt" "$GW_RUNTIME/data/sspass.txt"
seed_data_secret "$GW_RUNTIME/secrets/jp_pin.txt"  "$GW_RUNTIME/data/sspass-pinned.txt"
seed_data_secret "$GW_RUNTIME/secrets/kr_pin.txt"  "$GW_RUNTIME/data/sspass-pinned-kr.txt"
seed_data_secret "$GW_RUNTIME/secrets/jp_pin2.txt" "$GW_RUNTIME/data/sspass-pinned-jp2.txt"
seed_data_secret "$GW_RUNTIME/secrets/jp_pin3.txt" "$GW_RUNTIME/data/sspass-pinned-jp3.txt"
seed_data_secret "$GW_RUNTIME/secrets/kr_pin2.txt" "$GW_RUNTIME/data/sspass-pinned-kr2.txt"
seed_data_secret "$GW_RUNTIME/secrets/kr_pin3.txt" "$GW_RUNTIME/data/sspass-pinned-kr3.txt"
chmod 0700 "$GW_RUNTIME/secrets"
chown -R "${SERVICE_USER}:${SERVICE_USER}" "$GW_RUNTIME/secrets" 2>/dev/null || true

# --- meta.json wiring -------------------------------------------------------
python3 - "$META_FILE" "$GW_RUNTIME" <<'PY'
import json, sys
from pathlib import Path
meta_path, runtime = Path(sys.argv[1]), sys.argv[2]
meta = json.loads(meta_path.read_text(encoding="utf-8"))
cfg = meta.get("vpngate_gateway") or {}
cfg.update({
    "enabled": True,
    "status_dir": f"{runtime}/data",
    "entries": [
        {"tag": "jp_auto", "port": 2053, "password_file": f"{runtime}/secrets/jp_auto.txt"},
        {"tag": "jp_pin", "port": 2054, "password_file": f"{runtime}/secrets/jp_pin.txt"},
        {"tag": "jp_pin2", "port": 2056, "password_file": f"{runtime}/secrets/jp_pin2.txt"},
        {"tag": "jp_pin3", "port": 2057, "password_file": f"{runtime}/secrets/jp_pin3.txt"},
        {"tag": "kr_pin", "port": 2055, "password_file": f"{runtime}/secrets/kr_pin.txt"},
        {"tag": "kr_pin2", "port": 2058, "password_file": f"{runtime}/secrets/kr_pin2.txt"},
        {"tag": "kr_pin3", "port": 2059, "password_file": f"{runtime}/secrets/kr_pin3.txt"},
    ],
})
cfg.setdefault("allowed_slugs", ["u_owner"])
meta["vpngate_gateway"] = cfg
meta_path.write_text(json.dumps(meta, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
print("[info] meta.json vpngate_gateway enabled (allowed_slugs=%s)" % cfg["allowed_slugs"])
PY
chmod 0600 "$META_FILE"
chown "${SERVICE_USER}:${SERVICE_USER}" "$META_FILE" 2>/dev/null || true

# --- Start gateway + refresh sing-box --------------------------------------
log "构建并启动家宽网关容器（首轮收割约需数分钟）..."
(cd "$GW_RUNTIME" && docker compose up -d --build)

log "重启 sing-box-sub / sing-box-sync 并同步配置..."
systemctl restart sing-box-sub sing-box-sync
sleep 2
python3 -B "${INSTALL_DIR}/backend/singbox_sync.py" --once || warn "sync 触发失败，稍后管理员改动或手动 sync 会生效"

log "家宽网关部署完成。刷新订阅即可看到 日韩家宽-自动池 / 日本家宽-钉死×3 / 韩国家宽-钉死；"
log "状态见管理后台「日韩家宽网关」卡片，或 docker logs -f vpngate-gw"

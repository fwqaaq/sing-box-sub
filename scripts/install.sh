#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

DOMAIN=""
PUBLIC_IP=""
EMAIL=""
CF_PORT=""
REALITY_PORT="443"
ANYTLS_PORT="8444"
WS_PORT="18444"
LISTEN_PORT="18443"
HY2_PORTS="20000-40000"
REALITY_SNI="addons.mozilla.org"
PROFILE_NAME=""
ADMIN_PATH=""
ADMIN_PASSWORD=""
SERVICE_USER=""
INSTALL_DIR=""
NON_INTERACTIVE=0
SELF_SIGNED_CERT=0
SKIP_FIREWALL=0
NO_CF_REFRESH=0
DRY_RUN=0
WITH_VPNGATE=0

log()  { printf '\033[1;34m[info]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[warn]\033[0m %s\n' "$*" >&2; }
err()  { printf '\033[1;31m[error]\033[0m %s\n' "$*" >&2; }
die()  { err "$*"; exit 1; }

usage() {
  cat <<'EOF'
Usage: sudo ./install.sh [OPTIONS]

Options:
  --domain DOMAIN           Domain pointing to this server (required for fresh setup)
  --public-ip IP            Server public IPv4 (auto-detected if omitted)
  --email EMAIL             Email for Let's Encrypt Certbot registration
  --cf-port PORT            HTTPS subscription/Web/WS port behind Nginx (default: 8443)
  --reality-port PORT       VLESS-REALITY TCP & Hysteria2 UDP port (default: 443)
  --anytls-port PORT        AnyTLS TCP port (default: 8444)
  --hy2-ports RANGE         Hysteria2 UDP port-hopping range (default: 20000-40000)
  --reality-sni HOST        REALITY masquerade TLS SNI (default: addons.mozilla.org)
  --profile-name NAME       Client subscription profile title (default: Oracle-JP)
  --admin-path PATH         Web admin URL mount prefix (default: /admin)
  --admin-password PASS     Initial admin password (min 8 chars; random if omitted on first init)
  --service-user USER       System user running sing-box-sub (default: SUDO_USER/ubuntu)
  --install-dir DIR         Target directory (default: current repo if standard path, else /opt/sing-box-sub)
  --self-signed-cert        Generate self-signed SAN TLS certs instead of running Certbot
  --skip-firewall           Skip sysctl & iptables modifications (ideal for containers)
  --no-cf-refresh           Do not fetch Cloudflare preferred IPs immediately during install
  --with-vpngate            Also deploy the VPN Gate JP/KR home-broadband gateway (Docker)
  --without-vpngate         Skip the VPN Gate gateway (default)
  --non-interactive         Do not prompt; fail if required fields are missing
  --dry-run                 Validate arguments and preview rendered actions without writing system state
  -h, --help                Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --domain) DOMAIN="${2:-}"; shift 2 ;;
    --public-ip) PUBLIC_IP="${2:-}"; shift 2 ;;
    --email) EMAIL="${2:-}"; shift 2 ;;
    --cf-port) CF_PORT="${2:-}"; shift 2 ;;
    --reality-port) REALITY_PORT="${2:-}"; shift 2 ;;
    --anytls-port) ANYTLS_PORT="${2:-}"; shift 2 ;;
    --hy2-ports) HY2_PORTS="${2:-}"; shift 2 ;;
    --reality-sni) REALITY_SNI="${2:-}"; shift 2 ;;
    --profile-name) PROFILE_NAME="${2:-}"; shift 2 ;;
    --admin-path) ADMIN_PATH="${2:-}"; shift 2 ;;
    --admin-password) ADMIN_PASSWORD="${2:-}"; shift 2 ;;
    --service-user) SERVICE_USER="${2:-}"; SERVICE_USER_CLI="1"; shift 2 ;;
    --install-dir) INSTALL_DIR="${2:-}"; shift 2 ;;
    --self-signed-cert) SELF_SIGNED_CERT=1; shift ;;
    --skip-firewall) SKIP_FIREWALL=1; shift ;;
    --no-cf-refresh) NO_CF_REFRESH=1; shift ;;
    --with-vpngate) WITH_VPNGATE=1; shift ;;
    --without-vpngate) WITH_VPNGATE=0; shift ;;
    --non-interactive) NON_INTERACTIVE=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "Unknown option: $1 (see --help)" ;;
  esac
done

detect_default_install_dir() {
  if [[ -n "$INSTALL_DIR" ]]; then
    return
  fi
  if [[ "$REPO_ROOT" == /opt/sing-box-sub || "$REPO_ROOT" == /home/*/sing-box-sub ]]; then
    INSTALL_DIR="$REPO_ROOT"
  else
    INSTALL_DIR="/opt/sing-box-sub"
  fi
}

detect_default_service_user() {
  if [[ -n "$SERVICE_USER" ]]; then
    return
  fi
  if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]] && id "$SUDO_USER" >/dev/null 2>&1; then
    SERVICE_USER="$SUDO_USER"
  elif id ubuntu >/dev/null 2>&1; then
    SERVICE_USER="ubuntu"
  else
    SERVICE_USER="singbox-sub"
  fi
}

detect_public_ipv4() {
  local ip=""
  for url in "https://api.ipify.org" "https://ifconfig.me/ip" "https://1.1.1.1/cdn-cgi/trace"; do
    if command -v curl >/dev/null 2>&1; then
      if [[ "$url" == *"cdn-cgi/trace"* ]]; then
        ip=$(curl -4fsSL --max-time 4 "$url" 2>/dev/null | sed -n 's/^ip=//p' | head -n1 || true)
      else
        ip=$(curl -4fsSL --max-time 4 "$url" 2>/dev/null | tr -d '[:space:]' || true)
      fi
      if [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        echo "$ip"
        return 0
      fi
    fi
  done
  hostname -I 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ && $i !~ /^127\./ && $i !~ /^172\.(1[6-9]|2[0-9]|3[01])\./ && $i !~ /^10\./ && $i !~ /^192\.168\./){print $i; exit}}' || true
}

render_template() {
  local tmpl="$1"
  local dest="$2"
  shift 2
  python3 - "$tmpl" "$dest" "$@" <<'PY'
import sys
from pathlib import Path

tmpl_path = Path(sys.argv[1])
dest_path = Path(sys.argv[2])
text = tmpl_path.read_text(encoding="utf-8")
for pair in sys.argv[3:]:
    k, v = pair.split("=", 1)
    text = text.replace("{{" + k + "}}", v)
dest_path.parent.mkdir(parents=True, exist_ok=True)
dest_path.write_text(text, encoding="utf-8")
PY
}

detect_default_install_dir
detect_default_service_user

# Pre-populate defaults from existing meta.json if already installed
EXISTING_META="${INSTALL_DIR}/meta.json"
if [[ -f "$EXISTING_META" ]] && command -v python3 >/dev/null 2>&1; then
  log "检测到已有配置 ${EXISTING_META}，将优先继承已有站点与密钥参数"
  eval "$(python3 - "$EXISTING_META" <<'PY'
import json, shlex, sys
m = json.load(open(sys.argv[1], encoding="utf-8"))
for var, key in [
    ("META_DOMAIN", "domain"),
    ("META_IP", "public_ip"),
    ("META_CF_PORT", "cf_port"),
    ("META_PROFILE", "profile_name"),
    ("META_ADMIN_PATH", "admin_path"),
    ("META_SVC_USER", "service_user"),
]:
    v = m.get(key)
    if v is not None and v != "":
        print(f"{var}={shlex.quote(str(v))}")
PY
)"
  DOMAIN="${DOMAIN:-${META_DOMAIN:-}}"
  PUBLIC_IP="${PUBLIC_IP:-${META_IP:-}}"
  CF_PORT="${CF_PORT:-${META_CF_PORT:-8443}}"
  PROFILE_NAME="${PROFILE_NAME:-${META_PROFILE:-Oracle-JP}}"
  ADMIN_PATH="${ADMIN_PATH:-${META_ADMIN_PATH:-/admin}}"
  if [[ -z "${SERVICE_USER_CLI:-}" && -n "${META_SVC_USER:-}" ]]; then
    SERVICE_USER="$META_SVC_USER"
  fi
fi

CF_PORT="${CF_PORT:-8443}"
PROFILE_NAME="${PROFILE_NAME:-Oracle-JP}"
ADMIN_PATH="${ADMIN_PATH:-/admin}"
ADMIN_PATH="/${ADMIN_PATH#/}"
ADMIN_PATH="${ADMIN_PATH%/}"
[[ -n "$ADMIN_PATH" ]] || ADMIN_PATH="/admin"

if [[ -z "$PUBLIC_IP" ]]; then
  PUBLIC_IP="$(detect_public_ipv4)"
fi

if [[ "$NON_INTERACTIVE" -eq 0 ]]; then
  if [[ -t 0 ]]; then
    read -r -p "请输入绑定到本机的域名 (如 api.example.com) [${DOMAIN}]: " input_domain || true
    DOMAIN="${input_domain:-$DOMAIN}"
    read -r -p "服务器公网 IPv4 [${PUBLIC_IP}]: " input_ip || true
    PUBLIC_IP="${input_ip:-$PUBLIC_IP}"
    if [[ "$SELF_SIGNED_CERT" -eq 0 && ! -f "/etc/letsencrypt/live/${DOMAIN}/fullchain.pem" ]]; then
      read -r -p "Certbot 证书邮箱 (可留空跳过或无邮箱注册) [${EMAIL}]: " input_email || true
      EMAIL="${input_email:-$EMAIL}"
    fi
    read -r -p "HTTPS 订阅与 WebSocket 端口 [${CF_PORT}]: " input_port || true
    CF_PORT="${input_port:-$CF_PORT}"
    read -r -p "Web 管理后台路径 [${ADMIN_PATH}]: " input_ap || true
    ADMIN_PATH="${input_ap:-$ADMIN_PATH}"
    ADMIN_PATH="/${ADMIN_PATH#/}"; ADMIN_PATH="${ADMIN_PATH%/}"; [[ -n "$ADMIN_PATH" ]] || ADMIN_PATH="/admin"
  fi
fi

[[ -n "$DOMAIN" ]] || die "Domain is required (pass --domain example.com)"
[[ -n "$PUBLIC_IP" ]] || die "Public IPv4 could not be detected (pass --public-ip X.X.X.X)"

if [[ "$DRY_RUN" -eq 1 ]]; then
  tmp_preview=$(mktemp -d)
  trap 'rm -rf "$tmp_preview"' EXIT
  render_template "$REPO_ROOT/deploy/nginx/sub-https.conf.tmpl" "$tmp_preview/nginx.conf" \
    "DOMAIN=$DOMAIN" "CF_PORT=$CF_PORT" \
    "CERT_FULLCHAIN=/etc/letsencrypt/live/$DOMAIN/fullchain.pem" \
    "CERT_PRIVKEY=/etc/letsencrypt/live/$DOMAIN/privkey.pem" \
    "LISTEN_PORT=$LISTEN_PORT" "ADMIN_PATH=$ADMIN_PATH" "WS_PATH=/ws-preview" "WS_PORT=$WS_PORT"
  render_template "$REPO_ROOT/deploy/systemd/sing-box-sub.service.tmpl" "$tmp_preview/sub.service" \
    "INSTALL_DIR=$INSTALL_DIR" "SERVICE_USER=$SERVICE_USER"
  log "DRY_RUN_OK domain=$DOMAIN ip=$PUBLIC_IP cf_port=$CF_PORT install_dir=$INSTALL_DIR service_user=$SERVICE_USER with_vpngate=$WITH_VPNGATE"
  exit 0
fi

[[ "$EUID" -eq 0 ]] || die "Please run as root (use sudo ./install.sh)"
[[ -f /etc/os-release ]] || die "Unsupported OS (missing /etc/os-release)"
# shellcheck source=/dev/null
source /etc/os-release
case "${ID:-}" in
  ubuntu|debian) ;;
  *) die "Unsupported Linux distribution '${ID:-unknown}'; requires Ubuntu or Debian" ;;
esac
command -v systemctl >/dev/null 2>&1 || die "systemd is required"

install_packages() {
  log "安装系统依赖包与 SagerNet sing-box 官方源..."
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq curl gnupg ca-certificates python3 sqlite3 nginx certbot python3-certbot-nginx qrencode openssl

  if [[ "$SKIP_FIREWALL" -eq 0 ]]; then
    echo "iptables-persistent iptables-persistent/autosave_v4 boolean true" | debconf-set-selections || true
    echo "iptables-persistent iptables-persistent/autosave_v6 boolean true" | debconf-set-selections || true
    apt-get install -y -qq iptables iptables-persistent iproute2
  fi

  if ! command -v sing-box >/dev/null 2>&1; then
    mkdir -p /etc/apt/keyrings
    curl -fsSL https://sing-box.app/gpg.key -o /etc/apt/keyrings/sagernet.asc
    chmod a+r /etc/apt/keyrings/sagernet.asc
    cat >/etc/apt/sources.list.d/sagernet.sources <<'EOF'
Types: deb
URIs: https://deb.sagernet.org/
Suites: *
Components: *
Enabled: yes
Signed-By: /etc/apt/keyrings/sagernet.asc
EOF
    apt-get update -qq
    apt-get install -y -qq sing-box
  fi
}

ensure_service_user() {
  if ! id "$SERVICE_USER" >/dev/null 2>&1; then
    log "创建运行用户 ${SERVICE_USER}..."
    useradd -r -m -s /usr/sbin/nologin "$SERVICE_USER"
  fi
  if ! id sing-box >/dev/null 2>&1; then
    useradd -r -s /usr/sbin/nologin sing-box || true
  fi
}

insert_ipt_before_reject() {
  local bin="$1"
  shift
  local rule_args=("$@")
  if "$bin" -C INPUT "${rule_args[@]}" >/dev/null 2>&1; then
    return 0
  fi
  local reject_line
  reject_line=$("$bin" -L INPUT --line-numbers -n | awk '/REJECT|DROP/{print $1; exit}')
  if [[ -n "$reject_line" ]]; then
    "$bin" -I INPUT "$reject_line" "${rule_args[@]}"
  else
    "$bin" -A INPUT "${rule_args[@]}"
  fi
}

setup_kernel_and_firewall() {
  if [[ "$SKIP_FIREWALL" -eq 1 ]]; then
    log "已跳过防火墙与 sysctl 调整 (--skip-firewall)"
    return 0
  fi
  log "配置 BBR / UDP 缓冲区与幂等防火墙放行规则..."
  install -m 0644 "$REPO_ROOT/deploy/sysctl/99-singbox-network.conf" /etc/sysctl.d/99-singbox-network.conf
  sysctl --system >/dev/null 2>&1 || true

  local hy2_ipt="${HY2_PORTS//-/:}"
  for tcp_port in 80 "$REALITY_PORT" "$CF_PORT" "$ANYTLS_PORT"; do
    insert_ipt_before_reject iptables -p tcp -m tcp --dport "$tcp_port" -j ACCEPT
    insert_ipt_before_reject ip6tables -p tcp -m tcp --dport "$tcp_port" -j ACCEPT || true
  done
  insert_ipt_before_reject iptables -p udp -m udp --dport "$REALITY_PORT" -j ACCEPT
  insert_ipt_before_reject iptables -p udp -m udp --dport "$hy2_ipt" -j ACCEPT
  insert_ipt_before_reject ip6tables -p udp -m udp --dport "$REALITY_PORT" -j ACCEPT || true
  insert_ipt_before_reject ip6tables -p udp -m udp --dport "$hy2_ipt" -j ACCEPT || true

  if ! iptables -t nat -C PREROUTING -m addrtype --dst-type LOCAL -p udp -m udp --dport "$hy2_ipt" -j REDIRECT --to-ports "$REALITY_PORT" >/dev/null 2>&1; then
    iptables -t nat -A PREROUTING -m addrtype --dst-type LOCAL -p udp -m udp --dport "$hy2_ipt" -j REDIRECT --to-ports "$REALITY_PORT"
  fi
  if ! ip6tables -t nat -C PREROUTING -m addrtype --dst-type LOCAL -p udp -m udp --dport "$hy2_ipt" -j REDIRECT --to-ports "$REALITY_PORT" >/dev/null 2>&1; then
    ip6tables -t nat -A PREROUTING -m addrtype --dst-type LOCAL -p udp -m udp --dport "$hy2_ipt" -j REDIRECT --to-ports "$REALITY_PORT" || true
  fi

  if command -v netfilter-persistent >/dev/null 2>&1; then
    netfilter-persistent save >/dev/null 2>&1 || true
  fi
}

setup_tls_certs() {
  local le_dir="/etc/letsencrypt/live/${DOMAIN}"
  CERT_FULLCHAIN="${le_dir}/fullchain.pem"
  CERT_PRIVKEY="${le_dir}/privkey.pem"

  if [[ -f "$CERT_FULLCHAIN" && -f "$CERT_PRIVKEY" ]]; then
    log "检测到现有 TLS 证书 (${le_dir})，直接复用"
  elif [[ "$SELF_SIGNED_CERT" -eq 1 ]]; then
    log "生成自签 SAN TLS 证书用于本地/离线模式 (${DOMAIN})..."
    mkdir -p "$le_dir"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
      -nodes -keyout "$CERT_PRIVKEY" -out "$CERT_FULLCHAIN" \
      -days 365 -subj "/CN=${DOMAIN}" \
      -addext "subjectAltName=DNS:${DOMAIN},IP:${PUBLIC_IP}" >/dev/null 2>&1
  else
    log "通过 Certbot (webroot) 申请 Let's Encrypt 证书..."
    mkdir -p /var/www/certbot
    if ! grep -rqE "server_name\b.*\b${DOMAIN}\b" /etc/nginx/sites-enabled/ 2>/dev/null; then
      render_template "$REPO_ROOT/deploy/nginx/acme-http.conf.tmpl" "/etc/nginx/sites-available/acme.${DOMAIN}" "DOMAIN=$DOMAIN"
      ln -sf "/etc/nginx/sites-available/acme.${DOMAIN}" "/etc/nginx/sites-enabled/acme.${DOMAIN}"
    fi
    nginx -t
    systemctl enable --now nginx
    systemctl reload nginx || systemctl restart nginx
    local email_args=("--register-unsafely-without-email")
    if [[ -n "$EMAIL" ]]; then
      email_args=("--email" "$EMAIL")
    fi
    certbot certonly --webroot -w /var/www/certbot -d "$DOMAIN" --non-interactive --agree-tos "${email_args[@]}"
  fi

  mkdir -p /etc/sing-box/certs
  cp "$CERT_FULLCHAIN" /etc/sing-box/certs/fullchain.pem
  cp "$CERT_PRIVKEY" /etc/sing-box/certs/privkey.pem
  chown -R sing-box:sing-box /etc/sing-box/certs
  chmod 700 /etc/sing-box/certs
  chmod 600 /etc/sing-box/certs/fullchain.pem /etc/sing-box/certs/privkey.pem

  mkdir -p /etc/letsencrypt/renewal-hooks/deploy
  render_template "$REPO_ROOT/deploy/certbot/sing-box-deploy.sh.tmpl" \
    /etc/letsencrypt/renewal-hooks/deploy/sing-box-deploy.sh "DOMAIN=$DOMAIN"
  chmod 0755 /etc/letsencrypt/renewal-hooks/deploy/sing-box-deploy.sh
}

sync_app_tree() {
  if [[ "$REPO_ROOT" != "$INSTALL_DIR" ]]; then
    log "同步程序代码至 ${INSTALL_DIR}..."
    mkdir -p "$INSTALL_DIR"
    python3 - "$REPO_ROOT" "$INSTALL_DIR" <<'PY'
import shutil, sys
from pathlib import Path

src = Path(sys.argv[1])
dst = Path(sys.argv[2])
for rel in ("README.md", ".gitignore", "meta.example.json", "install.sh"):
    s = src / rel
    if s.exists():
        shutil.copy2(s, dst / rel)
for dname in ("backend", "frontend", "deploy", "scripts", "tests", "gateway", "docs"):
    sdir = src / dname
    ddir = dst / dname
    if ddir.exists():
        shutil.rmtree(ddir)
    if sdir.exists():
        shutil.copytree(sdir, ddir, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
PY
  fi
  chmod 0755 "$INSTALL_DIR/install.sh" "$INSTALL_DIR/scripts/"*.sh \
    "$INSTALL_DIR/backend/server.py" "$INSTALL_DIR/backend/singbox_sync.py" \
    "$INSTALL_DIR/backend/subctl.py" "$INSTALL_DIR/backend/update_cf_ips.py"
  ln -sf "$INSTALL_DIR/backend/subctl.py" /usr/local/bin/subctl
  mkdir -p "$INSTALL_DIR/data/backups"
  chown -R "${SERVICE_USER}:${SERVICE_USER}" "$INSTALL_DIR"
  chmod 0750 "$INSTALL_DIR/data"
}

bootstrap_singbox_and_db() {
  local sb_cfg="/etc/sing-box/config.json"
  local meta_file="${INSTALL_DIR}/meta.json"
  local base_file="${INSTALL_DIR}/data/singbox.base.json"
  local ws_info_py

  # Detect whether server already has a working custom config (vless-ws-in present)
  local has_existing_multi_inbounds=0
  if [[ -f "$sb_cfg" ]] && python3 -c "import json,sys; d=json.load(open('$sb_cfg')); sys.exit(0 if any(i.get('tag')=='vless-ws-in' for i in d.get('inbounds',[])) else 1)" 2>/dev/null; then
    has_existing_multi_inbounds=1
  fi

  if [[ "$has_existing_multi_inbounds" -eq 1 && -f "$meta_file" ]]; then
    log "保留当前已有 /etc/sing-box/config.json 与 meta.json（幂等升级）"
    cp -a "$sb_cfg" "/etc/sing-box/config.json.pre-install.bak"
    cp -a "$meta_file" "${INSTALL_DIR}/data/backups/meta.json.pre-install.bak"
    python3 - "$meta_file" "$INSTALL_DIR" "$ADMIN_PATH" "$SERVICE_USER" "$CF_PORT" "$PROFILE_NAME" <<'PY'
import json, sys
from pathlib import Path
mpath = Path(sys.argv[1])
inst = Path(sys.argv[2])
m = json.loads(mpath.read_text(encoding="utf-8"))
m["data_dir"] = str(inst / "data")
m["db_path"] = str(inst / "data" / "sub.db")
m["singbox_base_path"] = str(inst / "data" / "singbox.base.json")
m["frontend_dir"] = str(inst / "frontend")
m["admin_path"] = sys.argv[3]
m["service_user"] = sys.argv[4]
m["cf_port"] = int(sys.argv[5])
m["profile_name"] = sys.argv[6]
mpath.write_text(json.dumps(m, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
PY
  else
    log "全新初始化 sing-box 密钥、四协议基础模板与 meta.json..."
    if [[ -f "$sb_cfg" ]]; then
      cp -a "$sb_cfg" "/etc/sing-box/config.json.stock.bak"
      rm -f "$sb_cfg"
    fi
    local kp priv_key pub_key short_id ws_path obfs_pw owner_token
    kp=$(/usr/bin/sing-box generate reality-keypair)
    priv_key=$(printf '%s\n' "$kp" | awk '/^PrivateKey:/{print $2}')
    pub_key=$(printf '%s\n' "$kp" | awk '/^PublicKey:/{print $2}')
    short_id=$(openssl rand -hex 4)
    ws_path="/ws-$(openssl rand -hex 8)"
    obfs_pw=$(python3 -c 'import secrets; print(secrets.token_urlsafe(18))')
    owner_token=$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')

    render_template "$REPO_ROOT/deploy/singbox/base.json.tmpl" "$base_file" \
      "REALITY_PORT=$REALITY_PORT" "REALITY_SNI=$REALITY_SNI" "REALITY_PRIVATE_KEY=$priv_key" \
      "REALITY_SHORT_ID=$short_id" "HY2_OBFS_PASSWORD=$obfs_pw" "DOMAIN=$DOMAIN" \
      "ANYTLS_PORT=$ANYTLS_PORT" "WS_PORT=$WS_PORT" "WS_PATH=$ws_path"

    python3 - "$meta_file" <<PY
import json
from pathlib import Path
meta = {
    "domain": "$DOMAIN",
    "public_ip": "$PUBLIC_IP",
    "reality_public_key": "$pub_key",
    "hy2_ports": "$HY2_PORTS",
    "hy2_hop_interval": "30s",
    "sub_token": "$owner_token",
    "profile_name": "$PROFILE_NAME",
    "singbox_config_path": "/etc/sing-box/config.json",
    "singbox_base_path": "${INSTALL_DIR}/data/singbox.base.json",
    "data_dir": "${INSTALL_DIR}/data",
    "db_path": "${INSTALL_DIR}/data/sub.db",
    "frontend_dir": "${INSTALL_DIR}/frontend",
    "listen_host": "127.0.0.1",
    "listen_port": $LISTEN_PORT,
    "cf_domain": "$DOMAIN",
    "cf_port": $CF_PORT,
    "default_cf_isp": "ct",
    "cf_ips_limit": 3,
    "clash_api_listen": "127.0.0.1:9090",
    "clash_api_url": "http://127.0.0.1:9090",
    "admin_path": "$ADMIN_PATH",
    "service_user": "$SERVICE_USER",
    "reality_flow": "xtls-rprx-vision",
}
Path("$meta_file").write_text(json.dumps(meta, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
PY
    chmod 0600 "$meta_file"
  fi

  local init_args=("--meta" "$meta_file" "init" "--direct" "--no-reload")
  if [[ -n "$ADMIN_PASSWORD" ]]; then
    init_args+=("--password" "$ADMIN_PASSWORD")
  fi
  INIT_JSON=$(/usr/local/bin/subctl "${init_args[@]}")

  if [[ ! -f "${INSTALL_DIR}/data/cf_ips_cache.json" ]]; then
    if [[ -f "${INSTALL_DIR}/cf_ips_cache.json" && ! -L "${INSTALL_DIR}/cf_ips_cache.json" ]]; then
      mv "${INSTALL_DIR}/cf_ips_cache.json" "${INSTALL_DIR}/data/cf_ips_cache.json"
    else
      printf '{"updated_at": null, "source": "init", "port": %s, "lines": {"CT": [], "CU": [], "CM": []}}\n' "$CF_PORT" > "${INSTALL_DIR}/data/cf_ips_cache.json"
    fi
    chmod 0644 "${INSTALL_DIR}/data/cf_ips_cache.json"
  fi
  ln -sf "${INSTALL_DIR}/data/cf_ips_cache.json" "${INSTALL_DIR}/cf_ips_cache.json"

  chown -R "${SERVICE_USER}:${SERVICE_USER}" "${INSTALL_DIR}/data" "${INSTALL_DIR}/meta.json"
  chown -h "${SERVICE_USER}:${SERVICE_USER}" "${INSTALL_DIR}/cf_ips_cache.json"
  chmod 0600 "${INSTALL_DIR}/meta.json"

  # Read actual WS_PATH & WS_PORT from active singbox.base.json so Nginx matches 100%
  ws_info_py=$(python3 - "$base_file" <<'PY'
import json, sys
cfg = json.load(open(sys.argv[1], encoding="utf-8"))
for ib in cfg.get("inbounds", []):
    if ib.get("type") == "vless" and ib.get("transport", {}).get("type") == "ws":
        print(ib["transport"]["path"])
        print(ib.get("listen_port", 18444))
        break
PY
)
  ACTIVE_WS_PATH=$(printf '%s\n' "$ws_info_py" | sed -n '1p')
  ACTIVE_WS_PORT=$(printf '%s\n' "$ws_info_py" | sed -n '2p')
  [[ -n "$ACTIVE_WS_PATH" ]] || die "Failed resolving vless-ws path from $base_file"
}

setup_nginx_and_systemd() {
  log "配置 Nginx HTTPS 站点与 systemd 守护进程..."
  install -m 0644 "$REPO_ROOT/deploy/nginx/sing-box-sub-ratelimit.conf" /etc/nginx/conf.d/sing-box-sub-ratelimit.conf

  # Preserve default backup if replacing
  local nginx_site="/etc/nginx/sites-available/sub.${DOMAIN}"
  [[ -f "$nginx_site" && ! -f "${nginx_site}.pre-install.bak" ]] && cp -a "$nginx_site" "${nginx_site}.pre-install.bak"
  render_template "$REPO_ROOT/deploy/nginx/sub-https.conf.tmpl" "$nginx_site" \
    "DOMAIN=$DOMAIN" "CF_PORT=$CF_PORT" \
    "CERT_FULLCHAIN=$CERT_FULLCHAIN" "CERT_PRIVKEY=$CERT_PRIVKEY" \
    "LISTEN_PORT=$LISTEN_PORT" "ADMIN_PATH=$ADMIN_PATH" \
    "WS_PATH=$ACTIVE_WS_PATH" "WS_PORT=$ACTIVE_WS_PORT"
  ln -sf "$nginx_site" "/etc/nginx/sites-enabled/sub.${DOMAIN}"

  nginx -t
  systemctl enable --now nginx
  systemctl reload nginx

  render_template "$REPO_ROOT/deploy/systemd/sing-box-sync.service.tmpl" /etc/systemd/system/sing-box-sync.service \
    "INSTALL_DIR=$INSTALL_DIR" "SERVICE_USER=$SERVICE_USER"
  render_template "$REPO_ROOT/deploy/systemd/sing-box-sub.service.tmpl" /etc/systemd/system/sing-box-sub.service \
    "INSTALL_DIR=$INSTALL_DIR" "SERVICE_USER=$SERVICE_USER"
  render_template "$REPO_ROOT/deploy/systemd/sing-box-sub-cf.service.tmpl" /etc/systemd/system/sing-box-sub-cf.service \
    "INSTALL_DIR=$INSTALL_DIR" "SERVICE_USER=$SERVICE_USER"
  install -m 0644 "$REPO_ROOT/deploy/systemd/sing-box-sub-cf.timer" /etc/systemd/system/sing-box-sub-cf.timer

  systemctl daemon-reload
  systemctl enable --now sing-box
  if systemctl is-active --quiet sing-box; then
    systemctl reload sing-box || systemctl restart sing-box
  else
    systemctl start sing-box
  fi
  systemctl enable --now sing-box-sync.service
  systemctl restart sing-box-sync.service
  systemctl enable --now sing-box-sub.service
  systemctl restart sing-box-sub.service
  systemctl enable --now sing-box-sub-cf.timer

  if [[ "$NO_CF_REFRESH" -eq 0 ]]; then
    log "尝试初始化刷新 Cloudflare 优选 IP 缓存..."
    systemctl start sing-box-sub-cf.service || warn "首次优选 IP 刷新失败，将在后台定时器自动重试"
  fi
}

install_packages
ensure_service_user
setup_kernel_and_firewall
setup_tls_certs
sync_app_tree
bootstrap_singbox_and_db
setup_nginx_and_systemd

if [[ "$WITH_VPNGATE" -eq 1 ]]; then
  log "部署 VPN Gate 日韩家宽网关 (--with-vpngate)..."
  bash "${INSTALL_DIR}/scripts/install-vpngate.sh" \
    --install-dir "$INSTALL_DIR" --public-ip "$PUBLIC_IP" --service-user "$SERVICE_USER"
fi

log "检查所有服务状态..."
systemctl is-active --quiet sing-box sing-box-sync sing-box-sub sing-box-sub-cf.timer nginx || die "One or more services failed to start"

printf '\n==================== 部署完成 ====================\n'
python3 - "$INIT_JSON" "${ADMIN_PASSWORD:+1}" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
pw_given = bool(sys.argv[2])
print(f"Web 管理后台 : {d.get('admin_url')}")
if d.get("initial_admin_password"):
    print(f"初始管理密码 : {d['initial_admin_password']}  (请登录后及时修改)")
elif pw_given:
    print("管理密码     : 已更新为你指定的密码")
else:
    print("管理密码     : 已保留原有密码")
print(f"本人订阅链接 : {d.get('owner_sub_url')}")
PY
printf '常用命令     : subctl user list | subctl user add <昵称> | subctl passwd\n'
printf '==================================================\n'

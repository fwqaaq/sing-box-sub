#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE_TAG="singbox-sub-e2e:ubuntu22"
CONTAINER_NAME="singbox-sub-e2e-$$"
ADMIN_PW="DockerTestPass123!"
DOMAIN="test.example.local"

cleanup() {
  docker rm -f "$CONTAINER_NAME" >/dev/null 2>&1 || true
}
trap cleanup EXIT

[[ "$EUID" -eq 0 || -w /var/run/docker.sock ]] || { echo "Need root or docker socket access" >&2; exit 1; }

echo "[1/5] Building clean Ubuntu 22.04 + systemd test image..."
docker build -q -t "$IMAGE_TAG" -f "$ROOT_DIR/tests/docker/Dockerfile.ubuntu22" "$ROOT_DIR/tests/docker" >/dev/null

echo "[2/5] Starting isolated systemd container (no host ports exposed)..."
docker run -d --name "$CONTAINER_NAME" \
  --privileged \
  --cgroupns=host \
  -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
  --tmpfs /run --tmpfs /run/lock \
  "$IMAGE_TAG" >/dev/null

# Wait until systemd finishes booting multi-user target
for _ in $(seq 1 30); do
  if docker exec "$CONTAINER_NAME" systemctl is-system-running 2>/dev/null | grep -qE "running|degraded"; then
    break
  fi
  sleep 1
done

echo "[3/5] Copying clean repo snapshot and running fresh one-click install.sh..."
tar -C "$ROOT_DIR" \
  --exclude="./data" --exclude="./meta.json" --exclude="./cf_ips_cache.json" \
  --exclude="./__pycache__" --exclude="*/__pycache__" --exclude="./.git" \
  -cf - . | docker exec -i "$CONTAINER_NAME" bash -c "mkdir -p /opt/sing-box-sub && tar -C /opt/sing-box-sub -xf -"

docker exec "$CONTAINER_NAME" bash -c "
  set -euo pipefail
  cd /opt/sing-box-sub
  ./install.sh --non-interactive \
    --domain '$DOMAIN' \
    --public-ip 127.0.0.1 \
    --service-user ubuntu \
    --admin-password '$ADMIN_PW' \
    --self-signed-cert \
    --skip-firewall \
    --no-cf-refresh \
    --install-dir /opt/sing-box-sub
"

echo "[4/5] Verifying live services, CLI, Web UI/API, and instant disable inside container..."
docker exec "$CONTAINER_NAME" python3 - <<PY
import json, http.cookiejar, subprocess, urllib.error, urllib.request, ssl

# 1. Check all 5 systemd units
for unit in ("sing-box", "sing-box-sync", "sing-box-sub", "sing-box-sub-cf.timer", "nginx"):
    st = subprocess.check_output(["systemctl", "is-active", unit], text=True).strip()
    assert st == "active", f"{unit} is {st}"

# 2. Check subctl user list as ubuntu (tests Unix socket sync & SQLite perms)
ow_list = json.loads(subprocess.check_output(["su", "-s", "/bin/bash", "ubuntu", "-c", "subctl user list --json"], text=True))
assert len(ow_list) == 1 and ow_list[0]["role"] == "owner"
owner_token = ow_list[0]["sub_token"]

# 3. Create friend as unprivileged ubuntu
added = json.loads(subprocess.check_output(
    ["su", "-s", "/bin/bash", "ubuntu", "-c", "subctl user add friend1 --days 14 --gb 20 --protocols vless-ws,hy2 --no-qr --json"],
    text=True,
))
friend = added["user"]
ftoken = friend["sub_token"]
assert added["sync"]["ok"] and added["sync"]["changed"]

ctx = ssl._create_unverified_context()
https_handler = urllib.request.HTTPSHandler(context=ctx)
cj = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(https_handler, urllib.request.HTTPCookieProcessor(cj))

# 4. Verify HTTPS endpoints through Nginx :8443
for path, code in [("/", 404), ("/sub/WRONG", 404), ("/admin/api/overview", 401)]:
    try:
        opener.open(f"https://127.0.0.1:8443{path}", timeout=5)
        raise AssertionError(f"Expected {code} on {path}")
    except urllib.error.HTTPError as e:
        assert e.code == code, f"{path}: {e.code} != {code}"

with opener.open("https://127.0.0.1:8443/admin/", timeout=5) as r:
    assert r.status == 200 and b"/admin/assets/app.js" in r.read()
for asset in ("styles.css", "app.js"):
    with opener.open(f"https://127.0.0.1:8443/admin/assets/{asset}", timeout=5) as r:
        assert r.status == 200

with opener.open(
    urllib.request.Request(f"https://127.0.0.1:8443/sub/{ftoken}", headers={"User-Agent": "SFI/1.14.0"}),
    timeout=5,
) as r:
    assert "Subscription-Userinfo" in r.headers
    f_cfg = json.loads(r.read().decode())
    tags = {ob["tag"] for ob in f_cfg["outbounds"]}
    assert "hy2-out" in tags and "vless-cf-domain" in tags
    assert "vless-reality-out" not in tags and "anytls-out" not in tags

# 5. Web login -> disable friend -> verify 404
with opener.open(
    urllib.request.Request(
        "https://127.0.0.1:8443/admin/api/login",
        data=json.dumps({"password": "$ADMIN_PW"}).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    ),
    timeout=5,
) as r:
    csrf = json.loads(r.read().decode())["csrf_token"]

with opener.open(
    urllib.request.Request(
        f"https://127.0.0.1:8443/admin/api/users/{friend['id']}/disable",
        data=b"{}",
        headers={"Content-Type": "application/json", "X-CSRF-Token": csrf},
        method="POST",
    ),
    timeout=5,
) as r:
    assert json.loads(r.read().decode())["user"]["status"] == "disabled"

try:
    opener.open(f"https://127.0.0.1:8443/sub/{ftoken}", timeout=5)
    raise AssertionError("Disabled friend must 404")
except urllib.error.HTTPError as e:
    assert e.code == 404

# Record pre-rerun markers
meta_before = json.load(open("/opt/sing-box-sub/meta.json"))
open("/tmp/before_owner_token", "w").write(owner_token + "|" + meta_before["reality_public_key"])
print("DOCKER_FRESH_INSTALL_CHECKS_OK")
PY

echo "[5/5] Testing second idempotent run of install.sh (preserving DB & keys)..."
docker exec "$CONTAINER_NAME" bash -c "
  set -euo pipefail
  cd /opt/sing-box-sub
  ./install.sh --non-interactive \
    --domain '$DOMAIN' \
    --public-ip 127.0.0.1 \
    --service-user ubuntu \
    --self-signed-cert \
    --skip-firewall \
    --no-cf-refresh \
    --install-dir /opt/sing-box-sub
"

docker exec "$CONTAINER_NAME" python3 - <<'PY'
import json, subprocess

before_token, before_pbk = open("/tmp/before_owner_token").read().strip().split("|")
meta_after = json.load(open("/opt/sing-box-sub/meta.json"))
assert meta_after["sub_token"] == before_token, "sub_token changed on rerun!"
assert meta_after["reality_public_key"] == before_pbk, "reality_public_key changed on rerun!"

users = json.loads(subprocess.check_output(["subctl", "user", "list", "--json"], text=True))
assert len(users) == 2, f"Expected 2 preserved users, got {len(users)}"
assert any(u["display_name"] == "friend1" and u["status"] == "disabled" for u in users)
print("DOCKER_IDEMPOTENT_RERUN_CHECKS_OK")
PY

echo "DOCKER_E2E_INSTALL_VERIFICATION_ALL_PASSED"

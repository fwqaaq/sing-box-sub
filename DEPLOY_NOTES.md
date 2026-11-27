# 部署与运维记录（Oracle Cloud ARM64 + sing-box + Cloudflare CDN + 多用户管控）

> 本文档记录本台服务器多用户代理架构、目录分布、权限隔离设计及日常运维排查命令。所有密钥、UUID、密码哈希和统计数据统一保存在被 `.gitignore` 忽略的 `meta.json`、`data/sub.db` 与 `/etc/sing-box/config.json` 中。

---

## 1. 工程与运行时布局

- **代码目录**：`/home/ubuntu/sing-box-sub/`
  - `backend/`：核心服务代码（`db.py`、`render.py`、`singbox_sync.py`、`telemetry.py`、`admin_api.py`、`server.py`、`subctl.py`、`update_cf_ips.py`）
  - `frontend/`：Web 管理端静态资源（`index.html`、`styles.css`、`app.js`）
  - `deploy/`：可复用参数化模板（`systemd`、`nginx`、`sysctl`、`certbot`、`singbox`）
  - `scripts/`：全栈一键安装/升级（`install.sh`）、卸载（`uninstall.sh`）、双层测试（`test-all.sh`、`test-install-docker.sh`）
  - `data/`：`sub.db`（SQLite WAL）、`singbox.base.json`（无用户凭据模板）、`backups/`（迁移前备份）
- **Systemd 守护进程**：
  - `sing-box.service`（`/usr/bin/sing-box -D /var/lib/sing-box -C /etc/sing-box run`，以 `sing-box` 用户运行；`sing-box-sync` 会在 `auth_user` 路由前注入 `MetaCubeX/meta-rules-dat` `sing` 分支的 `geoip-private` 与可选 `geosite-category-ads-all` `reject` 规则集，`download_detour: "direct"`，由 `meta.json` `"server_adblock"` 控制）
  - 订阅客户端配置同步升级为 `MetaCubeX/meta-rules-dat`（`sing` 分支 `.srs` / `meta` 分支 `.mrs`），支持 `ai`/`AI` 策略组、`?adblock=0`、`?ruleset_cdn=jsdelivr` 与 DNS 防泄露规则
  - `sing-box-sync.service`（`User=root`，监听 `/run/sing-box-sync/sync.sock` `0660 root:ubuntu`，负责执行 `sing-box check` 并原子替换 `/etc/sing-box/config.json`）
  - `sing-box-sub.service`（`User=ubuntu`，`NoNewPrivileges=true`，提供 `/sub/`、`/admin/`、`telemetry.py` 采集与超限踢断）
  - `sing-box-sub-cf.timer` / `.service`（每 30 分钟校验刷新 `cf_ips_cache.json`）
- **Nginx 站点（保留原业务）**：
  - `/etc/nginx/sites-available/api.fwqaaq.com`：80 端口 ACME + 原业务 `127.0.0.1:8788`
  - `/etc/nginx/sites-available/sub.api.fwqaaq.com`：8443 HTTPS 路由 `/sub/`、`/admin/`（含 `/admin/api/login` 限流）、`/ws-592e571cc1aa8174`，其余路径 `404`
- **持久化备份**：`/etc/sing-box/config.json.pre-multiuser.bak`、`.pre-install.bak` 及 `/home/ubuntu/sing-box-sub/data/backups/`

---

## 2. 常用运维与排查命令

```bash
# 查看所有成员流量、活跃时长、最近上线与剩余有效期
subctl user list

# 查看实时活跃连接归属
subctl conns

# 一键停用与启用朋友账号
subctl user disable <名称或ID>
subctl user enable <名称或ID> --days 30

# 检查所有关联服务状态
sudo systemctl status sing-box sing-box-sync sing-box-sub sing-box-sub-cf.timer nginx --no-pager

# 手动刷新一次 Cloudflare 优选 IP 缓存
sudo systemctl start sing-box-sub-cf.service && cat /home/ubuntu/sing-box-sub/cf_ips_cache.json

# 查看服务日志与校验代理核心配置
sudo sing-box check -c /etc/sing-box/config.json
sudo journalctl -u sing-box-sub -n 30 --no-pager
sudo journalctl -u sing-box-sync -n 30 --no-pager

# 运行本地单元测试 / 容器化全新安装回归
./scripts/test-all.sh
sudo ./scripts/test-install-docker.sh
```

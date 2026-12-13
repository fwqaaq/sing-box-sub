<div align="center">

<p>
  <img src="docs/assets/banner.svg" alt="sing-box-sub Banner" width="100%" />
</p>

# 🛡️ sing-box-sub

**面向个人与小团队自建 VPS 的四协议融合代理订阅与多用户精细化管控系统**

<p>
  <img src="https://img.shields.io/badge/Core-sing--box%201.11%20%7C%201.14+-0ea5e9?style=flat-square&logo=lightning&logoColor=white" alt="sing-box" />
  <img src="https://img.shields.io/badge/Backend-Python%203.10%2B%20Stdlib-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python Stdlib" />
  <img src="https://img.shields.io/badge/Database-SQLite%20WAL-003B57?style=flat-square&logo=sqlite&logoColor=white" alt="SQLite WAL" />
  <img src="https://img.shields.io/badge/Proxy-Nginx%20HTTPS-009639?style=flat-square&logo=nginx&logoColor=white" alt="Nginx" />
  <img src="https://img.shields.io/badge/Rules-MetaCubeX%20meta--rules--dat-6366f1?style=flat-square&logo=cloudflare&logoColor=white" alt="MetaCubeX Rules" />
  <img src="https://img.shields.io/badge/OS-Ubuntu%2020.04%2B%20%7C%20Debian%2011%2B-E95420?style=flat-square&logo=ubuntu&logoColor=white" alt="Ubuntu / Debian" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-22c55e?style=flat-square" alt="MIT License" /></a>
</p>

<p>
  <a href="#features">✨ 核心特性</a> ·
  <a href="#protocols">📡 协议与客户端</a> ·
  <a href="#cloudflare">☁️ Cloudflare 接入</a> ·
  <a href="#console">🖥️ 控制台预览</a> ·
  <a href="#architecture">🧭 系统架构</a> ·
  <a href="#deploy">🚀 一键部署</a> ·
  <a href="#management">🎛️ 运维与参数</a> ·
  <a href="#routing">⚖️ 分流规则</a> ·
  <a href="#testing">🧪 自动验收</a>
</p>

</div>

---

> [!TIP]
> **为什么再造一个轮子？**
> 相比重型面板，`sing-box-sub` **后端零第三方 Python/Node 构建依赖**（纯 Python 3 标准库 + SQLite `WAL` + 原生静态前端），开箱融合 **VLESS+WS(CDN) / AnyTLS / Hysteria2 / VLESS+REALITY** 四协议，并通过 `clash_api` 实现**按人隔离计量、停用秒断连接**与自动优选 Cloudflare IP。

> [!NOTE]
> 在已有 80 端口 Web 业务和既有 `sing-box` 实例的服务器上执行一键安装脚本时，程序会自动继承现有 `meta.json`、用户数据、密钥及 Nginx 80 站点，不会覆盖已有业务。

---

<a id="features"></a>

## ✨ 核心特性

- **🧬 四协议融合 + Cloudflare 动态优选**：同一份订阅即可按场景协同工作——日常优先 **VLESS+WS(CDN)** 与每 30 分钟实测 TLS 握手更新的优选 IP 池（`cf-auto`），搭配 **AnyTLS**、**Hysteria2（端口跳跃）** 与 **VLESS+Vision+REALITY**，抗干扰与速度兼得。
- **👥 多用户精准隔离与防并发虚高计量**：本人与每位朋友拥有独立的订阅 Token、UUID 与协议密码；依托 `auth_user -> direct-<slug>` 出站隔离与 `clash_api`（`1s` 轮询 `/connections` + `WS /logs`），精准统计累计流量、今日/近 7 天用量、首次连接时间、最近上线时间与**墙钟实际活跃时长**。
- **⚡ 协议分权、按使用计时与停用秒断**：按成员配置协议白名单（如限制朋友仅使用 `vless-ws,hy2`）、流量配额与有效期（支持“首次实际连上节点才开始倒计时”）；手动停用或超限时立即 `DELETE /connections/{id}` 秒断长连接、订阅返回 `404`，并原子移除核心凭据。
- **🎯 全客户端自适应 + `MetaCubeX` 现代分流**：根据 `User-Agent` 或 `?target=` 自动下发 **sing-box 1.11.4 / 1.12+ JSON**（内置 `cf-auto` 与 `ai` 组）、**Mihomo / Clash YAML**（`.mrs` 规则与 `AI` 组）或 **Shadowrocket / v2rayN Base64 URI**，并附带 `Subscription-Userinfo` 流量/到期响应头。
- **🔐 零依赖安全 Web 控制台 + `subctl` CLI**：原生深色响应式管理界面，内置 `scrypt` 密码哈希、`HttpOnly; SameSite=Strict` Cookie、`X-CSRF-Token`、IP 连续失败锁定 + Nginx 登录限流与离线 `qrencode` SVG 二维码。

---

<a id="protocols"></a>

## 📡 四协议融合与客户端支持矩阵

### 内置节点协议分工

| 协议组合 | 传输与端口 | 核心机制 | 分权标识 | 适用场景 |
| :--- | :--- | :--- | :--- | :--- |
| **VLESS + WS + TLS** | TCP `:8443`（经 Cloudflare CDN） | 每 30 分钟校验官方 CIDR 并实测 WS `101` 握手优选 | `vless-ws` | 晚高峰抗直连丢包、日常主力、`cf-auto` 自动择优 |
| **AnyTLS** | TCP `:8444`（直连 VPS） | TLS 填充与预热空闲连接池复用（`sing-box 1.12+`） | `anytls` | 直连低延迟大并发网页浏览、兼容客户端自动隐藏（`?no_anytls=1`） |
| **Hysteria2** | UDP `:443` + `:20000-40000` 端口跳跃 | `salamander` 混淆 + 高丢包高带宽拥塞控制 | `hy2` | 跨国大文件、4K 视频、高丢包弱网（支持 `?no_mport=1` 关闭跳跃） |
| **VLESS + Vision + REALITY** | TCP `:443`（直连 VPS） | TLS 指纹伪装 + 无自有证书特征抗主动探测 | `vless-reality` | 极端网络环境下高隐蔽直连保底 |

### 客户端下发与分流特性支持

| 客户端 / 格式 | 触发方式（自动 UA / `?target=`） | 规则集格式 (`MetaCubeX`) | 专属策略组 | DNS 防泄露与去广告 | 流量/到期头 |
| :--- | :--- | :--- | :--- | :--- | :---: |
| **sing-box 1.12+ / 1.14+** | `SFI 1.13+` / `?target=singbox` | `sing` 分支 `.srs`（11 个） | `proxy` · `cf-auto` · `ai` | `default_domain_resolver` + DoH + DNS `reject` | ✅ |
| **sing-box 1.11.x（兼容）** | `SFI (sing-box 1.11.x)` | `sing` 分支 `.srs`（自动隐藏 AnyTLS） | `proxy` · `cf-auto` · `ai` | `outbound: any` + DoH + DNS `reject` | ✅ |
| **Mihomo / Clash Verge Rev** | `Clash` / `Mihomo` / `?target=clash` | `meta` 分支 `.mrs` `rule-providers` | `PROXY` · `AUTO` · `AI` | `respect-rules` + `nameserver-policy` + `REJECT` | ✅ |
| **Shadowrocket / v2rayN** | `Shadowrocket` / `?target=base64` | 客户端内置规则 | 全节点动态 CT/CU/CM 排序 | 节点 URI 自动注入 `Subscription-Userinfo` | ✅ |

---

<a id="console"></a>

## 🖥️ 控制台预览与 CLI 工具

<div align="center">
  <img src="docs/assets/admin-preview.svg" alt="sing-box-sub Web Admin Dashboard Preview" width="100%" />
  <br />
  <sub>Web 管理后台界面示意（已完成脱敏处理）：支持手机与桌面自适应查看流量占比、实时速率、活跃时长、协议权限与一键扫码发号。</sub>
</div>

<br />

- **Web 控制台**：访问 `https://<你的域名>:8443/admin/`，可实时对比本人与全部朋友的流量/活跃时长、弹出任意账号的 SVG 二维码与多运营商参数链接、修改配额或停用秒断。
- **SSH 命令行（`subctl`）**：非特权运维用户可通过受控 Unix Socket 热同步配置，无需共享 root 权限。

```bash
subctl user list                                              # 查看所有人累计/今日流量、活跃时长、最近上线与有效期
subctl user add 小明 --days 30 --start-on-use --gb 100         # 创建 30 天(首连计时)、100GB 账号并输出终端二维码
subctl user edit 小明 --protocols vless-ws,hy2                # 限制朋友仅使用 Cloudflare WS 与 Hysteria2
subctl user disable 小明                                      # 立即停用：秒断当前连接 + 订阅返回 404 + 核心移除凭据
subctl conns                                                  # 查看此刻每条活跃连接属于哪位成员与目标域名
```

<details>
<summary>展开查看：更多 <code>subctl</code> 运维子命令</summary>

```bash
subctl user show 小明 --qr           # 查看某成员详细统计、全部链接变体与二维码
subctl user enable 小明 --days 30    # 重新启用并续期 30 天
subctl user kick 小明                # 仅踢下线，不修改启用状态
subctl user reset-usage 小明         # 清零流量与活跃时长（重置周期）
subctl user rotate 小明              # 轮换订阅 Token 与全部节点密码（加 --token-only 仅换链接）
subctl user delete 小明              # 永久删除该朋友记录并踢断连接
subctl passwd                        # 修改 Web 管理后台登录密码
subctl sync                          # 手动触发 SQLite 状态热同步到 /etc/sing-box/config.json

# 服务健康与日志排查
sudo systemctl status sing-box sing-box-sync sing-box-sub sing-box-sub-cf.timer nginx --no-pager
sudo sing-box check -c /etc/sing-box/config.json
sudo journalctl -u sing-box-sub -n 30 --no-pager
```

</details>

### 3. 可选：VPN Gate 日韩家宽网关

加 `--with-vpngate` 后，安装脚本会额外部署家宽网关容器（需 Docker 与 `/dev/net/tun`，缺 Docker 时自动 apt 安装）：

```bash
sudo ./install.sh --with-vpngate --domain api.example.com --email admin@example.com
# 已装好的实例也可单独补装/刷新网关：
sudo ./scripts/install-vpngate.sh
```

网关把 VPN Gate 公开志愿者节点收割成日韩家宽池（每 30 分钟测活换班），订阅同链接多出「日韩家宽-自动池 / 日本家宽-钉死 / 韩国家宽-钉死」三个节点，网关端口只听 `127.0.0.1`、不对公网开放，管理后台首页有状态卡。原理、配置与回滚见 [docs/vpngate-gateway.md](docs/vpngate-gateway.md)，收割脚本 vendored 自 [vpngate-auto-sub](https://github.com/erick-hj010/vpngate-auto-sub)（MIT，见 `gateway/LICENSE.upstream`）。

---


<a id="architecture"></a>

## 🧭 系统架构与目录结构

```mermaid
flowchart LR
    subgraph Clients["接入层 · 客户端与管理访问"]
        C1["本人 / 朋友代理设备<br/>sing-box · Mihomo · Shadowrocket"]
        C2["Web 控制台<br/>https://domain:8443/admin/"]
        C3["SSH 管理员<br/>subctl CLI"]
    end

    subgraph Edge["边缘网关 & 核心引擎"]
        Nginx["Nginx HTTPS :8443<br/>TLS · 限流 · WS 反代 · 非授权 404"]
        Core["sing-box 1.14.5 核心<br/>auth_user 路由隔离 · clash_api :9090"]
    end

    subgraph Control["控制平面 · Python 3 标准库"]
        SubSrv["sing-box-sub (ubuntu)<br/>订阅渲染 · Admin API · 1s 遥测踢断"]
        SyncD["sing-box-sync (root)<br/>Unix Socket · check + 原子重载"]
        CFJob["sing-box-sub-cf.timer<br/>每 30m 刷新 CF 优选 IP"]
        DB[("SQLite WAL<br/>data/sub.db")]
    end

    C1 -->|":443 / :8443"| Core
    C1 -->|":8443 /sub/&lt;token&gt;"| Nginx
    C2 -->|":8443 /admin/"| Nginx
    Nginx -->|"HTTP Proxy"| SubSrv
    Nginx -->|"WS 分流"| Core
    SubSrv <-->|"WAL 读写"| DB
    SubSrv <-->|"1s /connections · WS /logs · DELETE"| Core
    SubSrv -->|"SYNC"| SyncD
    C3 -->|"SYNC"| SyncD
    SyncD -->|"写入 config.json 并 reload"| Core
    CFJob -.->|"data/cf_ips_cache.json"| SubSrv
```

<details>
<summary>展开查看：仓库目录结构</summary>

```text
sing-box-sub/
├── install.sh                # 一键安装/升级入口（包装 scripts/install.sh）
├── backend/                  # 纯 Python 标准库后端模块
│   ├── common.py             # 路径解析、规则集 URL 生成器与公共格式化
│   ├── db.py                 # SQLite WAL 多用户库、配额/到期状态机与审计日志
│   ├── render.py             # sing-box 1.11/1.12+ JSON、Mihomo YAML 与 URI 渲染
│   ├── singbox_sync.py       # 受控 root Unix Socket 守护进程与核心配置生成器
│   ├── telemetry.py          # 1s /connections + WS /logs 采样与超限秒断驱动
│   ├── admin_api.py          # scrypt/CSRF/限流保护的 Web 管理 API 与 SVG QR 生成
│   ├── server.py             # HTTP 多线程订阅与管理服务端
│   ├── subctl.py             # 命令行管理工具
│   └── update_cf_ips.py      # Cloudflare 官方 CIDR 校验与 WS 101 测速刷新脚本
├── frontend/                 # 零第三方构建与 CDN 依赖的 Web 控制台静态资产
├── deploy/                   # systemd / nginx / sysctl / certbot / sing-box 参数模板
├── docs/assets/              # README 矢量头图与脱敏 Web UI 预览图
├── scripts/                  # install.sh / uninstall.sh / test-all.sh / test-install-docker.sh
├── tests/                    # 单元测试、HTTP 安全集成测试与 Ubuntu 22.04 Docker E2E 环境
├── meta.example.json         # 非敏感服务端配置示例
└── LICENSE                   # MIT License
```

</details>

---

<a id="cloudflare"></a>

## ☁️ Cloudflare CDN 接入与自动优选机制

### 1. 流量分工：只有 `VLESS + WS + TLS` 走 CF，其余三协议全部直连

在本项目中，Cloudflare **仅代理 `vless-ws` 节点以及 `:8443` 上的 `/sub/` 订阅、`/admin/` 控制台**；另外三个协议（`AnyTLS`、Hysteria2、`VLESS+REALITY`）在生成订阅时**直接填入服务器 `public_ip`**，不经过 Cloudflare，因此域名开启 CF 代理（橙色云朵）**不会影响任何直连协议**。

```mermaid
flowchart LR
    Client["客户端<br/>连接优选 CF IP:8443<br/>SNI & Host = cf_domain"] -->|"VLESS + WS + TLS"| CF["Cloudflare CDN 边缘<br/>(橙云 Proxied · WS 启用)"]
    CF -->|"HTTPS 回源 :8443"| Nginx["VPS Nginx :8443<br/>TLS 终结 · 非 WS 返 404"]
    Nginx -->|"HTTP/1.1 Upgrade"| Core["sing-box 127.0.0.1:18444<br/>vless-ws-in (明文 WS)"]
    Client -.->|"直连 VPS public_ip<br/>:443 / :8444"| DirectCore["AnyTLS · Hysteria2 · REALITY<br/>完全不经过 Cloudflare"]
```

### 2. Cloudflare 控制台必配清单

| 配置项 | 必须设置 | 说明与原因 |
| :--- | :--- | :--- |
| **DNS 记录（A 记录）** | **已代理（橙色云朵 / Proxied）** | 将 `domain`（如 `api.example.com`）指向 VPS 公网 IPv4 并开启代理；若仅 DNS（灰云），优选出来的 CF Anycast IP 无法识别你域名的路由，WS `101` 握手会全部失败 |
| **SSL/TLS 加密模式** | **`Full (strict)`**（完全严格） | 源站 Nginx `:8443` 启用了完整 HTTPS 与 Let's Encrypt 证书；切勿设为 `Flexible`，否则回源协议不匹配会导致循环重定向或断连 |
| **Network $\rightarrow$ WebSockets** | **开启（ON）** | `vless-ws` 依赖标准 WebSocket Upgrade（新域名默认开启，请勿手动关闭） |
| **回源端口（默认 `8443`）** | 默认无需改动 | Cloudflare Proxy 原生支持的 HTTPS 端口仅有 `443, 2053, 2083, 2087, 2096, 8443`；项目默认选 `8443` 既能直接过 CDN，又能避开与 VPS 原有 80/443 网站冲突 |

> [!WARNING]
> **首次签发 Certbot 证书避坑**：[install.sh](scripts/install.sh) 通过 80 端口执行 Let's Encrypt HTTP-01 验证。如果部署前已经开启 CF 橙色云朵，请先确认 Cloudflare 的 **SSL/TLS $\rightarrow$ Edge Certificates $\rightarrow$ Always Use HTTPS（始终使用 HTTPS）为关闭状态**（或先以灰云签出证书后再切回橙云），否则 80 端口验证请求会被 CF 301 重定向，导致证书申请失败。

<details>
<summary>展开查看：使用 Origin Rule 改用 443 端口 & 优选 IP 防投毒校验原理</summary>

1. **可选：通过 Origin Rule 让客户端走 `443` 端口出站**（适合屏蔽非标端口 `8443` 的网络）：
   - 保持源站 Nginx 监听 `8443` 不变，在 Cloudflare 后台 **Rules $\rightarrow$ Origin Rules** 新增规则：
     - 匹配条件：`Hostname equals <你的域名>`
     - 操作：**Destination Port（目标端口）重写为 `8443`**
   - 客户端拉取订阅时附加 `?cf_port=443`（例如 `https://<你的域名>/sub/<Token>?cf_port=443`），CF 边缘会在 `443` 端口接管连接并自动回源至源站 `8443`。
2. **每 30 分钟自动优选与双层防投毒校验（[update_cf_ips.py](backend/update_cf_ips.py)）**：
   - `sing-box-sub-cf.timer` 开机 `2min` 后运行一次，随后每 `30min` 刷新缓存至 `data/cf_ips_cache.json`：
     1. **官方 CIDR 白名单**：拉取 `https://www.cloudflare.com/ips-v4`（失败回退内置 15 条官方 IPv4 CIDR）；
     2. **三网优选双源**：优先请求 HostMonit API（`CT` 电信 / `CU` 联通 / `CM` 移动），失败自动回退 `addressesapi.090227.xyz/CloudFlareYes`；
     3. **过滤 + 真连接实测**：先剔除不属于官方 CF CIDR 的候选 IP 防止 API 投毒，再用本机对每个 `(候选 IP, cf_port)` 发起真实 TLS（校验 `cf_domain` 证书/SNI）与 WS Upgrade 请求，**仅保留返回 `HTTP/1.1 101` 的节点**；
     4. **动态渲染与兜底**：订阅默认按 `?isp=ct|cu|cm|all` 取最多 3 个优选 IP，并在末尾始终附带域名直连节点 `Oracle-VLESS-CF` 兜底；sing-box 客户端还会自动生成 `cf-auto` 测速组。

</details>

---

<a id="deploy"></a>

## 🚀 一键部署与幂等升级

> [!IMPORTANT]
> **前置条件**：请先按 [☁️ Cloudflare 接入](#cloudflare) 完成域名解析（开启橙色云朵 + `Full (strict)`，且首装暂关 `Always Use HTTPS`），并在云厂商安全组放行 `TCP 80, 443, 8443, 8444` 与 `UDP 443, 20000-40000`。

### 1. 交互式全自动安装

```bash
git clone <your-repo-url> sing-box-sub
cd sing-box-sub
sudo ./install.sh
```

脚本会自动完成以下工作：
1. 添加 SagerNet 官方源并安装 `sing-box`、`nginx`、`certbot`、`qrencode`、`sqlite3`、`iptables-persistent`；
2. 启用 BBR + 16MB UDP 缓冲区，在防火墙 `REJECT` 前安全插入放行与 `20000-40000` UDP 端口跳跃规则；
3. 自动签发 Let's Encrypt 证书并写入续期同步钩子；
4. 随机生成 Reality 密钥对、WS 隐蔽路径、管理员初始密码与本人主订阅链接；
5. 注册并启动 `sing-box`、`sing-box-sync`、`sing-box-sub`、`sing-box-sub-cf.timer`、`nginx` 5 项服务。

> [!TIP]
> **幂等升级安全性**：在已有运行实例上重复执行 `install.sh` 会自动保留已有 `meta.json`、`data/sub.db`、全部成员与密钥以及 80 端口现有业务站点，仅同步升级代码、模板与服务路径。

### 2. 非交互自动化与离线预演示例

```bash
# 无人值守全自动安装（真实域名 + Certbot）
sudo ./install.sh --non-interactive \
  --domain api.example.com \
  --email admin@example.com \
  --cf-port 8443 \
  --admin-path /admin \
  --service-user ubuntu

# 本地/无公网域名测试模式（自签 SAN 证书 + 跳过防火墙更改）
sudo ./install.sh --non-interactive \
  --domain test.example.local \
  --public-ip 127.0.0.1 \
  --self-signed-cert \
  --skip-firewall \
  --no-cf-refresh
```

<details>
<summary>展开查看：全部安装 CLI 参数与卸载脚本</summary>

| 参数 | 说明 | 默认值 |
| :--- | :--- | :--- |
| `--domain` | 绑定域名（首装必填） | 自动继承已有 `meta.json` |
| `--public-ip` | 服务器公网 IPv4 | 自动探测 |
| `--email` | Certbot 注册邮箱 | 无邮箱静默注册 |
| `--cf-port` | HTTPS 订阅/后台/WS 端口 | `8443` |
| `--reality-port` | REALITY TCP 与 Hy2 UDP 端口 | `443` |
| `--anytls-port` | AnyTLS 监听端口 | `8444` |
| `--hy2-ports` | Hy2 端口跳跃范围 | `20000-40000` |
| `--admin-path` | Web 后台挂载路径 | `/admin` |
| `--admin-password` | 指定初始管理员密码 | 首装随机生成 |
| `--service-user` | 运行 `sing-box-sub` 的系统用户 | `ubuntu` 或 `$SUDO_USER` |
| `--install-dir` | 安装目标目录 | `/opt/sing-box-sub`（或现仓库目录） |
| `--self-signed-cert` | 生成自签 SAN 证书跳过 Certbot | 关闭 |
| `--skip-firewall` | 跳过 `sysctl` 与 `iptables` | 关闭 |
| `--no-cf-refresh` | 安装时不立即联网刷新优选 IP | 关闭 |
| `--dry-run` | 预检与模板渲染演练（不修改系统） | 关闭 |
| `--with-vpngate` | 同时部署 VPN Gate 日韩家宽网关（Docker，见下） | 关闭 |

**卸载脚本**：
```bash
sudo ./scripts/uninstall.sh          # 停止服务并移除 systemd/nginx 接线，保留 data/ 与配置
sudo ./scripts/uninstall.sh --purge  # 连同数据库、密钥与配置一并清理
```

</details>

---

<a id="management"></a>
<a id="routing"></a>

## ⚖️ 订阅参数与 `MetaCubeX/meta-rules-dat` 分流规则

### 订阅链接动态查询参数

基础格式：`https://<你的域名>:8443/sub/<专属Token>`

| 查询参数 | 可选值 / 示例 | 作用说明 |
| :--- | :--- | :--- |
| `?isp=` | `ct` \| `cu` \| `cm` \| `all` | 切换电信（默认）/ 联通 / 移动 / 三网混合 Cloudflare 优选 IP |
| `?cf_ip=` | `104.16.132.229,172.67.167.160` | 临时覆盖自定义 Cloudflare 优选 IP 列表 |
| `?cf_port=` | `443` | 配合 Cloudflare Origin Rule 改用 `443` 等备用端口 |
| `?no_anytls=1` | `1` | 隐藏 AnyTLS 出站，兼容仅支持基础协议的老版本客户端 |
| `?no_mport=1` | `1` | 禁用 Hysteria2 端口跳跃参数 |
| `?adblock=` | `0` \| `1` | 设为 `0` 关闭客户端去广告规则；服务端可在 [meta.example.json](meta.example.json) 中通过 `"server_adblock"` 控制 |
| `?ruleset_cdn=` | `raw` \| `jsdelivr` | 设为 `jsdelivr` 时切换 `cdn.jsdelivr.net` 并直连拉取规则集（默认 `raw.githubusercontent.com` 经代理拉取） |
| `?target=` | `singbox` \| `clash` \| `base64` \| `uri` | 强制指定下发格式，覆盖 `User-Agent` 自动识别 |

### 客户端 & 服务端分流规则顺序

客户端基于 `MetaCubeX/meta-rules-dat`（`sing` 分支 `.srs` 与 `meta` 分支 `.mrs`），同时 VPS 服务端在 `auth_user` 路由前统一注入 `geoip-private` 与可选 `geosite-category-ads-all` 兜底拒绝规则：

| 优先级 | 规则集标签 | 路由目标 | 策略与 DNS 防泄露机制 |
| :---: | :--- | :--- | :--- |
| 1 | `geosite-private`、`geoip-private`、`ip_is_private` | `direct` / `DIRECT` | `.lan` / `.local` 与私有保留 IP 局域网直连（服务端阻断内网探测） |
| 2 | `geosite-category-ads-all`（可选） | `reject` / `REJECT` | 广告与追踪域名在 DNS 解析与路由双层拦截（`?adblock=0` 可关） |
| 3 | `geosite-category-ai-!cn` | `ai` / `AI` | 海外 AI 服务专属组：优先分配的原生直连节点，无直连权限自动回落 `proxy` |
| 4 | `geosite-telegram`、`geoip-telegram` | `proxy` / `PROXY` | Telegram 域名与 DC IP 段经主代理组转发 |
| 5 | `geosite-apple-cn`、`geosite-microsoft@cn`、`geosite-cn`、`geoip-cn` | `direct` / `DIRECT` | Apple/Microsoft 国内 CDN 与大陆域名走本地 DNS 解析后直连 |
| 6 | `geosite-geolocation-!cn` 与兜底 `final` / `MATCH` | `proxy` / `PROXY` | 其余未命中/非大陆流量走远端 DoH（经代理加密）+ 主代理组防泄露 |

---

<a id="testing"></a>

## 🧪 双层自动化验证

项目内置两套自动化测试，可在开发机或生产 VPS 上安全执行，不影响现有服务与业务数据：

| 测试层级 | 执行命令 | 验证覆盖范围 |
| :--- | :--- | :--- |
| **Tier 1 · 快速本地测试** | `./scripts/test-all.sh` | Shell 语法检查、`py_compile` 字节码编译、`--dry-run` 演练、9 项 `unittest`（DB 生命周期、规则渲染、`sing-box check` 1.11/1.14 校验、遥测超限踢断、Admin Auth/CSRF/限流） |
| **Tier 2 · 空白容器 E2E 验收** | `sudo ./scripts/test-install-docker.sh` | 拉起隔离 Ubuntu 22.04 `systemd` 容器从零执行 `install.sh` -> 验证 5 项服务与 HTTPS `:8443` -> 验证 `subctl` 与 Web API 建号/停用 `404` -> **二次原地重跑 `install.sh` 验证 100% 幂等**后自动销毁容器 |

---

<a id="security"></a>

## 🔒 安全设计与相关文档

> [!CAUTION]
> 运行后生成的 `meta.json`、`data/`（含 `sub.db`）、`cf_ips_cache.json` 均已加入 `.gitignore`，请勿将其上传或提交至任何公开代码仓库。

1. **订阅隐蔽与防枚举**：未知、过期、超流量或已停用的订阅 Token 一律返回 HTTP `404`，Nginx 根路径 `/` 与未匹配路径同样返回 `404`。
2. **后台鉴权与防爆破**：管理员密码使用 `scrypt` 加盐哈希存储在 SQLite，登录 Cookie 带 `HttpOnly; SameSite=Strict; Secure`，所有写接口校验 `X-CSRF-Token`，并受应用层 5 次失败锁 300s + Nginx `limit_req` 双重保护。
3. **特权最小化边界**：面向公网流量的 `sing-box-sub` 仅以普通用户运行（受 `NoNewPrivileges=true` 限制），只有受控的 `sing-box-sync` 通过受限 Unix Socket 执行 `sing-box check` 并更新核心配置。

- ⚙️ 示例配置模板：[meta.example.json](meta.example.json)
- 📄 开源协议：[MIT License](LICENSE)

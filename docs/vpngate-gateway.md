# VPN Gate 家宽网关深度合并

把 [vpngate-auto-sub](https://github.com/erick-hj010/vpngate-auto-sub) 的 Docker 网关
（日韩志愿者节点池）合并进 sing-box-sub：同一条订阅链接里多出三个家宽节点，
网关端口不对公网开放。

## 原理

- 网关容器在本机 `127.0.0.1:2053/2054/2055` 提供三个 Shadowsocks 入口：
  自动池（日韩，日优先）、日本钉死、韩国钉死。容器内 Mihomo 负责 OpenVPN
  拨号、测活、换班（每 30 分钟收割一轮）。
- 每个入口在订阅里表现为一个额外的 VLESS-REALITY 节点：与原节点同服务器、
  同端口，UUID 由用户自身 UUID 派生（`uuid5("vpngate:<tag>:<uuid>")`）。
- sing-box 服务端按派生 UUID 的 auth_user（`<slug>__jp_auto` 等）路由到对应
  SS 出站，再经网关从日/韩家宽出口。客户端无感知，认证与流量统计沿用
  现有用户体系（telemetry 会把变体名归一回用户 slug）。
- Clash/Mihomo 订阅里三个节点在「家宽」分组和 PROXY 组中，AUTO 组不包含
  它们（避免自动测速选到钉死节点）；sing-box JSON 与 URI 列表同样包含。

## 部署

一键安装时加 `--with-vpngate`，或在已装实例上单独补装：

```bash
sudo ./install.sh --with-vpngate --domain api.example.com --email admin@example.com
sudo ./scripts/install-vpngate.sh   # 已装实例补装/刷新
```

脚本会：检查 Docker（缺失时 apt 安装）与 `/dev/net/tun`、按架构下载钉版
Mihomo 并校验 SHA-256、生成网关密钥、写 `meta.json` 的 `vpngate_gateway`、
构建启动容器、重启服务并同步配置。网关源码在仓库 `gateway/`（收割脚本
vendored 自 vpngate-auto-sub，MIT，见 `gateway/LICENSE.upstream`），运行时
数据与密钥在 `<install-dir>/data/vpngate-gw/`。

## 配置

`meta.json` 增加（密码只存文件，不进仓库）：

```json
"vpngate_gateway": {
  "enabled": true,
  "allowed_slugs": ["u_owner"],
  "entries": [
    {"tag": "jp_auto", "port": 2053, "password_file": "/home/ubuntu/vpngate-gw/secrets/jp_auto.txt"},
    {"tag": "jp_pin",  "port": 2054, "password_file": "/home/ubuntu/vpngate-gw/secrets/jp_pin.txt"},
    {"tag": "kr_pin",  "port": 2055, "password_file": "/home/ubuntu/vpngate-gw/secrets/kr_pin.txt"}
  ]
}
```

`allowed_slugs` 缺省为全部用户；设置后只有名单内用户的订阅出现家宽节点，
服务端也只为他们生成变体 UUID。改完 meta 后重启 `sing-box-sub` 与
`sing-box-sync` 并触发一次 sync。

## 注意

- 志愿者节点随时可能关机，钉死入口断线时 fail-closed（不会偷偷换出口 IP），
  下一轮收割会重新选钉；注册/登录类用途用对应国家钉死入口，不要中途切换。
- 志愿者运营者能看到目标 IP，重要账号、支付不要走家宽节点。
- 回滚：meta 里 `enabled` 改为 `false` 后重启两个服务并 sync，订阅与服务端
  配置即恢复原样；网关容器可独立停止。

## 管理面板状态

管理后台首页有「日韩家宽网关」卡片：日/韩钉死 IP 与 ISP、池存活数、
最近收割时间、换钉记录。数据来自网关数据目录（bind mount 到宿主机
`~/vpngate-gw/data`）的 `harvest_state.json` 与 `harvest.log`，
接口 `GET /admin/api/vpngate/status`（需管理员登录），
meta 里用 `vpngate_gateway.status_dir` 指定目录。

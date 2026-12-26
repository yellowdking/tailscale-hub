# tailscale-hub

Linux 端 Tailscale 组网与自建 DERP 中继交互式管理工具（二进制 + `systemd`）。

## 一键安装

```bash
curl -fsSL https://raw.githubusercontent.com/yellowdking/tailscale-hub/main/scripts/install.sh | sudo bash
```

国内服务器可指定下载加速前缀：

```bash
TAILSCALE_HUB_MIRROR=https://ghfast.top curl -fsSL https://ghfast.top/https://raw.githubusercontent.com/yellowdking/tailscale-hub/main/scripts/install.sh | sudo bash
```

安装完成后会自动进入交互菜单，后续随时执行 `sudo tshub`（或 `sudo tailscale-hub`）打开。

## 主要功能

- **配置中继服务端（DERP）**：
  - 支持「IP 直连自签证书」（免域名、不占 `80/443`、10 年免续期）与「域名自动证书」
  - 一键开启防白嫖（仅允许自己账号下的设备使用中转）
  - 自动执行 DERP HTTPS 与 STUN UDP 连通性自检
  - 直接生成可全选粘贴的完整 Tailscale ACL JSON
- **加入组网（客户端）**：
  - 浏览器链接授权或 Auth Key 登录
  - 自动扫描本机局域网网段供勾选开放（自动开启 IP 转发）
  - 支持出口节点（Exit Node）与纯防白嫖轻量验证模式
- **状态与服务管理**：查看在线设备、延迟、`netcheck`、启停服务、切换防白嫖开关与实时日志
- **升级核心与加速**：一键升级 Tailscale 核心、DERP 中继核心、工具自身，支持配置下载加速

## 常用命令行

```bash
sudo tshub              # 打开交互菜单
sudo tshub status       # 查看 DERP 与 Tailscale 状态及 netcheck
sudo tshub acl          # 输出可直接粘贴的完整 ACL JSON
sudo tshub acl --fragment  # 仅输出 derpMap 片段
sudo tshub check        # 执行 DERP 与 STUN 连通自检
sudo tshub upgrade      # 一键升级核心
```

# wgmanage

[English](README.md) · [Čeština](README.cs.md) · [Polski](README.pl.md) · [Español](README.es.md) · **中文**

WireGuard 管理工具：单一可执行文件，无需数据库，无需 Docker。以 systemd 服务的形式运行在无图形界面的 Linux 服务器上。

![wgmanage 网页管理面板](docs/screenshot.png)

> 这是精简版文档。完整说明（架构、REST API、安全、升级、开发）请参阅[英文 README](docs/guide.md)。

## 功能

- 为新用户生成 WireGuard 密钥（自动分配 IP）
- 管理 peer：添加 / 停用 / 删除 / 编辑 / 更换密钥
- 向用户交付配置：**终端二维码**、**一次性 HTTPS 链接**、**电子邮件（SMTP）**、**Threema**
- 网页管理面板 —— 使用 API 密钥登录，无需注册
- 自动申请 Let's Encrypt 证书（ACME）的 HTTPS，或自动检测公网 IP
- 从正在运行的 WireGuard 导入现有 peer
- 客户端路由模式（全部流量、无断网保护、互联网走 VPN 而本地网络直连、分流隧道、自定义网络列表）
- 标记闲置的 peer，并可选择自动停用
- 带 HMAC 哈希链的审计日志
- 界面支持五种语言（英语、捷克语、波兰语、西班牙语、中文），默认英语

默认情况下，客户端密钥在用户的浏览器中生成：服务器只收到公钥，永远不知道私钥。

## 安装

**预编译二进制文件**（Linux x86_64 或 ARM64，来自 [Releases](https://github.com/LivingLegendcz/wgmanage/releases/latest)），无需 Go：

```bash
sudo apt install wireguard wireguard-tools make     # RHEL/Fedora: sudo dnf install wireguard-tools make
curl -LO https://github.com/LivingLegendcz/wgmanage/releases/latest/download/wgmanage-linux-amd64.tar.gz   # ARM64: wgmanage-linux-arm64.tar.gz
tar xzf wgmanage-linux-amd64.tar.gz && cd wgmanage-*-linux-amd64
sudo make install-prebuilt
```

然后从第 4 步（配置）继续。**从源码构建：**

```bash
# 1. 依赖（Debian/Ubuntu）
sudo apt install wireguard wireguard-tools golang-go

# 2. 编译
git clone https://github.com/LivingLegendcz/wgmanage && cd wgmanage
make build

# 3. 安装
sudo make install

# 4. 配置
sudo wgmanage apikey generate-secret   # → 写入 config.toml 的 master_secret
sudo wgmanage apikey generate          # → 写入 config.toml 的 api_key
sudo nano /etc/wgmanage/config.toml

# 5. 启动
sudo systemctl enable --now wgmanage      # 首次启动时会导入已有的 WireGuard
sudo wgmanage interface setup             # 让 wg0.conf 从 /var/lib/wgmanage/wg0.peers 加载 peer
sudo systemctl enable --now wg-quick@wg0
```

RHEL、Fedora、Rocky、Alma（SELinux、firewalld）：请参阅[完整文档](docs/guide.md#rhel-fedora-rocky-alma-selinux-firewalld)。

## 配置（要点）

```toml
# /etc/wgmanage/config.toml
[server]
domain        = "vpn.example.com"   # Let's Encrypt
listen_https  = "10.10.0.1:443"     # 管理面板和 API 只监听 VPN 地址
listen_public = ":443"              # 互联网上只开放一次性链接 /claim/*
data_dir      = "/var/lib/wgmanage"
master_secret = "hex64..."          # wgmanage apikey generate-secret（必填）
language      = "zh"                # en | cs | pl | es | zh —— 链接页面、邮件/Threema、.conf 中的注释

[auth]
api_key = "hex64..."                # wgmanage apikey generate（必填）
allowed_admin_cidrs = ["10.10.0.0/24"]   # 建议：只允许从 VPN 访问管理面板
```

所有选项及注释见 [config.example.toml](config.example.toml)。

## 语言

- **网页管理面板：** 语言切换位于顶部栏和登录界面。选择会保存在浏览器中；未选择时面板为英语。
- **一次性链接页面：** 语言由 `server.language` 决定（默认 `en`）。用户可以在页面上切换（`?lang=zh` 等），切换不会消耗链接。
- **电子邮件、Threema 消息以及生成的 `.conf` 中的注释：** 使用 `server.language` 的语言。
- **命令行、日志和 API 错误信息** 为英语。

## 使用

管理面板：`https://10.10.0.1`（通过 VPN 隧道访问），使用 API 密钥登录。

```bash
wgmanage peer list    [--interface wg0]
wgmanage peer add     --name "li-laptop" --interface wg0 [--route-mode split --routes 192.168.1.0/24]
wgmanage token create --peer <uuid> --ttl 24          # 一次性 HTTPS 链接
wgmanage qr           --peer <uuid> --interface wg0   # 在终端显示二维码
wgmanage peer disable --peer <uuid> --interface wg0
wgmanage audit verify --from-journal                # 校验审计日志
wgmanage backup --out backup.zip
```

## 许可证

wgmanage 可在 [wgmanage License](LICENSE)（在 MIT 基础上增加非商业条款）下免费用于**非商业用途**。每个副本和每个分叉都必须保留版权声明、许可证文本以及指向原项目的链接，并注明其基于 wgmanage。商业使用须事先获得作者的书面许可。许可证以英文文本为准。

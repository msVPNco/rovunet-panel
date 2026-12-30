# Rovunet 面板 2.3.5

[English](README.md) · [فارسی](README.fa.md) · [Русский](README.ru.md) · **简体中文**

在 Linux 服务器上管理用户、流量配额和多协议订阅。[最新稳定版](https://github.com/msVPNco/rovunet-panel/releases/latest) · [版本说明和测试](docs/releases/v2.3.5.md) · [本版源码](https://github.com/msVPNco/rovunet-panel/tree/v2.3.5)

**v2.3.5** 将捐赠创建和签名发布整合到 **Users → Donate a Free connection**，操作前需要确认。可在 **Maintenance → Telegram bot** 配置可选机器人、检查连接和关联账户。符合条件的账户会自动获得 OpenVPN 配置。

## 升级现有服务器

1. 先为面板创建加密备份。已配置 OpenVPN 的服务器还需单独加密备份 `/var/lib/rovunet-openvpn`，并将恢复密钥保存在服务器之外。
2. 运行 `sudo rovunet`，选择 **Maintenance → Update the panel**。完成后退出原菜单，运行 `rovunet --version` 确认版本。
3. 在客户端刷新原有订阅即可。如果面板提示配置尚未完成，请打开 **Maintenance → Doctor** 查看具体原因。

### OpenVPN TCP

安装或升级时，面板自动配置 OpenVPN 服务、开机启动、IPv4 转发和 NAT。符合条件的新老用户会在两种私有订阅中收到配置。面板保留有效证书、原有地址和订阅链接。同一账户和周期内已明确撤销的访问权限不会自动恢复。

服务器需有直连地址、可用的 TUN 设备、IPv4 默认路由和未占用的 `10.77.0.0/24` 网段。请在云服务商防火墙放行指定的 TCP 端口，默认为 1194。启用 WARP 时不会自动配置 IPv4 直连出口。每个账户共用一个客户端身份。请从其他网络连接并检查 DNS、HTTPS 和出口 IPv4。

## 全新安装

建议使用 Ubuntu 24.04 LTS、systemd、Linux AMD64 或 ARM64、Python 3、OpenSSL 和 curl。需要管理员权限。请将 HTTPS 域名指向服务器，使用 DNS 隧道时还需委派相应子域。请通过独立渠道核对安装脚本的校验值。安装脚本会验证 Ed25519 签名。

```bash
curl -fLSs --proto '=https' --proto-redir '=https' https://raw.githubusercontent.com/msVPNco/rovunet-panel/69d2e8fb6e9714380f07aea175d26b9c840e4ea1/install.sh -o rovunet-install.sh &&
printf '%s  %s\n' 9df86fa26933dd4c92e0f44ad634d70b7ad5adde7582c3d1fbc13b7148528040 rovunet-install.sh | sha256sum -c - &&
sudo env ROVUNET_RELEASE_TAG=v2.3.5 bash rovunet-install.sh
```

## 账户与订阅

| 账户类型 | 每个地址最多可用配置数 |
|---|---:|
| 无限制的本地账户，含两条可选 TrustTunnel 和一条 OpenVPN | 31 |
| 仅限时间 | 27 |
| 仅限流量 | 6 |
| 同时限制流量和时间 | 6 |

实际数量由服务和证书状态决定。OpenVPN 仅适用于有效、无限制的本地私有订阅。Free、限时、限流量、共享和联邦账户均不适用。每份新 Free 捐赠的所有线路**共享 50 GiB 流量，无到期日**。公开目录发布和 Telegram 机器人需要单独配置。机器人只读，用户可以查询用量和到期时间，管理员可以查看已关联账户的状态。

```bash
rovunet openvpn status
rovunet access-policy
rovunet users --action routes --username alice
rovunet certificates --mode check
rovunet diag
```

请用实际用户名替换 `alice`。妥善保管订阅链接、令牌和私钥。[端口与配置](docs/releases/v2.3.4.md#ports) · [许可证](LICENSE) · [项目来源](NOTICE.md)

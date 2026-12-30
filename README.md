# Rovunet Panel

[فارسی](README.fa.md) · **English** · [Русский](README.ru.md) · [简体中文](README.zh-CN.md)

Manage accounts, traffic limits and multi-protocol subscriptions on a Linux server. Customers keep their private subscription URLs when you upgrade.

**[Latest signed release · v2.3.5](https://github.com/msVPNco/rovunet-panel/releases/latest)** · [What changed in 2.3.5](docs/releases/v2.3.5.md) · [Source for 2.3.5](https://github.com/msVPNco/rovunet-panel/tree/v2.3.5)

Use the version tag above to build the released source. The default branch has a separate development history.

In **v2.3.5**, **Users → Donate a Free connection** brings donation and signed publication into one confirmed workflow. Find setup, connection checks and account linking for the optional bot under **Maintenance → Telegram bot**. OpenVPN enrollment remains automatic for eligible accounts.

## Upgrade an existing server

1. Save an encrypted panel backup and keep its recovery key off the server. If OpenVPN is already set up, securely back up `/var/lib/rovunet-openvpn` separately. It contains private keys.
2. Run `sudo rovunet` and select **Maintenance → Update the panel**. Let the signed updater finish. If it reports a pending step, open **Maintenance → Doctor** and follow the specific diagnosis.
3. Exit the old menu and run `rovunet --version`. After upgrading to **v2.3.5**, refresh the **existing private subscription** in the app. No new URL is needed.

### OpenVPN TCP

Installation and Update configure OpenVPN TCP, check the listener, TUN interface and IPv4 forwarding, and enable the service at boot. Eligible existing and new users receive a profile in both Android and desktop subscriptions. A valid existing endpoint and client certificate are reused. An explicit revocation stays in force for the same account and period.

- **Eligibility** requires an active, unrestricted local account with a private subscription. Free, metered, expiring, shared and federated accounts are excluded. Automatic direct IPv4 egress is unavailable with WARP enabled.
- **Network** requires a direct address, an available TUN device, an IPv4 default route and an unused `10.77.0.0/24` subnet. Allow the configured TCP port at the provider firewall, initially **1194**. A proxied web hostname will not carry ordinary OpenVPN TCP.
- **Verification** starts with `rovunet openvpn status`. Then connect from a separate network and check DNS, HTTPS and the public IPv4 address. A running service alone cannot confirm the client route. Devices using one account share its client identity. Use separate accounts for concurrent tests.

## Install on a new server

Use Ubuntu 24.04 LTS with systemd, root access, Python 3, OpenSSL and curl. Linux AMD64 and ARM64 packages are available. Point the HTTPS domain at the server, delegate the DNS tunnel subdomains if used, and allow the selected ports at the hosting provider. OpenVPN dependencies use the host's package repositories.

```bash
curl -fLSs --proto '=https' --proto-redir '=https' https://raw.githubusercontent.com/msVPNco/rovunet-panel/69d2e8fb6e9714380f07aea175d26b9c840e4ea1/install.sh -o rovunet-install.sh &&
printf '%s  %s\n' 9df86fa26933dd4c92e0f44ad634d70b7ad5adde7582c3d1fbc13b7148528040 rovunet-install.sh | sha256sum -c - &&
sudo env ROVUNET_RELEASE_TAG=v2.3.5 bash rovunet-install.sh
```

The installer verifies the production Ed25519 signature and the downloaded executable. Check the installer digest or signing identity through an independent trusted channel. Follow the prompts for the public address, domains and first account.

## Which profiles will a customer receive?

| Account | Maximum per address | Included paths |
| --- | ---: | --- |
| Unlimited local | 31 | 28 base profiles, two optional TrustTunnel profiles and OpenVPN TCP |
| Expiry only | 27 | Base profiles except Soar Direct |
| Traffic only | 6 | Five managed VLESS paths plus VLESS WS TLS |
| Traffic and expiry | 6 | The same six paths with both limits enforced |

Counts depend on available engines, certificates and account eligibility. Setup enrolls eligible OpenVPN accounts automatically. A route listing describes what the panel offers. The client must also support the profile. Replace `alice` with the actual username.

```bash
rovunet access-policy
rovunet users --action routes --username alice
```

**Free donations** share **50 GiB per donation** across eligible paths, with no time limit for new donations. A trusted publisher must be configured separately for public distribution. Metered traffic uses the shared SQLite ledger. Missing usage data must be shown as unknown.

**Telegram** is an optional read-only companion. Linked users can check usage and expiry. Administrators can inspect linked accounts. Configure the bot and public Free publisher separately. Keep tokens, subscription URLs, backups and client keys private.

## Operations and verification

[Release evidence](docs/releases/v2.3.5.md) · [Ports and protocols](docs/releases/v2.3.4.md#ports) · [Profile matrix](docs/fa/access-234.md) · [Telegram guide](https://github.com/msVPNco/rovunet-panel/blob/v2.3.5/docs/fa/telegram.md) · [Client contract](https://github.com/msVPNco/rovunet-panel/blob/v2.3.5/docs/contracts/panel-integration-v1.md) · [Security](SECURITY.md)

`rovunet diag` checks local services. `rovunet certificates --mode check` reports certificate health. `rovunet backup-keygen --help` and `rovunet backup-check --help` cover recovery key setup and backup validation. An online accounting checkpoint alone cannot restore a blank server.

Rovunet Panel is a modified version of [SlipGate](https://github.com/anonvector/slipgate), maintained independently. [AGPL-3.0](LICENSE) · [Attribution](NOTICE.md) · [Third-party notices](https://github.com/msVPNco/rovunet-panel/releases/download/v2.3.5/THIRD-PARTY-NOTICES.json)

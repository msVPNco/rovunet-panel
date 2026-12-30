# Users and client configurations

[Documentation](README.md) › Users and client configurations

## User model

Users are **global**: one username and password work on every tunnel. The protocol belongs to the tunnel, not the user. Every user can authenticate on every tunnel at the same time.

> **Never hand out `root` or any account with a shell as a VPN login.** Panel users are forwarding-only accounts; a leaked one loses tunnel access, a leaked `root` loses the server. Create a separate panel user for everyone, yourself included.

## Managing users

```bash
sudo rovunet users add                              # one user
sudo rovunet users bulk_add --count=50 --prefix=user  # user001…user050, random passwords, up to 500
sudo rovunet users list                             # users and their configurations
sudo rovunet users remove                           # remove a user
```

Give each person their own user, so a lost phone can be revoked alone.

### Free config

In **Users**, choose **Donate a Free connection** and confirm. The panel prepares an isolated account, shares one 50 GiB allowance across its eligible routes, and publishes to the signed official catalog. New donations have no expiry. Previously issued dated donations retain their deadlines.

If publishing stops partway through, choose the same menu option again. The panel resumes the pending donation with the same account. That account is independent of the existing private subscriptions.

The publisher is bundled. Publication still needs the operator-authorized Free catalog signing and encryption files and Git write access on the publishing server. The first check verifies those inputs before creating a donation. See [setting up publication](../fa/free-donation.md).

Recovery and offline review remain available through `rovunet users --action donate`, `--action donation-export`, and `--action donation-publish`. Candidate files under `/etc/rovunet/donations/` contain credentials and should stay private.

## Getting configurations

| Command | Output |
|---|---|
| **Users → Accounts and subscription links** | Android and desktop subscription links for the selected account |
| `sudo rovunet users configs` | Every configuration of every user on every tunnel |
| `sudo rovunet tunnel share <tag>` | One tunnel's configuration; asks which user's credentials to embed |
| `sudo rovunet tunnel share <tag> --user alice` | VLESS: alice's `rovunet://` and `vless://` links |
| `sudo rovunet export-clients --user alice --format rovunet` | Script-friendly list of alice's links; `--annotated` labels each with its tunnel |

For DNSTT tunnels, sharing asks for a **DNSTT** or **NoizDNS** profile. Both use the same server; NoizDNS turns on DPI evasion in the client (harder to fingerprint, slower).

A configuration contains the user's credentials. Send it over a private channel, never in a public group.

<a id="order"></a>
## Order of the configurations

`users configs`, the install summary and `export-clients` list each user's configurations from the fastest, most dependable way in to the slowest: VLESS over WebSocket, XHTTP, REALITY, NaïveProxy, SSH over TLS, SSH, then the UDP-based and unencrypted ones that depend on the network (Hysteria 2, WireGuard, SOCKS5), and the DNS tunnels last: slow, but often the only thing that works during a shutdown. The order is fixed; the app's own latency test then ranks what you imported on your network.

## Export formats

| Format | Scheme | Used by |
|---|---|---|
| Native | `rovunet://` | The Rovunet app. Carries the full profile, the user's collection (group) and, since v33, credentials losslessly, including characters such as `\|` |
| Standard VLESS | `vless://` | Any VLESS client (v2rayNG, Hiddify, NekoBox…), printed next to every VLESS configuration |
| Xray core | `rovunet://` (type `xray`), or `vless://`, `hysteria2://`, WireGuard `.conf` | One per user on every core; see [Xray cores](xray-cores.md) |
| Legacy | `slipnet://` | Older app versions; still accepted |

### Collections in the app

The app groups imported configurations by server and user, so all of one user's paths form one collection. Soar with the direct backend needs no login but is printed once per user, so it joins each user's collection. Xray core profiles are printed per user in the same collection.

## Server address

SSH over TLS on its own port, SSH and SOCKS5 configurations carry the server's IP. On cloud servers (Oracle, AWS, GCP, Azure) the network interface only has a private IP, so the panel looks for the public one: the server's own IP if public, otherwise the IP of `ns.<domain>` or a NaïveProxy domain. If none is found it asks once and saves the answer.

```bash
sudo rovunet config address 203.0.113.7   # an IP or hostname, without a port
sudo rovunet config address auto          # detect again
```

Configurations for DNS tunnels, Soar, NaïveProxy, VLESS and fronted SSH over TLS connect by domain and do not depend on it.

## Client apps

- **[Rovunet for Android](https://github.com/msVPNco/rovunet-app)** (recommended): imports `rovunet://` links, groups each user's paths into one collection, connects a chosen path without a prerequisite ping and offers separate HTTPS tests through the real tunnel.
- **Standard clients** such as v2rayNG, Hiddify or NekoBox: use the `vless://` links and the Xray core files.

Next: [Xray cores](xray-cores.md)

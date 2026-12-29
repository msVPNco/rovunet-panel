## Automatic OpenVPN for private subscriptions

On supported servers, installation and **Maintenance → Update the panel** now configure OpenVPN TCP, enable startup at boot, check TUN and the listener, and route IPv4 traffic with scoped forwarding and NAT. Existing valid endpoints and client credentials are preserved. Explicit revocations remain in force for the same account and period.

1. Back up the panel and, if already present, the private `/var/lib/rovunet-openvpn` directory separately.
2. Run the normal panel update. Allow the configured TCP port at your provider firewall (default **1194**). Use a direct address, an available TUN device and a free `10.77.0.0/24` subnet.
3. Refresh the **same subscription** in the app. Active unrestricted local accounts receive OpenVPN in both private feed formats. Free, metered, expiring, shared and federated accounts are excluded. Automatic direct IPv4 egress requires WARP to be off. For pending setup, see **Maintenance → Doctor**.

The per-address ceilings remain **31 / 27 / 6 / 6** for unlimited, time-only, volume-only and combined limits. The maximum includes two optional TrustTunnel routes. Each new Free donation uses one shared 50 GiB allowance without expiry. Telegram and public Free publishing remain separately configured.

## راه‌اندازی خودکار OpenVPN در ۲.۳.۴

از منوی **Maintenance → Update the panel** به‌روزرسانی کنید. بعد از پیام موفقیت، همان اشتراک خصوصی قبلی را در برنامه تازه کنید. پنل برای حساب‌های محلی نامحدود واجد شرایط، سرویس و مسیر اینترنت IPv4 را خودکار راه‌اندازی می‌کند. به ساخت فایل سرویس یا صدور دستی برای هر کاربر نیازی نیست.

پورت پیش‌فرض ۱۱۹۴ از نوع TCP است. دسترسی در فایروال شرکت میزبان و اتصال از شبکهٔ کاربر را جدا بررسی کنید. اگر راه‌اندازی در انتظار ماند، بخش **Doctor** را ببینید. پیش از ارتقا از پنل و پوشهٔ خصوصی OpenVPN جداگانه پشتیبان رمزگذاری‌شده بگیرید.

[راهنمای OpenVPN](https://github.com/msVPNco/rovunet-panel/blob/v2.3.4/docs/fa/openvpn.md) · [جدول شرایط حساب‌ها](https://github.com/msVPNco/rovunet-panel/blob/v2.3.4/docs/fa/access-233.md) · [راهنمای بات تلگرام](https://github.com/msVPNco/rovunet-panel/blob/v2.3.4/docs/fa/telegram.md)

## Verification

- [Source 1092695](https://github.com/msVPNco/rovunet-panel/commit/1092695e7c0284419405a68bb1714d9b89c8d98c). All 38 payloads matched the production Ed25519 manifest. The two additional files are the manifest and its detached signature.
- Signed fresh install and v2.3.3 menu updates with and without existing OpenVPN passed on Linux AMD64 and [native Linux ARM64](https://github.com/msVPNco/rovunet-panel/actions/runs/52557778291). Tests covered rejection of invalid signatures, credentials, saved URLs, SQLite usage, TLS, a new account and repeat updates.
- The install labs used isolated networks, private HTTPS and a systemd simulator running real processes. Separate AMD64 tests covered TUN, DNS, HTTPS, scoped IPv4 NAT, engine revocation and an actual systemd DNS router restart. The bundled `TEST-SCOPE.txt` describes the earlier build stage. These results record the subsequent signed checks.
- SHA-256 `RELEASE-MANIFEST.json` — `d00e62b013bab1380b41f85dfafaba2d33a901608fc5a8226e186f24c3b67600`
- SHA-256 `RELEASE-MANIFEST.sig` — `d021eafc95a712747e9fbce2821ad5f37dd3d613deccf53dde8c5a1f32b89488`

This signed functional update has [four open qualification items](https://github.com/msVPNco/rovunet-panel/blob/v2.3.4/docs/release-gates.json). Independent signing-key custody and verification, independent upstream builds and audit, full blank-host recovery, and physical client testing across providers remain outstanding. This release covers the server panel only.

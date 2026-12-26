#!/usr/bin/env python3
"""Verify an existing private feed and its supported live tunnels."""

import base64
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import time
from urllib.parse import parse_qs, urlsplit
import uuid


PROBE_URL = "https://example.com/"
MAX_FEED = 1 << 20
FEED_PATH = re.compile(r"/(?:v2/)?sub/[0-9a-f]{32}(?:\.windows)?\.json")


def decode(value):
    return base64.b64decode(value, validate=True).decode("utf-8")


def read_feed(url):
    parsed = urlsplit(url)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
            or parsed.query or parsed.fragment or not FEED_PATH.fullmatch(parsed.path)):
        raise ValueError("invalid test subscription URL")
    connection = http.client.HTTPSConnection(parsed.hostname, parsed.port or 443, timeout=10)
    try:
        connection.request("GET", parsed.path, headers={"Accept": "application/json"})
        response = connection.getresponse()
        if response.status != 200:
            raise ValueError("subscription HTTP request failed")
        raw = response.read(MAX_FEED + 1)
    finally:
        connection.close()
    if len(raw) > MAX_FEED:
        raise ValueError("subscription feed is too large")
    feed = json.loads(raw)
    if (not isinstance(feed, dict) or type(feed.get("version")) is not int
            or feed["version"] != 1 or not isinstance(feed.get("items"), list)):
        raise ValueError("unsupported subscription schema")
    items = feed["items"]
    if not 1 <= len(items) <= 64:
        raise ValueError("no testable subscription items")
    profile_ids = set()
    for item in items:
        if (not isinstance(item, dict) or not isinstance(item.get("id"), str) or not item["id"]
                or not isinstance(item.get("link"), str) or not item["link"]):
            raise ValueError("invalid subscription item")
        if item["id"] in profile_ids:
            raise ValueError("duplicate subscription item")
        profile_ids.add(item["id"])
    return parsed.hostname, items


def parse_vless(link):
    parsed = urlsplit(link)
    if parsed.scheme != "vless":
        return None
    query = parse_qs(parsed.query)

    def value(key, default=""):
        return query.get(key, [default])[0]

    if value("allowInsecure") not in ("", "0", "false"):
        return None
    security = value("security")
    transport = value("type", "tcp")
    if transport not in ("tcp", "raw", "ws", "xhttp"):
        return None
    host = value("host", parsed.hostname)
    sni = value("sni", host)
    if security == "reality" and transport in ("tcp", "raw", "xhttp"):
        outbound = vless_outbound(parsed.hostname, parsed.port or 443, parsed.username, transport,
                                  host, sni, value("path", "/"))
        stream = outbound["streamSettings"]
        del stream["tlsSettings"]
        stream["security"] = "reality"
        stream["realitySettings"] = {
            "serverName": sni, "fingerprint": value("fp", "chrome"),
            "publicKey": value("pbk"), "shortId": value("sid"),
        }
    elif security == "tls":
        outbound = vless_outbound(parsed.hostname, parsed.port or 443, parsed.username, transport,
                                  host, sni, value("path", "/"))
    else:
        return None
    flow = value("flow")
    if flow:
        if flow != "xtls-rprx-vision" or transport not in ("tcp", "raw"):
            return None
        outbound["settings"]["vnext"][0]["users"][0]["flow"] = flow
    return outbound


def parse_trojan(link):
    parsed = urlsplit(link)
    if parsed.scheme != "trojan":
        return None
    query = parse_qs(parsed.query)
    if (query.get("type", ["tcp"])[0] != "tcp"
            or query.get("security", ["tls"])[0] != "tls"
            or query.get("allowInsecure", ["0"])[0] not in ("0", "false")):
        return None
    if not parsed.hostname or not parsed.username or parsed.password is not None:
        raise ValueError("invalid Trojan profile")
    return {
        "protocol": "trojan",
        "settings": {"servers": [{
            "address": parsed.hostname, "port": parsed.port or 443, "password": parsed.username,
        }]},
        "streamSettings": {
            "network": "raw", "security": "tls",
            "tlsSettings": {"serverName": query.get("sni", [parsed.hostname])[0], "alpn": ["http/1.1"]},
        },
    }


def parse_ss2022(link):
    parsed = urlsplit(link)
    if parsed.scheme != "ss" or parsed.query or parsed.password is not None:
        return None
    encoded = parsed.username or ""
    auth = base64.b64decode(encoded + "=" * (-len(encoded) % 4), altchars=b"-_", validate=True)
    method, _, password = auth.decode("ascii").partition(":")
    key_sizes = {"2022-blake3-aes-128-gcm": 16, "2022-blake3-aes-256-gcm": 32}
    if method not in key_sizes:
        return None
    parts = password.split(":")
    if not 1 <= len(parts) <= 2 or any(
        len(base64.b64decode(part, validate=True)) != key_sizes[method] for part in parts
    ):
        raise ValueError("invalid Shadowsocks keys")
    if not parsed.hostname or not parsed.port:
        raise ValueError("invalid Shadowsocks endpoint")
    return {
        "protocol": "shadowsocks",
        "settings": {"servers": [{
            "address": parsed.hostname, "port": parsed.port, "method": method, "password": password,
        }]},
    }


def vless_outbound(address, port, user_id, transport, host, sni, path):
    if not address or not sni or not user_id or not 1 <= port <= 65535 or not path.startswith("/"):
        raise ValueError("invalid VLESS endpoint")
    settings = {"path": path}
    if host:
        settings["host"] = host
    return {
        "protocol": "vless",
        "settings": {"vnext": [{
            "address": address, "port": port,
            "users": [{"id": str(uuid.UUID(user_id)), "encryption": "none"}],
        }]},
        "streamSettings": {
            "network": "raw" if transport == "tcp" else transport, "security": "tls",
            "tlsSettings": {"serverName": sni, "fingerprint": "chrome"},
            **({transport + "Settings": settings} if transport in ("ws", "xhttp") else {}),
        },
    }


def proxy_request(proxy, auth=None, timeout=10):
    settings = "proxy = " + json.dumps(proxy) + "\n"
    if auth is not None:
        if any(ord(char) < 32 or ord(char) == 127 for char in auth):
            raise ValueError("invalid proxy credentials")
        settings += "proxy-user = " + json.dumps(auth, ensure_ascii=False) + "\n"
    result = subprocess.run(
        ["curl", "-q", "--config", "-", "--noproxy", "", "--connect-timeout", str(min(20, timeout)),
         "--max-time", str(timeout), "--max-filesize", "65536", "--fail", "--silent",
         "--output", os.devnull, "--write-out", "%{http_code}", PROBE_URL],
        input=settings, text=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        timeout=timeout + 3, check=False,
    )
    return result.returncode == 0 and result.stdout == "200"


def check_xray(xray, outbound):
    with socket.socket() as reservation, tempfile.TemporaryDirectory() as directory:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
        configuration = Path(directory) / "xray.json"
        configuration.write_text(json.dumps({
            "log": {"loglevel": "none"},
            "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "socks",
                          "settings": {"udp": False}}],
            "outbounds": [outbound],
        }))
        reservation.close()
        with subprocess.Popen([xray, "run", "-config", str(configuration)], stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL) as client:
            try:
                for _ in range(30):
                    if client.poll() is not None:
                        return False
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                            break
                    except OSError:
                        time.sleep(0.1)
                return proxy_request(f"socks5h://127.0.0.1:{port}")
            finally:
                if client.poll() is None:
                    client.terminate()
                    try:
                        client.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        client.kill()


def check_profile(link, authorized, xray):
    kind, separator, payload = link.partition("://")
    if not separator:
        raise ValueError("invalid link")
    outbound = None
    standard = link
    if kind in ("rovunet", "veyra", "slipnet"):
        fields = decode(payload).split("|")
        kind = fields[1]
        if kind == "naive":
            address, port = fields[3], int(fields[28])
            if address.lower() not in authorized or not 1 <= port <= 65535:
                return "out_of_scope", None
            return "naive", proxy_request(f"https://{address}:{port}", fields[29] + ":" + decode(fields[30]))
        if kind == "vless" and fields[63:65] == ["tls", "ws"]:
            outbound = vless_outbound(fields[66] or fields[3], int(fields[67]), fields[62],
                                      "ws", fields[3], fields[78] or fields[3], fields[65])
        elif kind == "xray":
            standard = decode(fields[84])
    if outbound is None and standard.startswith("ss://"):
        outbound = parse_ss2022(standard)
    elif outbound is None and standard.startswith("vless://"):
        outbound = parse_vless(standard)
    elif outbound is None and standard.startswith("trojan://"):
        outbound = parse_trojan(standard)
    if outbound is None:
        known = ("dnstt", "dnstt_ssh", "noizdns", "noizdns_ssh", "vaydns", "vaydns_ssh",
                 "soar", "soar_ssh", "ssh", "naive_ssh", "socks5", "wireguard",
                 "amneziawg", "hysteria2", "anytls", "tuic", "mieru", "trusttunnel", "xray")
        subtype = standard.partition("://")[0]
        return next((entry for entry in (subtype, kind) if entry in known), "unsupported"), None
    if outbound["protocol"] == "shadowsocks":
        name, settings_key = "ss2022", "servers"
    elif outbound["protocol"] == "trojan":
        name, settings_key = "trojan", "servers"
    else:
        name = "vless_" + outbound["streamSettings"]["security"]
        settings_key = "vnext"
    address = outbound["settings"][settings_key][0]["address"]
    if address.lower() not in authorized:
        return "out_of_scope", None
    return name, check_xray(xray, outbound)


def main(xray):
    try:
        url = os.environ.pop("TEST_SUBSCRIPTION_URL", "")
        server = str(ipaddress.IPv4Address(os.environ.pop("TEST_VPS_HOST", "")))
        feed_host, items = read_feed(url)
    except (ValueError, OSError, http.client.HTTPException):
        sys.exit("Subscription check failed. Verify the HTTPS URL of the existing test account.")
    print(f"feed_profiles={len(items)}", flush=True)
    passed = failed = skipped = 0
    for index, item in enumerate(items, start=1):
        try:
            kind, connected = check_profile(item["link"], {feed_host, server}, xray)
        except (ValueError, IndexError, OSError, subprocess.SubprocessError):
            kind, connected = "invalid_or_client_error", False
        if connected is None:
            skipped += 1
            result = "skipped"
        elif connected:
            passed += 1
            result = "passed"
        else:
            failed += 1
            result = "failed"
        print(f"profile={index} kind={kind} result={result}", flush=True)
    print(f"passed={passed} failed={failed} skipped={skipped}")
    return 0 if passed and not failed else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))

#!/usr/bin/env python3
"""Check the protocols beyond the first HTTPS subscription probe."""
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import configparser
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import runpy
import select
import socket
import subprocess
import sys
import tempfile
import time
from urllib.parse import parse_qs, unquote, urlsplit
import uuid

base = runpy.run_path(str(Path(__file__).with_name("vps-us-subscription-check.py")))
NATIVE = {
    "dnstt", "dnstt_ssh", "sayedns", "sayedns_ssh", "soar", "soar_ssh",
    "vaydns", "vaydns_ssh", "ssh", "naive_ssh",
}
AWG_NUMBERS = ("jc", "jmin", "jmax", "s1", "s2", "s3", "s4")
AWG_KEYS = AWG_NUMBERS + ("h1", "h2", "h3", "h4", "headerprotectionkey", "contentpaddingaddition")


def b64(value):
    return base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)


def profile_fields(link):
    scheme, _, payload = link.partition("://")
    if scheme not in ("rovunet", "veyra", "slipnet"):
        return None, link
    fields = b64(payload).decode("utf-8").split("|")
    if fields[0] != "33" or len(fields) != 88:
        raise ValueError("unsupported native wire version")
    credentials = json.loads(b64(fields[87]))
    for index, key in ((12, "socksUser"), (13, "socksPass"), (15, "sshUser"), (16, "sshPass")):
        fields[index] = credentials[key]
    return fields, b64(fields[84]).decode("utf-8") if fields[1] == "xray" else ""


def vps_host_key(vps, fingerprint):
    result = subprocess.run(
        ["ssh-keyscan", "-T", "6", "-p", "22", "-t", "ed25519", vps],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=9, check=True,
    )
    candidates = []
    for line in result.stdout.splitlines():
        fields = line.split()
        if len(fields) == 3 and fields[0] == vps and fields[1] == "ssh-ed25519":
            digest = base64.b64encode(hashlib.sha256(b64(fields[2])).digest()).decode().rstrip("=")
            if "SHA256:" + digest == fingerprint:
                candidates.append(fields[2])
    if len(candidates) != 1:
        raise ValueError("unexpected SSH host key")
    return candidates[0]


def dns_on_vps(domain, vps):
    result = subprocess.run(
        ["dig", "+short", "+time=2", "+tries=1", "NS", domain.rstrip(".") + "."],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=4, check=False,
    )
    for ns in result.stdout.splitlines():
        if not ns.endswith("."):
            continue
        try:
            if any(row[4][0] == vps for row in socket.getaddrinfo(ns, None, socket.AF_INET)):
                return True
        except socket.gaierror:
            continue
    return False


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def launch_mihomo(stack, engines, directory, outbound):
    port = free_port()
    name = outbound["type"]
    route = dict(outbound, name="rv-test")
    configuration = {
        "socks-port": port, "bind-address": "127.0.0.1", "allow-lan": False, "mode": "rule",
        "log-level": "silent", "proxies": [route], "rules": ["MATCH,rv-test"], "ipv6": False,
    }
    config = directory / "client.json"
    config.write_text(json.dumps(configuration), encoding="utf-8")
    process = stack.enter_context(subprocess.Popen(
        [engines["mihomo"], "-d", str(directory), "-f", str(config)],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    ))
    stack.callback(stop, process)
    for _ in range(35):
        if process.poll() is not None:
            return port, "client_start_failed"
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                return port, ""
        except OSError:
            time.sleep(0.1)
    return port, name + "_not_ready"


def stop(process):
    if process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=2)
    except subprocess.TimeoutExpired:
        process.kill()


def check_native(fields, engines, allowed, vps, host_key):
    kind = fields[1]
    if kind == "ssh":
        if (fields[19] or fields[3]).lower() not in allowed or fields[52]:
            return "out_of_scope"
    elif kind == "naive_ssh":
        if fields[3].lower() not in allowed:
            return "out_of_scope"
    elif not dns_on_vps(fields[3], vps):
        return "dns_delegation_unverified"

    with tempfile.TemporaryDirectory() as name, ExitStack() as stack:
        upstream = 0
        if kind == "naive_ssh":
            upstream, error = launch_mihomo(stack, engines, Path(name), {
                "type": "http", "server": fields[3], "port": int(fields[28]),
                "username": fields[29], "password": b64(fields[30]).decode("utf-8"),
                "tls": True, "sni": fields[3], "skip-cert-verify": False,
            })
            if error:
                return error
        port = free_port()
        process = stack.enter_context(subprocess.Popen(
            [engines["native"]], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, text=True,
        ))
        stack.callback(stop, process)
        process.stdin.write(json.dumps({
            "fields": fields, "port": port, "hostKey": host_key, "upstreamPort": upstream,
        }) + "\n")
        process.stdin.flush()
        if not select.select([process.stdout], [], [], 42)[0]:
            return "client_start_timeout"
        status = json.loads(process.stdout.readline())
        if status["state"] != "ready":
            return {
                "DNS_TUNNEL_FAILED": "dns_handshake_failed", "SSH_CONNECT_FAILED": "ssh_connect_failed",
                "SSH_HANDSHAKE_FAILED": "ssh_handshake_failed", "SSH_AUTH_FAILED": "ssh_auth_failed",
                "SSH_TRUST_REQUIRED": "ssh_identity_unverified", "SSH_KEY_CHANGED": "ssh_identity_unverified",
            }.get(status.get("error"), "client_start_failed")
        return "passed" if base["proxy_request"](f"socks5h://127.0.0.1:{port}", timeout=24) else "https_probe_failed"


def require_key(value):
    if len(b64(value)) != 32:
        raise ValueError("invalid WireGuard key")
    return value


def split_csv(value):
    return [part.strip() for part in value.split(",") if part.strip()]


def wireguard_core(link):
    if link.lower().startswith("wireguard://"):
        uri = urlsplit(link)
        config = {key: values[0] for key, values in parse_qs(uri.query).items()}
        config.update({"privatekey": unquote(uri.username or ""), "endpoint": uri.netloc.rsplit("@", 1)[-1]})
    else:
        document = configparser.ConfigParser(interpolation=None, inline_comment_prefixes=("#",))
        document.read_string(link)
        if set(document.sections()) != {"Interface", "Peer"}:
            raise ValueError("expected a single WireGuard peer")
        config = dict(document["Interface"]) | dict(document["Peer"])
    endpoint = urlsplit("udp://" + config["endpoint"])
    if not endpoint.hostname or not endpoint.port or endpoint.username or endpoint.path:
        raise ValueError("invalid WireGuard endpoint")
    outgoing = {
        "type": "wireguard", "server": endpoint.hostname, "port": endpoint.port,
        "private-key": require_key(config["privatekey"]), "public-key": require_key(config["publickey"]),
        "allowed-ips": split_csv(config["allowedips"]), "mtu": int(config.get("mtu", "1280")), "udp": True,
    }
    for value in split_csv(config["address"]):
        address = ipaddress.ip_interface(value)
        outgoing["ip" if address.version == 4 else "ipv6"] = value
    if config.get("presharedkey"):
        outgoing["pre-shared-key"] = require_key(config["presharedkey"])
    if config.get("persistentkeepalive"):
        outgoing["persistent-keepalive"] = int(config["persistentkeepalive"])
    if config.get("dns"):
        outgoing["dns"] = [str(ipaddress.ip_address(value)) for value in split_csv(config["dns"])]
        outgoing["remote-dns-resolve"] = True
    awg = {key: int(config[key]) if key in AWG_NUMBERS else config[key] for key in AWG_KEYS if key in config}
    if "headerprotectionkey" in awg:
        awg["header-protection-key"] = awg.pop("headerprotectionkey")
        if "contentpaddingaddition" in awg:
            awg["content-padding-addition"] = awg.pop("contentpaddingaddition")
        awg["version"] = 3
    if awg:
        outgoing["amnezia-wg-option"] = awg
    return ("amneziawg" if awg else "wireguard"), outgoing


def supplemental(link):
    if link.lower().startswith(("wireguard://", "[interface]")):
        return wireguard_core(link)
    uri = urlsplit(link)
    query = {key: values[0] for key, values in parse_qs(uri.query).items()}
    kind = {"hy2": "hysteria2", "mierus": "mieru"}.get(uri.scheme, uri.scheme)
    if kind not in ("hysteria2", "anytls", "tuic", "mieru", "trusttunnel"):
        return None
    if not uri.hostname or any(query.get(key, "0").lower() not in ("0", "false")
                               for key in ("insecure", "allowInsecure", "allow_insecure")):
        raise ValueError("invalid secure proxy endpoint")
    port = int(query["port"]) if kind == "mieru" else uri.port or 443
    if not 1 <= port <= 65535 or not uri.username:
        raise ValueError("invalid proxy endpoint or authentication")
    settings = {"type": kind, "server": uri.hostname, "port": port, "skip-cert-verify": False}
    if kind == "mieru":
        if query["protocol"] not in ("TCP", "UDP") or not uri.password:
            raise ValueError("invalid Mieru transport")
        settings.update({"transport": query["protocol"], "username": unquote(uri.username),
                         "password": unquote(uri.password)})
    else:
        settings["sni"] = query.get("sni", uri.hostname)
        if kind in ("tuic", "trusttunnel"):
            if not uri.password:
                raise ValueError("missing proxy password")
            settings["uuid" if kind == "tuic" else "username"] = unquote(uri.username)
            settings["password"] = unquote(uri.password)
        else:
            settings["password"] = unquote(uri.username)
        if kind == "trusttunnel":
            settings.update({"quic": query.get("quic", "false") == "true", "udp": True})
            if settings["quic"]:
                kind = "trusttunnel_quic"
        elif kind == "tuic":
            settings.update({"alpn": ["h3"], "udp-relay-mode": query.get("udp_relay_mode", "native"),
                             "congestion-controller": query.get("congestion_control", "bbr")})
        elif kind == "hysteria2" and query.get("obfs"):
            if query["obfs"] != "salamander" or not query.get("obfs-password"):
                raise ValueError("invalid Hysteria obfuscation parameters")
            settings["obfs"] = "salamander"
            settings["obfs-password"] = query["obfs-password"]
    return kind, settings


def extra_xray(link):
    uri = urlsplit(link)
    if uri.scheme not in ("vless", "ss"):
        return None
    query = parse_qs(uri.query)
    if uri.scheme == "vless":
        encryption = query.get("encryption", ["none"])[0]
        if (not encryption.startswith("mlkem768x25519plus.") or query.get("security") != ["none"]
                or query.get("type") != ["tcp"]):
            return None
        return "vless_encryption", {
            "protocol": "vless", "settings": {"vnext": [{
                "address": uri.hostname, "port": uri.port or 443,
                "users": [{"id": str(uuid.UUID(uri.username)), "encryption": encryption}],
            }]},
            "streamSettings": {"network": "raw", "security": "none"},
        }
    if uri.query or uri.password is not None:
        return None
    auth = b64(uri.username or "").decode("ascii")
    method, _, password = auth.partition(":")
    if method != "chacha20-ietf-poly1305" or not password or not uri.port:
        return None
    return "ss_aead", {"protocol": "shadowsocks", "settings": {"servers": [{
        "address": uri.hostname, "port": uri.port, "method": method, "password": password,
    }]}}


def probe(number, link, engines, allowed, vps, host_key):
    kind = "unsupported"
    try:
        fields, link = profile_fields(link)
        if fields and fields[1] in NATIVE:
            kind = fields[1]
            return number, kind, check_native(fields, engines, allowed, vps, host_key)
        xray = extra_xray(link)
        if xray:
            kind, config = xray
            target = config["settings"]["vnext" if kind == "vless_encryption" else "servers"][0]["address"]
            if not target or target.lower() not in allowed:
                return number, kind, "out_of_scope"
            return number, kind, "passed" if base["check_xray"](engines["xray"], config) else "https_probe_failed"
        core = supplemental(link)
        if core is None:
            return number, kind, "unsupported"
        kind, config = core
        if config["server"].lower() not in allowed:
            return number, kind, "out_of_scope"
        with tempfile.TemporaryDirectory() as name, ExitStack() as stack:
            port, error = launch_mihomo(stack, engines, Path(name), config)
            if error:
                return number, kind, error
            return number, kind, "passed" if base["proxy_request"](f"socks5h://127.0.0.1:{port}") else "https_probe_failed"
    except (ValueError, KeyError, TypeError, IndexError, OSError, subprocess.SubprocessError,
            configparser.Error):
        return number, kind, "invalid_profile_or_client_error"


def main():
    try:
        url = os.environ.pop("TEST_SUBSCRIPTION_URL")
        vps = str(ipaddress.IPv4Address(os.environ.pop("TEST_VPS_HOST")))
        fingerprint = os.environ.pop("TEST_SSH_FINGERPRINT")
        feed_host, profiles = base["read_feed"](url)
        host_key = vps_host_key(vps, fingerprint)
    except (ValueError, KeyError, OSError, subprocess.SubprocessError):
        sys.exit("Could not verify the private test feed or the VPS SSH identity.")
    remaining = (6, 7, 8, 9, 10, 11, 12, 15, 17, 19, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30)
    if len(profiles) != 30:
        sys.exit("The subscription membership changed. Review the current baseline before retesting.")
    engines = dict(zip(("xray", "native", "mihomo"), sys.argv[1:], strict=True))
    with ThreadPoolExecutor(max_workers=4) as executor:
        tasks = [executor.submit(probe, idx, profiles[idx - 1]["link"], engines,
                                 {feed_host, vps}, vps, host_key) for idx in remaining]
        results = []
        for task in tasks:
            index, kind, outcome = task.result()
            print(f"profile={index} kind={kind} result={outcome}", flush=True)
            results.append((index, kind, outcome))
    passed = sum(outcome == "passed" for _, _, outcome in results)
    print(f"profiles_checked={len(results)} passed={passed} not_passed={len(results) - passed}")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())

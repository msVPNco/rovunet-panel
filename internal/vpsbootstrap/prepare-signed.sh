#!/bin/bash
# This script is sent over the already-verified SSH session, never fetched
# from the VPS or constructed from operator input. It creates no account.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
umask 077
fail() { printf '%s\n' 'VPS signed-binary preparation refused or failed' >&2; exit 1; }
[[ $EUID -eq 0 && $(uname -s) == Linux && -d /run/systemd/system ]] || fail
case "$(uname -m)" in
  x86_64) expected=172578c07ecc06d87b4015004b7c0df78cd07ba9cabc2007ae7c6df4c78303bd ;;
  aarch64) expected=6230b9d76bbc6c25aabf2eaba40eef6f6d6f51f347380d7c98b71b4a5f555648 ;;
  *) fail ;;
esac
for tool in curl python3 openssl sha256sum flock mktemp stat; do command -v "$tool" >/dev/null || fail; done

# Recognize only the exact, private journal produced by the pinned installer.
# An unknown existing installation is never passed to install.sh (even --no-run).
state() {
  python3 - "$expected" <<'PY'
import hashlib, json, os, stat, sys
expected = sys.argv[1]
def stop():
    sys.exit(1)
def exists(p):
    return os.path.lexists(p)
for p in ("/etc/rovunet", "/etc/slipgate", "/var/lib/rovunet",
          "/var/lib/slipgate", "/var/lib/rovunet-quota", "/var/lib/slipgate-quota",
          "/usr/local/bin/slipgate", "/usr/local/bin/slipgate.bak",
          "/usr/local/bin/rovunet.bak"):
    if exists(p):
        stop()
for p in ("/usr/local", "/usr/local/bin", "/root"):
    st = os.lstat(p)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
        stop()
receipt = "/usr/local/bin/.rovunet-install-state.json"
dest = "/usr/local/bin/rovunet"
if not exists(receipt):
    if exists(dest):
        stop()
    print("fresh")
    sys.exit(0)
try:
    st = os.lstat(receipt)
    if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or stat.S_IMODE(st.st_mode) != 0o600 or st.st_size > 1024:
        stop()
    with open(receipt, "rb") as f:
        def unique(items):
            result = {}
            for k, v in items:
                if k in result:
                    stop()
                result[k] = v
            return result
        r = json.loads(f.read(1025), object_pairs_hook=unique)
    if r != {"schema": 1, "phase": "verified-before-replace", "tag": "v2.2.4", "sha256": expected, "backup": None}:
        stop()
    if not exists(dest):
        print("interrupted")
        sys.exit(0)
    st = os.lstat(dest)
    if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or stat.S_IMODE(st.st_mode) != 0o755:
        stop()
    with open(dest, "rb") as f:
        h = hashlib.sha256()
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
        digest = h.hexdigest()
    if digest != expected:
        stop()
    print("prepared")
except (OSError, ValueError, TypeError):
    stop()
PY
}

# Refuse any unknown prior state before creating even a transient lock.
before=$(state) || fail
lock=/run/rovunet-vps-bootstrap
if [[ ! -e "$lock" && ! -L "$lock" ]]; then
  mkdir -m 0700 -- "$lock" || fail
fi
[[ -d "$lock" && ! -L "$lock" && $(stat -c '%u:%a' -- "$lock") == 0:700 ]] || fail
exec 9< "$lock"
flock -n 9 || fail
before=$(state) || fail
if [[ $before == prepared ]]; then
  printf 'already-prepared\n'
  exit 0
fi
[[ $before == fresh || $before == interrupted ]] || fail

tmp=$(mktemp -d /root/.rovunet-vps-bootstrap.XXXXXXXX) || fail
trap 'rm -rf -- "$tmp"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP
if ! curl --proto '=https' --proto-redir '=https' --tlsv1.2 --fail --silent --show-error --location \
    --max-filesize 11741 --retry 1 --connect-timeout 15 --max-time 120 \
    --output "$tmp/install.sh" \
    https://github.com/msVPNco/rovunet-panel/releases/download/v2.2.4/install.sh >/dev/null 2>&1; then
  fail
fi
[[ $(wc -c < "$tmp/install.sh") -eq 11741 ]] || fail
printf '9df86fa26933dd4c92e0f44ad634d70b7ad5adde7582c3d1fbc13b7148528040  %s\n' "$tmp/install.sh" | sha256sum -c --status || fail
# The existing released installer authenticates the manifest against its
# compiled production root, verifies binary digest and ELF, and journals
# the atomic replacement. Never execute the installed panel in this stage.
if ! env -i PATH="$PATH" LC_ALL=C HOME=/root ROVUNET_REPO=msVPNco/rovunet-panel \
    ROVUNET_RELEASE_TAG=v2.2.4 /bin/bash --noprofile --norc "$tmp/install.sh" --no-run >/dev/null 2>&1; then
  fail
fi
[[ $(state) == prepared ]] || fail
printf 'prepared\n'

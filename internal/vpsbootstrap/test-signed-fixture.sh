#!/bin/bash
# CI only: all write-sensitive installation paths are private tmpfs mounts.
# Invoke inside sudo unshare --mount --fork, never on a production host.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
script=$(realpath "$1")
[[ $EUID -eq 0 && $(readlink /proc/self/ns/mnt) != "$(readlink /proc/1/ns/mnt)" ]]
resolv_target=$(readlink -f /etc/resolv.conf)
resolv_contents=$(cat /etc/resolv.conf)
mount --make-rprivate /
mount -t tmpfs -o mode=0755,size=160m tmpfs /usr/local/bin
mount -t tmpfs -o mode=0700,size=64m tmpfs /root
mount -t tmpfs -o mode=0755,size=16m tmpfs /var/lib
mount -t tmpfs -o mode=0755,size=16m tmpfs /run
mkdir -p /run/systemd/system
# Preserve only the runner's DNS resolver data if /etc/resolv.conf points into /run.
if [[ $resolv_target == /run/* ]]; then
  mkdir -p "$(dirname "$resolv_target")"
  printf '%s\n' "$resolv_contents" > "$resolv_target"
fi
dest=/usr/local/bin/rovunet
journal=/usr/local/bin/.rovunet-install-state.json
case "$(uname -m)" in
  x86_64) sha=172578c07ecc06d87b4015004b7c0df78cd07ba9cabc2007ae7c6df4c78303bd ;;
  aarch64) sha=6230b9d76bbc6c25aabf2eaba40eef6f6d6f51f347380d7c98b71b4a5f555648 ;;
  *) exit 1 ;;
esac
run() { env -i PATH="$PATH" LC_ALL=C HOME=/root /bin/bash --noprofile --norc "$script"; }
refuse() {
  if run; then echo "unexpected success: $1" >&2; exit 1; fi
  printf 'PASS refused: %s\n' "$1"
}
empty_state() { [[ ! -e "$dest" && ! -L "$dest" && ! -e "$journal" && ! -L "$journal" ]]; }
# Existing executable and symlink must be preserved, not repaired or upgraded.
printf 'existing fixture\n' > "$dest"
refuse "unrelated existing executable"
[[ $(cat "$dest") == 'existing fixture' && ! -e "$journal" ]]
rm "$dest"
printf 'sentinel\n' > /root/sentinel
ln -s /root/sentinel "$dest"
refuse "existing symlink"
[[ -L "$dest" && $(cat /root/sentinel) == sentinel ]]
rm "$dest"

# Network and script-tamper tests replace curl only within this mount namespace.
realcurl=$(command -v curl)
cp "$realcurl" /root/curl.real
cat >/root/curl-fail <<'SH'
#!/bin/bash
exit 9
SH
chmod 700 /root/curl-fail
mount --bind /root/curl-fail "$realcurl"
refuse "download failure"
empty_state
umount "$realcurl"

cat >/root/curl-tamper <<'SH'
#!/bin/bash
set -eu
while [[ $# -gt 0 ]]; do
  if [[ $1 == --output ]]; then
    head -c 11741 /dev/zero > "$2"
    exit 0
  fi
  shift
done
exit 1
SH
chmod 700 /root/curl-tamper
mount --bind /root/curl-tamper "$realcurl"
refuse "installer digest mismatch"
empty_state
umount "$realcurl"

# The trusted release installer itself must refuse a bad manifest signature.
cat >/root/curl-bad-signature <<'SH'
#!/bin/bash
set -eu
out=
for ((i=1;i<=$#;i++)); do
  if [[ ${!i} == --output ]]; then
    j=$((i+1)); out=${!j}
  fi
done
for arg in "$@"; do
  if [[ $arg == https://github.com/msVPNco/rovunet-panel/releases/download/v2.2.4/RELEASE-MANIFEST.sig ]]; then
    [[ -n $out ]]
    head -c 64 /dev/zero > "$out"
    touch /root/signature-fixture-hit
    exit 0
  fi
done
exec /root/curl.real "$@"
SH
chmod 700 /root/curl-bad-signature
mount --bind /root/curl-bad-signature "$realcurl"
refuse "invalid release signature"
[[ -f /root/signature-fixture-hit ]]
empty_state
umount "$realcurl"

# Exact official bytes, actual signature verification and install.sh --no-run.
[[ $(run) == prepared ]]
printf '%s  %s\n' "$sha" "$dest" | sha256sum --check
[[ -f "$journal" && $(stat -c '%a' "$journal") == 600 ]]
[[ ! -e /etc/rovunet && ! -e /var/lib/rovunet && ! -e /usr/local/bin/rovunet.bak ]]
journal_before=$(sha256sum "$journal")
binary_before=$(stat -c '%i:%Y' "$dest")
[[ $(run) == already-prepared ]]
[[ $(sha256sum "$journal") == "$journal_before" && $(stat -c '%i:%Y' "$dest") == "$binary_before" ]]
echo "PASS signed binary and byte-preserving retry: $(uname -m)"

# Simulate interruption after the exact receipt exists but before rename.
# No user config exists; the upstream installer archives the private receipt.
rm "$dest"
[[ $(run) == prepared ]]
printf '%s  %s\n' "$sha" "$dest" | sha256sum --check
[[ ! -e /etc/rovunet && ! -e /var/lib/rovunet && ! -e /usr/local/bin/rovunet.bak ]]
echo "PASS interrupted verified receipt recovery: $(uname -m)"

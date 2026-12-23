#!/bin/bash
# Never operate on a real /root; invoke only in a dedicated mount namespace.
set -euo pipefail
script=$(realpath "$1")
[[ $EUID -eq 0 && $(readlink /proc/self/ns/mnt) != "$(readlink /proc/1/ns/mnt)" ]]
mount --make-rprivate /
mount -t tmpfs -o mode=0700,size=16m tmpfs /root
umask 077
ssh-keygen -q -t ed25519 -N '' -f /root/old
ssh-keygen -q -t ed25519 -N '' -f /root/manager
ssh-keygen -q -t ed25519 -N '' -f /root/other
key=$(awk '{print $2}' /root/manager.pub)
other=$(awk '{print $2}' /root/other.pub)
run() { { printf "RV_KEY='%s'\n" "$1"; cat "$script"; } | env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C HOME=/root /bin/bash --noprofile --norc -s; }
# Existing file content must survive byte-for-byte, and retry must not rewrite.
mkdir -m 700 /root/.ssh
cp /root/old.pub /root/.ssh/authorized_keys
chmod 600 /root/.ssh/authorized_keys
cp /root/.ssh/authorized_keys /root/expected
printf 'restrict,command="/usr/local/bin/rovunet nodes agent" ssh-ed25519 %s rovunet-node-management\n' "$key" >> /root/expected
[[ $(run "$key") == installed ]]
cmp /root/expected /root/.ssh/authorized_keys
[[ $(stat -c '%a:%u' /root/.ssh/authorized_keys) == 600:0 ]]
before=$(stat -c '%i:%Y' /root/.ssh/authorized_keys)
[[ $(run "$key") == already-installed ]]
[[ $(stat -c '%i:%Y' /root/.ssh/authorized_keys) == "$before" ]]
refuse() { if run "$1"; then echo "unexpected key operation success" >&2; exit 1; fi; }
refuse "$other"
refuse 'invalid'
cmp /root/expected /root/.ssh/authorized_keys
# An unrestricted copy of our key may not be silently accepted or replaced.
cp /root/manager.pub /root/.ssh/authorized_keys
refuse "$key"
cmp /root/manager.pub /root/.ssh/authorized_keys
chmod 644 /root/.ssh/authorized_keys
refuse "$key"
cmp /root/manager.pub /root/.ssh/authorized_keys
rm /root/.ssh/authorized_keys
printf 'sentinel\n' >/root/sentinel
ln -s /root/sentinel /root/.ssh/authorized_keys
refuse "$key"
[[ -L /root/.ssh/authorized_keys && $(cat /root/sentinel) == sentinel ]]
rm /root/.ssh/authorized_keys
rm /root/.ssh/.rovunet-management.lock
rmdir /root/.ssh
mkdir -m 700 /root/foreign
ln -s /root/foreign /root/.ssh
refuse "$key"
[[ -L /root/.ssh && ! -e /root/foreign/authorized_keys ]]
rm /root/.ssh
[[ $(run "$key") == installed ]]
[[ $(wc -l </root/.ssh/authorized_keys) == 1 ]]
echo "PASS restricted key, private permissions, byte-preserving retry and unsafe-state refusals"

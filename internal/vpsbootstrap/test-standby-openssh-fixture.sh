#!/bin/bash
# Test only: real OpenSSH + actual unsigned candidate inside isolated mount/net.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
panel=$(realpath "$1")
testbin=$(realpath "$2")
[[ $EUID -eq 0 && $(readlink /proc/self/ns/mnt) != "$(readlink /proc/1/ns/mnt)" &&
   $(readlink /proc/self/ns/net) != "$(readlink /proc/1/ns/net)" ]]
mount --make-rprivate /
mount -t tmpfs -o mode=0700,size=32m tmpfs /root
mount -t tmpfs -o mode=0755,size=256m tmpfs /usr/local/bin
mount -t tmpfs -o mode=0755,size=64m tmpfs /var/lib
mount -t tmpfs -o mode=0755,size=16m tmpfs /run
ip link set lo up
umask 077
mkdir -p /run/sshd /root/.ssh
chmod 755 /run/sshd
chmod 700 /root/.ssh
touch /root/.ssh/authorized_keys
# Unlocked *fixture-only* root account, key-only SSH. The host shadow is untouched.
awk -F: 'BEGIN{OFS=":"} $1=="root"{$2="x"} {print}' /etc/shadow >/root/fixture-shadow
chmod 600 /root/fixture-shadow
mount --bind /root/fixture-shadow /etc/shadow
for name in host wrong-host transport wrong-key; do
  ssh-keygen -q -t ed25519 -N '' -f "/root/standby-$name"
done
install -m 0755 "$panel" /usr/local/bin/rovunet
cat >/root/sshd_config <<'CFG'
Port 22222
ListenAddress 127.0.0.1
HostKey /root/standby-host
PidFile /run/sshd-fixture.pid
AuthorizedKeysFile /root/.ssh/authorized_keys
StrictModes yes
PermitRootLogin prohibit-password
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
AllowTcpForwarding yes
AllowAgentForwarding yes
PermitTTY yes
LogLevel ERROR
CFG
/usr/sbin/sshd -t -f /root/sshd_config
/usr/sbin/sshd -D -e -f /root/sshd_config >/root/sshd.log 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true' EXIT
for i in {1..50}; do
  kill -0 "$pid"
  if (echo >/dev/tcp/127.0.0.1/22222) 2>/dev/null; then break; fi
  sleep 0.1
done
if ! ROVUNET_ISOLATED_STANDBY_SSH=1 timeout 100s "$testbin" -test.run '^TestStandbyRestrictedOpenSSHFixture$' -test.v; then
  cat /root/sshd.log >&2
  exit 1
fi
echo 'PASS actual restricted OpenSSH checkpoint/ACK, pins, retry, escrow and no shell/PTY/forwarding'

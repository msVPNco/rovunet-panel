#!/usr/bin/env bash
# CI-only disposable root fixture, with private mount and network namespaces.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
candidate=$(realpath "$1")
testbin=$(realpath "$2")
[[ $EUID -eq 0 && $(readlink /proc/self/ns/mnt) != "$(readlink /proc/1/ns/mnt)" &&
   $(readlink /proc/self/ns/net) != "$(readlink /proc/1/ns/net)" ]]
mount --make-rprivate /
mount -t tmpfs -o mode=0700,size=32m tmpfs /root
mount -t tmpfs -o mode=0755,size=300m tmpfs /usr/local/bin
mount -t tmpfs -o mode=0755,size=32m tmpfs /var/lib
mount -t tmpfs -o mode=0755,size=16m tmpfs /run
mount -t tmpfs -o mode=0755,size=8m tmpfs /etc/systemd/system
ip link set lo up
umask 077
mkdir -p /run/sshd /run/systemd/system
chmod 755 /run/sshd
# Fixed fixture-only password, never an owner credential; shadow is private.
hash=$(openssl passwd -6 rovunet-fixture-only-password)
awk -F: -v password="$hash" 'BEGIN{OFS=":"} $1=="root"{$2=password} {print}' /etc/shadow >/root/fixture-shadow
chmod 600 /root/fixture-shadow
mount --bind /root/fixture-shadow /etc/shadow
ssh-keygen -q -t ed25519 -N '' -f /root/host
cat >/root/sshd_config <<'CFG'
Port 22224
ListenAddress 127.0.0.1
HostKey /root/host
PidFile /run/sshd-fixture.pid
PermitRootLogin yes
PubkeyAuthentication no
PasswordAuthentication yes
KbdInteractiveAuthentication no
UsePAM no
AllowTcpForwarding no
AllowAgentForwarding no
PermitTTY no
LogLevel VERBOSE
CFG
/usr/sbin/sshd -t -f /root/sshd_config
/usr/sbin/sshd -D -e -f /root/sshd_config >/root/sshd.log 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true' EXIT
for i in {1..50}; do
  kill -0 "$pid"
  if (echo >/dev/tcp/127.0.0.1/22224) 2>/dev/null; then break; fi
  sleep 0.1
done
if ! ROVUNET_NATIVE_CANDIDATE_FIXTURE="$candidate" timeout 210s "$testbin" -test.run '^TestNativeCandidateActualSSHFixture$' -test.v -test.count=1; then
  cat /root/sshd.log >&2
  exit 1
fi
echo "PASS actual password SSH candidate transfer and journal: $(uname -m)"

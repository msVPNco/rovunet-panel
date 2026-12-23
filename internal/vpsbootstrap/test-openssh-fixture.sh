#!/bin/bash
# Test only: mount AND network namespaces, no host SSH daemon or real root keys.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
script=$(realpath "$1")
testbin=$(realpath "$2")
[[ $EUID -eq 0 && $(readlink /proc/self/ns/mnt) != "$(readlink /proc/1/ns/mnt)" &&
   $(readlink /proc/self/ns/net) != "$(readlink /proc/1/ns/net)" ]]
mount --make-rprivate /
mount -t tmpfs -o mode=0700,size=32m tmpfs /root
mount -t tmpfs -o mode=0755,size=16m tmpfs /usr/local/bin
mount -t tmpfs -o mode=0755,size=16m tmpfs /run
ip link set lo up
umask 077
mkdir -p /run/sshd
chmod 755 /run/sshd
# OpenSSH with UsePAM=no rejects locked root accounts. Modify a private
# shadow copy only, so no change leaks to the Actions host's account.
awk -F: 'BEGIN{OFS=":"} $1=="root"{$2="x"} {print}' /etc/shadow >/root/fixture-shadow
chmod 600 /root/fixture-shadow
mount --bind /root/fixture-shadow /etc/shadow
ssh-keygen -q -t ed25519 -N '' -f /root/host
ssh-keygen -q -t ed25519 -N '' -f /root/wrong_host
ssh-keygen -q -t ed25519 -N '' -f /root/management
ssh-keygen -q -t ed25519 -N '' -f /root/wrong_key
key=$(awk '{print $2}' /root/management.pub)
{ printf "RV_KEY='%s'\n" "$key"; cat "$script"; } | env -i PATH="$PATH" LC_ALL=C HOME=/root /bin/bash --noprofile --norc -s
printf '[127.0.0.1]:22222 %s\n' "$(awk '{print $1" "$2}' /root/host.pub)" >/root/known_hosts
printf '[127.0.0.1]:22222 %s\n' "$(awk '{print $1" "$2}' /root/wrong_host.pub)" >/root/wrong_hosts
# This is a deliberately tiny fixture command, not the production agent.
# The separate signed-readiness tests check the real protocol.
cat >/usr/local/bin/rovunet <<'SH'
#!/bin/bash
set -euo pipefail
[[ $# -eq 2 && $1 == nodes && $2 == agent ]]
printf 'rv-fixture-agent:'
cat
SH
chmod 755 /usr/local/bin/rovunet
cat >/root/sshd_config <<'CFG'
Port 22222
ListenAddress 127.0.0.1
HostKey /root/host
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
LogLevel VERBOSE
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
if ! ROVUNET_ISOLATED_SSHD=1 timeout 90s "$testbin" -test.run '^TestSharedQuotaOpenSSHFixture$' -test.v; then
  cat /root/sshd.log >&2
  exit 1
fi
echo 'PASS actual OpenSSH forced command, key-only pin, no PTY and no forwarding'

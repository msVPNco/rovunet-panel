#!/bin/bash
# Test only: real OpenSSH + actual unsigned candidate inside isolated mount/net.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
panel=$(realpath "$1")
testbin=$(realpath "$2")
test_pattern=${3:-'^TestStandbyRestrictedOpenSSHFixture$'}
[[ $EUID -eq 0 && $(readlink /proc/self/ns/mnt) != "$(readlink /proc/1/ns/mnt)" &&
   $(readlink /proc/self/ns/net) != "$(readlink /proc/1/ns/net)" ]]
mount --make-rprivate /
mount -t tmpfs -o mode=0700,size=32m tmpfs /root
mount -t tmpfs -o mode=0755,size=256m tmpfs /usr/local/bin
mount -t tmpfs -o mode=0755,size=64m tmpfs /var/lib
mount -t tmpfs -o mode=0755,size=16m tmpfs /run
ip link set lo up
umask 077
if [[ ${4:-} == node-custody ]]; then
  # The actual node CLI reads /etc/rovunet/config.json. Give this fixture
  # its own /etc; copy only public user/group lookup metadata required
  # by sshd, and use synthetic shadow and a completely private config.
  cp /etc/passwd /root/node-fixture-passwd
  cp /etc/group /root/node-fixture-group
  mount -t tmpfs -o mode=0755,size=16m tmpfs /etc
  install -m 0644 /root/node-fixture-passwd /etc/passwd
  install -m 0644 /root/node-fixture-group /etc/group
  printf '%s\n' 'root:x:20000:0:99999:7:::' 'sshd:!:20000:0:99999:7:::' >/etc/shadow
  printf '%s\n' 'passwd: files' 'group: files' 'shadow: files' 'hosts: files dns' >/etc/nsswitch.conf
  install -d -m 0755 /etc/ssh /etc/rovunet
fi
mkdir -p /run/sshd /root/.ssh
chmod 755 /run/sshd
chmod 700 /root/.ssh
touch /root/.ssh/authorized_keys
# Unlocked *fixture-only* root account, key-only SSH. The host shadow is untouched.
# node-custody already has a synthetic shadow on its private /etc tmpfs.
# Do not invoke awk there: /usr/bin/awk resolves via /etc/alternatives,
# intentionally absent in this synthetic /etc.
if [[ ${4:-} == node-custody ]]; then
  chmod 600 /etc/shadow
else
  awk -F: 'BEGIN{OFS=":"} $1=="root"{$2="x"} {print}' /etc/shadow >/root/fixture-shadow
  chmod 600 /root/fixture-shadow
  mount --bind /root/fixture-shadow /etc/shadow
fi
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
if [[ ${4:-} == node-custody ]]; then
  cat >>/root/sshd_config <<'CFG'
Match User root
    AuthorizedKeysFile /root/.ssh/authorized_keys /etc/ssh/rovunet-successor-node-authorized_keys
    PasswordAuthentication no
    KbdInteractiveAuthentication no
CFG
fi
if [[ ${4:-} == dedicated || ${4:-} == dedicated-multi ]]; then
  # Synthetic account and SSH configuration visible only inside this mount
  # namespace. No host account, authorized_keys or sshd change.
  if getent passwd rovunet-standby >/dev/null || getent passwd rovunet-genesis >/dev/null || getent passwd 61993 >/dev/null || getent group 61993 >/dev/null || getent passwd 61994 >/dev/null || getent group 61994 >/dev/null; then exit 1; fi
  { cat /etc/passwd; printf '%s\n' 'rovunet-standby:x:61993:61993:Fixture standby:/var/lib/rovunet/standby-home:/bin/sh' 'rovunet-genesis:x:61994:61994:Fixture genesis:/var/lib/rovunet/genesis-home:/bin/sh'; } >/root/fixture-passwd
  { cat /etc/group; printf '%s\n' 'rovunet-standby:x:61993:' 'rovunet-genesis:x:61994:'; } >/root/fixture-group
  { cat /etc/shadow; printf '%s\n' 'rovunet-standby:x:20000:0:99999:7:::' 'rovunet-genesis:x:20000:0:99999:7:::'; } >/root/dedicated-shadow
  chmod 644 /root/fixture-passwd /root/fixture-group
  chmod 600 /root/dedicated-shadow
  mount --bind /root/fixture-passwd /etc/passwd
  mount --bind /root/fixture-group /etc/group
  mount --bind /root/dedicated-shadow /etc/shadow
  mount -t tmpfs -o mode=0755,size=4m tmpfs /etc/ssh
  install -d -m 0755 /var/lib/rovunet /var/lib/rovunet/standby-home
  install -d -m 0700 -o 61993 -g 61993 /var/lib/rovunet/standby-receiver
  install -d -m 0755 /var/lib/rovunet/genesis-home
  install -d -m 0700 -o 61994 -g 61994 /var/lib/rovunet/standby-genesis-receiver
  cat >>/root/sshd_config <<'CFG'
Match User rovunet-standby
    AuthorizedKeysFile /etc/ssh/rovunet-standby-authorized_keys
    PasswordAuthentication no
    KbdInteractiveAuthentication no
Match User rovunet-genesis
    AuthorizedKeysFile /etc/ssh/rovunet-genesis-authorized_keys
    PasswordAuthentication no
    KbdInteractiveAuthentication no
CFG
fi
# Two independent actual node agent hosts: separate mount namespaces,
# private /etc and node stores, distinct sshd host keys and restricted keys.
# They share only the isolated loopback network and the fixture binary.
node_pids=()
pid=""
trap 'for child in "${node_pids[@]}" ${pid:+"$pid"}; do kill "$child" 2>/dev/null || true; done; for child in "${node_pids[@]}" ${pid:+"$pid"}; do wait "$child" 2>/dev/null || true; done' EXIT
unset ROVUNET_ISOLATED_STANDBY_MULTI
if [[ ${4:-} == dedicated-multi ]]; then
  install -d -m 0700 /var/lib/rovunet-quota
  for n in 1 2; do
    base="/root/fixture-node-$n"
    port=$((22222+n))
    install -d -m 0700 "$base" "$base/quota" "$base/ssh-home"
    install -d -m 0755 "$base/etc" "$base/etc/ssh" "$base/etc/rovunet"
    install -m 0644 /etc/passwd "$base/etc/passwd"
    install -m 0644 /etc/group "$base/etc/group"
    printf '%s\n' 'root:x:20000:0:99999:7:::' 'sshd:!:20000:0:99999:7:::' >"$base/etc/shadow"
    printf '%s\n' 'passwd: files' 'group: files' 'shadow: files' 'hosts: files dns' >"$base/etc/nsswitch.conf"
    for role in host legacy; do
      ssh-keygen -q -t ed25519 -N '' -f "$base/$role"
    done
    printf 'restrict,command="/usr/local/bin/rovunet nodes agent" ' >"$base/ssh-home/authorized_keys"
    cat "$base/legacy.pub" >>"$base/ssh-home/authorized_keys"
    cat >"$base/sshd_config" <<CFG
Port $port
ListenAddress 127.0.0.1
HostKey $base/host
PidFile /run/sshd-node-$n.pid
AuthorizedKeysFile /root/.ssh/authorized_keys /etc/ssh/rovunet-successor-node-authorized_keys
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
    unshare --mount --propagation private -- /bin/bash -ec '
      mount --bind "$1/etc" /etc
      mount --bind "$1/quota" /var/lib/rovunet-quota
      mount --bind "$1/ssh-home" /root/.ssh
      /usr/sbin/sshd -t -f "$1/sshd_config"
      exec /usr/sbin/sshd -D -e -f "$1/sshd_config"
    ' fixture-node "$base" >"$base/sshd.log" 2>&1 &
    node_pids+=("$!")
    printf '%s\n' "$!" >"$base/pid"
  done
fi
/usr/sbin/sshd -t -f /root/sshd_config
/usr/sbin/sshd -D -e -f /root/sshd_config >/root/sshd.log 2>&1 &
pid=$!
for i in {1..50}; do
  kill -0 "$pid"
  if (echo >/dev/tcp/127.0.0.1/22222) 2>/dev/null; then break; fi
  sleep 0.1
done
if [[ ${4:-} == dedicated-multi ]]; then
  for n in 1 2; do
    base="/root/fixture-node-$n"
    port=$((22222+n))
    for i in {1..50}; do
      kill -0 "${node_pids[n-1]}"
      if (echo >/dev/tcp/127.0.0.1/"$port") 2>/dev/null; then break; fi
      sleep 0.1
    done
  done
  export ROVUNET_ISOLATED_STANDBY_MULTI=1
fi
limit=100s
if [[ ${4:-} == dedicated-multi ]]; then limit=160s; fi
if ! ROVUNET_ISOLATED_STANDBY_SSH=1 timeout "$limit" "$testbin" -test.run "$test_pattern" -test.v; then
  cat /root/sshd.log >&2
  if [[ ${4:-} == dedicated-multi ]]; then cat /root/fixture-node-{1,2}/sshd.log >&2; fi
  exit 1
fi
echo "PASS isolated OpenSSH fixture: $test_pattern"

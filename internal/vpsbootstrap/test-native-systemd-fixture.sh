#!/usr/bin/env bash
# Disposable GitHub-hosted VM only. No externally routed network, owner
# credentials, signing key, public DNS/ACME or production installation.
set -euo pipefail
umask 077
[[ "${GITHUB_ACTIONS:-}" == true && $EUID -eq 0 && $# == 4 ]]
[[ "$(cat /proc/1/comm)" == systemd ]]
candidate="$(realpath "$1")"
engine="$(realpath "$2")"
testbin="$(realpath "$3")"
work="$(realpath "$4")"
[[ -x "$candidate" && -x "$engine" && -x "$testbin" && -d "$work" ]]
ns=rovunet-native-fixture
# No existing service, installation, namespace, or account is ever adopted.
for p in /etc/rovunet /etc/slipgate /var/lib/rovunet /var/lib/rovunet-quota /var/lib/slipgate /var/lib/slipgate-quota /usr/local/bin/rovunet /usr/local/bin/caddy-naive /run/netns/"$ns" /etc/systemd/system/rovunet-vless.service /etc/systemd/system/rovunet-naive.service; do
  [[ ! -e "$p" && ! -L "$p" ]] || { echo "existing state refused: $p" >&2; exit 1; }
done
for unit in rovunet-vless.service rovunet-naive.service; do
  [[ "$(systemctl show "$unit" -p LoadState --value)" == not-found ]]
done
if getent group rovunet >/dev/null || getent passwd rovunet >/dev/null; then
  echo 'pre-existing panel group or account refused' >&2
  exit 1
fi
owned_group=0
owned_ns=0
owned_candidate=0
owned_engine=0
started_fixture=0
cleanup() {
  rc=$?
  trap - EXIT
  if [[ $started_fixture == 1 ]]; then
    if [[ $rc != 0 ]]; then
      journalctl --no-pager -u rovunet-vless.service -u rovunet-naive.service -n 60 || true
    fi
    systemctl stop rovunet-naive.service rovunet-vless.service || true
    rm -f /etc/systemd/system/rovunet-vless.service /etc/systemd/system/rovunet-naive.service
    systemctl daemon-reload || true
    rm -rf /etc/rovunet /var/lib/rovunet /var/lib/rovunet-quota
  fi
  [[ $owned_engine == 0 ]] || rm -f /usr/local/bin/caddy-naive
  [[ $owned_candidate == 0 ]] || rm -f /usr/local/bin/rovunet
  [[ $owned_group == 0 ]] || groupdel rovunet || true
  [[ $owned_ns == 0 ]] || ip netns del "$ns" || true
  exit "$rc"
}
trap cleanup EXIT
# A private temporary CA; no production trust store or public DNS is changed.
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=Rovunet CI Fixture CA' -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' -keyout "$work/ca.key" -out "$work/ca.pem" >/dev/null 2>&1
openssl req -new -newkey rsa:2048 -nodes -subj '/CN=native-fixture.example.com' -keyout "$work/leaf.key" -out "$work/leaf.csr" >/dev/null 2>&1
printf 'subjectAltName=DNS:native-fixture.example.com\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n' > "$work/leaf.ext"
openssl x509 -req -in "$work/leaf.csr" -CA "$work/ca.pem" -CAkey "$work/ca.key" -CAcreateserial -days 1 -extfile "$work/leaf.ext" -out "$work/leaf.pem" >/dev/null 2>&1
openssl verify -CAfile "$work/ca.pem" "$work/leaf.pem"
mkdir "$work/empty-roots"
touch "$work/empty.pem"
ip netns add "$ns"; owned_ns=1
ip -n "$ns" link set lo up
# A syntactically public IP maps to isolated loopback only, to exercise the
# unchanged production destination policy without --allow-private.
ip -n "$ns" addr add 11.0.0.1/32 dev lo
[[ -z "$(ip -n "$ns" route show default)" && -z "$(ip -n "$ns" -6 route show default)" ]]
groupadd --system rovunet; owned_group=1
# No-clobber publication of these test-only executables; the engine's exact
# pinned digest/ELF is independently checked by the production readiness gate.
( set -o noclobber; cat "$candidate" > /usr/local/bin/rovunet ); owned_candidate=1
chmod 0755 /usr/local/bin/rovunet
( set -o noclobber; cat "$engine" > /usr/local/bin/caddy-naive ); owned_engine=1
chmod 0755 /usr/local/bin/caddy-naive
started_fixture=1
ip netns exec "$ns" env GITHUB_ACTIONS=true ROVUNET_SYSTEMD_FIXTURE="$work" "$testbin" -test.run '^TestSharedQuotaNativeSystemdHTTPSFixture$' -test.v -test.count=1 -test.timeout=150s

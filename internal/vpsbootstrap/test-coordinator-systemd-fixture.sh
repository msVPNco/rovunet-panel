#!/usr/bin/env bash
# Disposable GitHub-hosted runner with an empty coordinator: no node, public
# bind, SSH destination, DNS change, owner credential or external request.
set -euo pipefail
umask 077
[[ "${GITHUB_ACTIONS:-}" == true && $EUID -eq 0 && $# == 1 ]]
[[ "$(cat /proc/1/comm)" == systemd ]]
candidate="$(realpath "$1")"
bin=/usr/local/bin/rovunet
state=/var/lib/rovunet-quota
manager="$state/federation-manager"
unit=rovunet-coordinator.service
file=/etc/systemd/system/"$unit"
[[ -x "$candidate" ]]
for p in "$bin" "$state" "$file"; do [[ ! -e "$p" && ! -L "$p" ]]; done
[[ "$(systemctl show "$unit" -p LoadState --value)" == not-found ]]
[[ -z "$(ss -H -n -l -t 'sport = :17895')" ]]
owned_bin=0
owned_state=0
owned_unit=0
listener=
cleanup(){
 rc=$?
 trap - EXIT
 if [[ -n "$listener" ]]; then kill "$listener" 2>/dev/null || true; wait "$listener" 2>/dev/null || true; fi
 if [[ "$owned_unit" == 1 ]]; then
  if [[ "$rc" != 0 ]]; then journalctl --no-pager -u "$unit" -n 40 || true; fi
  systemctl disable --now "$unit" >/dev/null 2>&1 || true
  rm -f "$file"; systemctl daemon-reload || true
 fi
 [[ "$owned_state" == 0 ]] || rm -rf "$state"
 [[ "$owned_bin" == 0 ]] || rm -f "$bin"
 exit "$rc"
}
trap cleanup EXIT
( set -o noclobber; cat "$candidate" > "$bin" ); owned_bin=1
chmod 0755 "$bin"
owned_state=1
"$bin" nodes init >/dev/null
account="$("$bin" nodes create --name ci-fixture --gb 4 --days 1 | awk '/^account_id:/ {print $2}')"
[[ "$account" =~ ^[0-9a-f]{32}$ ]]
link="$("$bin" nodes link --account "$account" | sed -n '1p')"
[[ "$link" =~ ^/sub/[0-9a-f]{32}\.json$ ]]
# Occupied listener must prevent both receipt and unit publication.
python3 -m http.server 17895 --bind 127.0.0.1 >/dev/null 2>&1 & listener=$!
for i in {1..30}; do [[ -n "$(ss -H -n -l -t 'sport = :17895')" ]] && break; sleep .1; done
kill -0 "$listener"
if "$bin" nodes install-service >/dev/null 2>&1; then echo 'foreign port accepted'; exit 1; fi
[[ ! -e "$file" && ! -e "$manager/coordinator-service.json" ]]
kill -0 "$listener"; kill "$listener"; wait "$listener" || true; listener=
# Unknown exact-path unit cannot be replaced even when stopped.
( set -o noclobber; printf '[Unit]\nDescription=foreign fixture\n' > "$file" ); owned_unit=1
before="$(sha256sum "$file")"
if "$bin" nodes install-service >/dev/null 2>&1; then echo 'foreign unit accepted'; exit 1; fi
[[ "$(sha256sum "$file")" == "$before" && ! -e "$manager/coordinator-service.json" ]]
rm "$file"; systemctl daemon-reload
"$bin" nodes install-service
[[ "$(systemctl is-enabled "$unit")" == enabled && "$(systemctl is-active "$unit")" == active ]]
pid="$(systemctl show "$unit" -p MainPID --value)"
[[ "$pid" =~ ^[0-9]+$ && "$pid" -gt 1 ]]
[[ "$(readlink -f "/proc/$pid/exe")" == "$bin" ]]
# No public endpoint and no real subscription data: empty active fixture feed.
curl -fsS --noproxy '*' "http://127.0.0.1:17895$link" | python3 -c 'import json,sys; f=json.load(sys.stdin); assert f["version"]==1 and f["items"]==[]'
curl -fsS --noproxy '*' "http://127.0.0.1:17895${link%.json}.status.json" | python3 -c 'import json,sys; f=json.load(sys.stdin); assert f["limit_bytes"]==4*1024**3 and f["used_bytes"]==0'
inode="$(stat -c '%i' "$file")"
"$bin" nodes install-service
[[ "$(systemctl show "$unit" -p MainPID --value)" == "$pid" && "$(stat -c '%i' "$file")" == "$inode" ]]
systemctl stop "$unit"
if "$bin" nodes install-service >/dev/null 2>&1; then echo 'committed stopped service silently restarted'; exit 1; fi
[[ "$(systemctl is-active "$unit" || true)" == inactive ]]
[[ "$("$bin" nodes link --account "$account" | sed -n '1p')" == "$link" ]]
printf 'Coordinator actual systemd loopback, identity, quota, no-replace and stopped retry: PASS\n'

#!/usr/bin/env bash
# Disposable GitHub-hosted VM. Test overlay adds only the namespace & fixture
# certificate source. Actual CLI transaction, restart and HTTP/TLS checks.
set -euo pipefail
umask 077
[[ "${GITHUB_ACTIONS:-}" == true && $EUID -eq 0 && $# == 4 ]]
[[ "$(cat /proc/1/comm)" == systemd ]]
candidate="$(realpath "$1")"
engine="$(realpath "$2")"
testbin="$(realpath "$3")"
work="$(realpath "$4")"
[[ -x "$candidate" && -x "$engine" && -x "$testbin" && -d "$work" ]]
ns=rovunet-shared-front-fixture
bin=/usr/local/bin/rovunet
caddy=/usr/local/bin/caddy-naive
cfg=/etc/rovunet/config.json
front=/etc/rovunet/tunnels/naive/Caddyfile
pending="$cfg.shared-front.pending"
unit=rovunet-naive.service
central=rovunet-coordinator.service
native=rovunet-vless.service
manager=/var/lib/rovunet-quota/federation-manager
legacy_pending="$manager/legacy-cutover.pending"
hold="$cfg.legacy-partition.pending"
unitfile=/etc/systemd/system/"$unit"
dropin=/etc/systemd/system/"$unit".d
for p in /etc/rovunet /etc/slipgate /var/lib/rovunet /var/lib/rovunet-quota /var/lib/slipgate /var/lib/slipgate-quota "$bin" "$caddy" /run/netns/"$ns" "$unitfile" "$dropin" /etc/systemd/system/"$central" /etc/systemd/system/"$native"; do
 [[ ! -e "$p" && ! -L "$p" ]] || { echo "existing state refused: $p" >&2; exit 1; }
done
for u in "$unit" "$central" "$native"; do [[ "$(systemctl show "$u" -p LoadState --value)" == not-found ]]; done
owned=0; ownedns=0; ownedbin=0; ownedcaddy=0; ownedgroup=0
foreign=; watcher=; stopped_pid=
cleanup(){
 rc=$?
 trap - EXIT
 [[ -z "$watcher" ]] || { kill "$watcher" 2>/dev/null || true; wait "$watcher" 2>/dev/null || true; }
 [[ -z "$foreign" ]] || { kill "$foreign" 2>/dev/null || true; wait "$foreign" 2>/dev/null || true; }
 [[ -z "$stopped_pid" ]] || kill -CONT "$stopped_pid" 2>/dev/null || true
 if [[ "$owned" == 1 ]]; then
  if [[ "$rc" != 0 ]]; then
   # Only fixture credentials/routes are present in this disposable VM.
   journalctl --no-pager -u "$unit" -u "$central" -u "$native" -n 50 || true
  fi
  systemctl disable --now "$unit" "$central" "$native" >/dev/null 2>&1 || true
  rm -f "$unitfile" /etc/systemd/system/"$central" /etc/systemd/system/"$native"
  rm -rf "$dropin" /etc/rovunet /var/lib/rovunet /var/lib/rovunet-quota
  systemctl daemon-reload || true
 fi
 [[ "$ownedbin" == 0 ]] || rm -f "$bin"
 [[ "$ownedcaddy" == 0 ]] || rm -f "$caddy"
 [[ "$ownedgroup" == 0 ]] || groupdel rovunet || true
 [[ "$ownedns" == 0 ]] || ip netns del "$ns" || true
 exit "$rc"
}
trap cleanup EXIT
ip netns add "$ns"; ownedns=1
ip -n "$ns" link set lo up
ip -n "$ns" addr add 11.0.0.1/32 dev lo # fixture-only; no external interface
if ! getent group rovunet >/dev/null; then groupadd --system rovunet; ownedgroup=1; fi
[[ -z "$(ip -n "$ns" route show default)" && -z "$(ip -n "$ns" -6 route show default)" ]]
( set -o noclobber; cat "$candidate" > "$bin" ); ownedbin=1
chmod 0755 "$bin"
( set -o noclobber; cat "$engine" > "$caddy" ); ownedcaddy=1
chmod 0755 "$caddy"
owned=1
mkdir -p /etc/rovunet/fixture-certs "$work/empty-roots"
cert=/etc/rovunet/fixture-certs
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=Shared Front CI CA' -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' -keyout "$work/ca.key" -out "$work/ca.pem" >/dev/null 2>&1
openssl req -new -newkey rsa:2048 -nodes -subj '/CN=shared-fixture.example.com' -keyout "$cert/leaf.key" -out "$work/leaf.csr" >/dev/null 2>&1
printf 'subjectAltName=DNS:shared-fixture.example.com\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n' > "$work/leaf.ext"
openssl x509 -req -in "$work/leaf.csr" -CA "$work/ca.pem" -CAkey "$work/ca.key" -CAcreateserial -days 1 -extfile "$work/leaf.ext" -out "$cert/leaf.pem" >/dev/null 2>&1
openssl verify -CAfile "$work/ca.pem" "$cert/leaf.pem"
inside(){ ip netns exec "$ns" env GITHUB_ACTIONS=true SSL_CERT_FILE="$work/ca.pem" SSL_CERT_DIR="$work/empty-roots" "$@"; }
cli(){ inside "$bin" nodes "$@"; }
seed(){ inside env ROVUNET_SHARED_FRONT_FIXTURE_MODE="$1" "$testbin" -test.run '^TestSharedQuotaFrontSystemdFixtureSeed$' -test.v -test.count=1; }
fetch(){ inside curl --noproxy '*' --cacert "$work/ca.pem" --resolve shared-fixture.example.com:443:127.0.0.1 -sS --max-time 5 "$@"; }
base=https://shared-fixture.example.com
legacy=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
legacyurl="$base/sub/$legacy.json"
seed seed
cli init >/dev/null
account="$(cli create --name central-fixture --gb 4 --days 1 | awk '/^account_id:/ {print $2}')"
[[ "$account" =~ ^[0-9a-f]{32}$ ]]
link="$(cli link --account "$account" | sed -n '1p')"
[[ "$link" =~ ^/sub/[0-9a-f]{32}\.json$ ]]
cli install-service
systemctl daemon-reload
systemctl enable --now "$native" "$unit"
for i in {1..50}; do if fetch -f "$legacyurl" > "$work/old-feed.json" 2>/dev/null; then break; fi; sleep .2; done
fetch -f "$legacyurl" > "$work/old-feed.json"
python3 -c 'import json,sys; f=json.load(sys.stdin); assert f["version"]==1 and len(f["items"])>0' < "$work/old-feed.json"
cp "$cfg" "$work/old-config"; cp "$front" "$work/old-front"
pid0="$(systemctl show "$unit" -p MainPID --value)"
[[ "$pid0" =~ ^[0-9]+$ && "$pid0" -gt 1 ]]
cmpold(){ cmp -s "$cfg" "$work/old-config"; cmp -s "$front" "$work/old-front"; [[ ! -e "$pending" ]]; fetch -f "$legacyurl" | cmp - "$work/old-feed.json"; }
cli preflight-subscription --front naive
if cli activate-subscription --front naive; then echo 'unconfirmed activation accepted'; exit 1; fi
cmpold
[[ "$(systemctl show "$unit" -p MainPID --value)" == "$pid0" ]]
# A real loaded systemd drop-in must fence the existing front.
mkdir "$dropin"
printf '[Service]\nEnvironment=ROVUNET_TEST_FOREIGN=1\n' > "$dropin/foreign.conf"
systemctl daemon-reload
if cli activate-subscription --front naive --confirm; then echo 'foreign unit accepted'; exit 1; fi
cmpold
rm -rf "$dropin"; systemctl daemon-reload
# Suspend the actual coordinator only AFTER the durable journal appears.
# This forces a real backend proof failure, not a mocked restart result.
stopped_pid="$(systemctl show "$central" -p MainPID --value)"
[[ "$stopped_pid" =~ ^[0-9]+$ && "$stopped_pid" -gt 1 ]]
(
 for i in {1..500}; do
  if [[ -f "$pending" ]]; then kill -STOP "$stopped_pid"; exit 0; fi
  sleep .02
 done
 exit 1
) & watcher=$!
if cli activate-subscription --front naive --confirm >"$work/rollback.log" 2>&1; then echo 'unavailable coordinator accepted'; exit 1; fi
wait "$watcher"; watcher=
kill -CONT "$stopped_pid"; stopped_pid=
grep -q 'previous front, configuration and HTTPS resources restored and verified' "$work/rollback.log" || { cat "$work/rollback.log"; exit 1; }
cmpold
[[ "$(systemctl show "$unit" -p MainPID --value)" != "$pid0" ]]
# Durable interrupted apply, stopped front, and an unrelated listener: the
# genuine recovery CLI must not stop or overwrite that foreign process.
seed interrupt
[[ -f "$pending" ]]
cp "$cfg" "$work/pending-config"; cp "$front" "$work/pending-front"
systemctl stop "$unit"
ip netns exec "$ns" python3 -m http.server 443 --bind 127.0.0.1 > /dev/null 2>&1 & foreign=$!
for i in {1..40}; do [[ -n "$(inside ss -H -n -l -t 'sport = :443')" ]] && break; sleep .1; done
kill -0 "$foreign"
if cli recover-subscription --front naive --confirm; then echo 'foreign listener accepted'; exit 1; fi
kill -0 "$foreign"
[[ -f "$pending" ]]
cmp "$cfg" "$work/pending-config"; cmp "$front" "$work/pending-front"
kill "$foreign"; wait "$foreign" || true; foreign=
cli recover-subscription --front naive --confirm
cmpold
# Finally activate with a genuine coordinator account and preserved legacy.
cli activate-subscription --front naive --confirm | tee "$work/success.log"
grep -q 'coordinator resources=4 known coordinator account=true' "$work/success.log"
[[ ! -e "$pending" ]]
fetch -f "$legacyurl" | cmp - "$work/old-feed.json"
for suffix in .json .windows.json; do
 fetch -f "$base${link%.json}$suffix" | python3 -c 'import json,sys; f=json.load(sys.stdin); assert f["name"]=="central-fixture" and f["items"]==[]'
done
for suffix in .status.json .windows.status.json; do
 fetch -f "$base${link%.json}$suffix" | python3 -c 'import json,sys; f=json.load(sys.stdin); assert f["limit_bytes"]==4*1024**3 and f["used_bytes"]==0'
done
python3 - "$work/old-config" "$cfg" <<'PY'
import json,sys
before,after=(json.load(open(p)) for p in sys.argv[1:])
assert after.pop("shared_subscription_front")=="naive"
assert before==after
PY
printf 'Actual isolated systemd CLI activation, rollback, interrupted recovery, foreign unit/listener refusal, legacy credentials and HTTPS coordinator proof: PASS\n'

# Actual migration on the very same publicly routed TLS front, with an
# existing finite identity, 500 committed SQLite bytes and unchanged URL.
finite=11111111111111111111111111111111
finite_token=66666666666666666666666666666666
operation=44444444444444444444444444444444
other_operation=77777777777777777777777777777777
finite_url="$base/sub/$finite_token"
for suffix in .json .windows.json .status.json .windows.status.json; do
 fetch -f "$finite_url$suffix" > "$work/finite-old$suffix"
done
cli plan-legacy --account "$finite" --local-gb 2 | tee "$work/migration-plan.log"
grep -q 'confirmed_bytes: 500' "$work/migration-plan.log"
if cli migrate-legacy --account "$finite" --operation "$operation" --local-gb 2; then echo 'unconfirmed migration accepted'; exit 1; fi
[[ ! -e "$legacy_pending" && ! -e "$hold" ]]
# Interrupt the actual coordinator only when the durable partition
# publication is written. Runtime checking and TLS proofs stay genuine.
stopped_pid="$(systemctl show "$central" -p MainPID --value)"
[[ "$stopped_pid" =~ ^[0-9]+$ && "$stopped_pid" -gt 1 ]]
(
 for i in {1..1000}; do
  if [[ -f "$legacy_pending" ]] && grep -q '"Publication":{' "$legacy_pending"; then kill -STOP "$stopped_pid"; exit 0; fi
  sleep .02
 done
 exit 1
) & watcher=$!
if cli migrate-legacy --account "$finite" --operation "$operation" --local-gb 2 --confirm >"$work/migration-interrupted.log" 2>&1; then echo 'interrupted migration accepted'; exit 1; fi
wait "$watcher" || { cat "$work/migration-interrupted.log"; exit 1; }; watcher=
kill -CONT "$stopped_pid"; stopped_pid=
[[ -f "$legacy_pending" && -f "$hold" ]]
python3 - "$manager/ledger.json" "$finite" <<'PY'
import json,sys
a=next(a for a in json.load(open(sys.argv[1]))["accounts"] if a["id"]==sys.argv[2])
assert a["quota_gb"]==5 and not a["legacy_escrow"].get("ready",False) and not a["grants"]
assert a["legacy_escrow"]["partitioned"] and a["legacy_escrow"]["initial_confirmed"]==500
PY
# Wrong operation cannot move the held account, and the original unlimited
# account remains accessible. The full local hold prevents double spend.
if cli migrate-legacy --account "$finite" --operation "$other_operation" --local-gb 2 --confirm; then echo 'foreign migration accepted'; exit 1; fi
if cli cancel-legacy-stage --account "$finite" --operation "$operation" --confirm; then echo 'partition cancellation accepted'; exit 1; fi
fetch -f "$legacyurl" | cmp - "$work/old-feed.json"
cli migrate-legacy --account "$finite" --operation "$operation" --local-gb 2 --confirm
[[ ! -e "$legacy_pending" && ! -e "$hold" ]]
cli migrate-legacy --account "$finite" --operation "$operation" --local-gb 2 --confirm
# Local feed items and credentials are exact; both old status revisions
# are superseded without resetting usage or changing the total allowance.
for suffix in .json .windows.json .status.json .windows.status.json; do
 fetch -f "$finite_url$suffix" > "$work/finite-new$suffix"
done
python3 - "$work" "$cfg" <<'PY'
import json,sys,pathlib
w=pathlib.Path(sys.argv[1])
for s in (".json",".windows.json"):
 old=json.load(open(w/("finite-old"+s))); new=json.load(open(w/("finite-new"+s)))
 assert old==new and len(new["items"])>0
prior=0
for s in (".status.json",".windows.status.json"):
 old=json.load(open(w/("finite-old"+s))); prior=max(prior,old["revision"])
for s in (".status.json",".windows.status.json"):
 old=json.load(open(w/("finite-old"+s))); new=json.load(open(w/("finite-new"+s)))
 assert all(old[k]==new[k] for k in ("account_id","period_id","server_id","expires_at","limit_bytes"))
 assert new["limit_bytes"]==5*1024**3 and new["used_bytes"]==500 and new["revision"]>prior
before=json.load(open(w/"old-config")); after=json.load(open(sys.argv[2]))
assert after.pop("shared_subscription_front")=="naive"
u=next(u for u in after["users"] if u["username"]=="fixture-finite")
assert u.pop("shared_legacy_operation")=="44444444444444444444444444444444"
assert u["quota_gb"]==2
u["quota_gb"]=5
assert before==after
PY
seed traffic
# The HTTP path stays read-only; explicit sync persists the exact local
# observation in the installed coordinator ledger, without opening credit.
cli sync
python3 - "$manager/ledger.json" "$finite" <<'PY'
import json,sys
a=next(a for a in json.load(open(sys.argv[1]))["accounts"] if a["id"]==sys.argv[2])
assert a["legacy_escrow"]["ready"] and a["legacy_escrow"]["confirmed"]==600 and not a["grants"]
PY
printf "%s.json\n%s.windows.json\n" "$finite_url" "$finite_url" > "$work/expected-legacy-links"
cli link --account "$finite" | cmp - "$work/expected-legacy-links"
for suffix in .status.json .windows.status.json; do
 fetch -f "$finite_url$suffix" | python3 -c 'import json,sys; f=json.load(sys.stdin); assert f["used_bytes"]==600 and f["limit_bytes"]==5*1024**3'
done
fetch -f "$legacyurl" | cmp - "$work/old-feed.json"
printf 'Actual isolated migration, forward recovery, original credential TLS traffic and 600 committed bytes at unchanged subscription URL: PASS\n'

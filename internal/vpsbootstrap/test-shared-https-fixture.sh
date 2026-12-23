#!/usr/bin/env bash
# Run only in a disposable runner's disconnected network namespace.
set -euo pipefail
umask 077
[[ "${GITHUB_ACTIONS:-}" == true && $EUID -eq 0 && $# == 3 ]]
bin="$(realpath "$1")"
engine="$(realpath "$2")"
generated="$(realpath "$3")"
[[ -x "$bin" && -x "$engine" && -f "$generated" ]]
ip link set lo up
[[ -z "$(ip route show default)" && -z "$(ip -6 route show default)" ]]
work="$(mktemp -d /tmp/rovunet-shared-https.XXXXXX)"
coordinator=;front=
cleanup(){
 rc=$?
 trap - EXIT
 if [[ "$rc" != 0 ]]; then cat "$work/caddy.log" "$work/coordinator.log" 2>/dev/null || true; fi
 for pid in "$front" "$coordinator"; do
  [[ -z "$pid" ]] || { kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; }
 done
 rm -rf "$work"
 exit "$rc"
}
trap cleanup EXIT
mkdir -p "$work/static/sub" "$work/data" "$work/config"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=Shared CI CA' -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' -keyout "$work/ca.key" -out "$work/ca.pem" >/dev/null 2>&1
openssl req -new -newkey rsa:2048 -nodes -subj '/CN=shared-fixture.example.com' -keyout "$work/leaf.key" -out "$work/leaf.csr" >/dev/null 2>&1
printf 'subjectAltName=DNS:shared-fixture.example.com\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n' > "$work/leaf.ext"
openssl x509 -req -in "$work/leaf.csr" -CA "$work/ca.pem" -CAkey "$work/ca.key" -CAcreateserial -days 1 -extfile "$work/leaf.ext" -out "$work/leaf.pem" >/dev/null 2>&1
# Only substitute fixture root and explicit fixture cert, not matcher, route,
# proxy target, authorization or headers. No public ACME/DNS.
sed -e "s|/var/lib/rovunet/subscriptions|$work/static|g" -e "s|tls owner@example.com|tls $work/leaf.pem $work/leaf.key|" "$generated" > "$work/Caddyfile"
legacy=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
printf '{"version":1,"name":"legacy","items":[]}\n' > "$work/static/sub/$legacy.json"
printf '{"version":1,"name":"legacy-windows","items":[]}\n' > "$work/static/sub/$legacy.windows.json"
printf '{"fixture":"legacy-trust"}\n' > "$work/static/sub/$legacy.trust.json"
manager="$work/manager"
"$bin" nodes --dir "$manager" init >/dev/null
account="$("$bin" nodes --dir "$manager" create --name central-fixture --gb 4 --days 1 | awk '/^account_id:/ {print $2}')"
[[ "$account" =~ ^[0-9a-f]{32}$ ]]
link="$("$bin" nodes --dir "$manager" link --account "$account" | sed -n '1p')"
[[ "$link" =~ ^/sub/[0-9a-f]{32}\.json$ ]]
"$bin" nodes --dir "$manager" serve --listen 127.0.0.1:17895 >"$work/coordinator.log" 2>&1 & coordinator=$!
HOME="$work" XDG_DATA_HOME="$work/data" XDG_CONFIG_HOME="$work/config" "$engine" validate --config "$work/Caddyfile" --adapter caddyfile
HOME="$work" XDG_DATA_HOME="$work/data" XDG_CONFIG_HOME="$work/config" "$engine" run --config "$work/Caddyfile" --adapter caddyfile >"$work/caddy.log" 2>&1 & front=$!
url=https://shared-fixture.example.com
fetch(){ curl --noproxy '*' --cacert "$work/ca.pem" --resolve shared-fixture.example.com:443:127.0.0.1 -sS --max-time 4 "$@"; }
for i in {1..40}; do if fetch -f "$url/sub/$legacy.json" > /dev/null 2>&1; then break; fi; sleep .25; done
fetch -f -D "$work/headers" "$url/sub/$legacy.json" | cmp - "$work/static/sub/$legacy.json"
grep -qi '^cache-control: no-store' "$work/headers"
fetch -f "$url/sub/$legacy.windows.json" | cmp - "$work/static/sub/$legacy.windows.json"
fetch -f "$url/sub/$legacy.trust.json" | cmp - "$work/static/sub/$legacy.trust.json"
for suffix in .json .windows.json; do
 fetch -f -D "$work/headers" "$url${link%.json}$suffix" | python3 -c 'import json,sys; f=json.load(sys.stdin); assert f["version"]==1 and f["name"]=="central-fixture" and f["items"]==[]'
 grep -qi '^cache-control: no-store' "$work/headers"
done
for suffix in .status.json .windows.status.json; do
 fetch -f "$url${link%.json}$suffix" | python3 -c 'import json,sys; f=json.load(sys.stdin); assert f["limit_bytes"]==4*1024**3 and f["used_bytes"]==0'
done
for path in "/sub/$legacy.private.json" "/sub/$legacy.json?foo=1" "${link%.json}.trust.json" "/sub/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.json"; do
 [[ "$(fetch -o /dev/null -w '%{http_code}' "$url$path")" == 404 ]]
done
[[ "$(fetch -X POST -o /dev/null -w '%{http_code}' "$url$link")" == 404 ]]
# Hostname/trust verification must not be bypassed.
if curl --noproxy '*' -fsS --cacert "$work/ca.pem" --resolve wrong.example.com:443:127.0.0.1 --max-time 4 "https://wrong.example.com$link" >/dev/null 2>&1; then echo 'wrong hostname accepted'; exit 1; fi
kill "$coordinator"; wait "$coordinator"; coordinator=
fetch -f "$url/sub/$legacy.json" | cmp - "$work/static/sub/$legacy.json"
code="$(fetch -o /dev/null -w '%{http_code}' "$url$link")"
[[ "$code" == 502 || "$code" == 503 ]]
printf 'Real trusted HTTPS: unchanged legacy feed, coordinator feed/status, strict routes and no outage fallback PASS\n'

#!/usr/bin/env bash
# Bouncer Desktop Local mode on a real host: starts the headless app with an
# encrypted-file keystore, drives its web admin over HTTP as the window does,
# bootstraps a "box" shell with /init, and checks swap, scrubbing, the stray
# alarm, Extend TTL and revoke against httpbin.org and postman-echo.com.
# Needs internet access, curl, python3 and Go. Every value is fake.
#
#   deploy/scripts/desktop-smoke.sh [proxy-port reverse-port]
set -uo pipefail
command -v go >/dev/null || export PATH=$PATH:/usr/local/go/bin
R=$(cd "$(dirname "$0")/../.." && pwd); W=$(mktemp -d)
PX=${1:-8443} RV=${2:-8081}
fails=0
ok() { echo "PASS $*"; }
bad() { echo "FAIL $*"; fails=$((fails + 1)); }
(cd "$R" && go build -o "$W/bouncer-desktop" ./cmd/bouncer-desktop) || exit 1
trap 'kill $(jobs -p) 2>/dev/null || true' EXIT

BOUNCER_KEYSTORE=file BOUNCER_KEYSTORE_PASSPHRASE=smoke-pass "$W/bouncer-desktop" --config "$W/cfg" --new-local smoke \
  --proxy-addr 127.0.0.1:$PX --reverse-addr 127.0.0.1:$RV >"$W/url" 2>"$W/app.log" &
for _ in $(seq 50); do [ -s "$W/url" ] && break; sleep 0.2; done
U=$(cat "$W/url"); B=${U%%/\?*}; B=${B%/}
[ -n "$U" ] && ok "app started; keys in: $(grep -o 'keys in [^)]*' "$W/app.log")" || { bad "app did not start"; cat "$W/app.log"; exit 1; }
J=$W/jar; c() { curl -s -b "$J" -c "$J" "$@"; }
post() { local p=$1; shift; c -o /dev/null -w '%{http_code}' -X POST "$@" "$B$p"; }

[ "$(curl -s -o /dev/null -w '%{http_code}' "$B/")" = 403 ] && ok "UI refuses a request without the session" || bad "UI gate open"
c -o /dev/null "$U"
[ "$(c -o /dev/null -w '%{http_code}' "$B/admin/secrets")" = 200 ] && ok "session cookie opens the web admin" || bad "session refused"
[ "$(post /admin/project -H 'Origin: http://evil.example' -d name=x)" = 403 ] && ok "cross-origin POST refused" || bad "cross-origin POST accepted"

post /admin/project -H "Origin: $B" -d name=dev >/dev/null
post /admin/secret -H "Origin: $B" -d mode=new -d name=DEMO_KEY -d value=FAKEdemoValue0123456789 -d hosts=httpbin.org -d folder=dev >/dev/null
post /admin/secret -H "Origin: $B" -d mode=new -d name=ECHO_KEY -d value=FAKEechoValue0123456789 -d hosts=postman-echo.com -d folder=dev >/dev/null
c "$B/admin/secrets" | grep -q 'gw_ph_DEMO_KEY' && ok "secrets added (sealed and signed locally)" || bad "secret not added"

TOK=$(c -X POST -H "Origin: $B" -d project=dev -d box=smoke-box -d ttl=1h "$B/admin/mint" | grep -o 'gwt1\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*' | head -1)
[ -n "$TOK" ] && ok "token minted" || { bad "mint failed"; exit 1; }
TID=$(c "$B/v1/admin/tokens" | python3 -c 'import json,sys; print(json.load(sys.stdin)[-1]["id"])')

BOX=$W/box; mkdir -p "$BOX"
curl -fsS "http://127.0.0.1:$RV/t/$TOK/ca.pem" | grep -q 'BEGIN CERTIFICATE' && ok "/ca.pem served" || bad "/ca.pem"
curl -fsS "http://127.0.0.1:$RV/t/$TOK/init" | HOME=$BOX bash >/dev/null 2>&1 && ok "/init configured the box" || bad "/init failed"
box() { (HOME=$BOX; . "$BOX/.bouncer.env"; "$@"); }

# The box never holds the real value (sending it raises a leak alarm), and
# the scrubber hides it in every echo, so the gateway's own audit event is
# the evidence here; the Go tests check the bytes upstream receives.
out=$(box sh -c 'curl -s -H "X-Key: $DEMO_KEY" "https://httpbin.org/headers?k=$DEMO_KEY"')
swapped() { c "$B/v1/admin/events?limit=50" | python3 -c 'import json,sys; sys.exit(not any(e["kind"]=="swap" and e["host"]=="httpbin.org" and "DEMO_KEY" in (e.get("secrets") or []) for e in json.load(sys.stdin)))'; }
for _ in $(seq 40); do swapped && break; sleep 0.25; done  # gwd ships events every 2s
swapped && ok "MITM swap: gateway injected DEMO_KEY for httpbin.org" || bad "no swap event"
grep -q gw_ph_DEMO_KEY <<<"$out" && ! grep -q FAKEdemoValue <<<"$out" && ok "response scrubbed back to the placeholder" || bad "response not scrubbed: $out"

[ "$(box sh -c 'curl -s -o /dev/null -w %{http_code} https://example.com/')" = 200 ] && ok "non-secret host tunneled blind" || bad "blind tunnel"
box sh -c 'curl -s -o /dev/null -H "X-Key: $DEMO_KEY" https://postman-echo.com/get'
for _ in $(seq 40); do grep -q 'Bouncer alarm: stray' "$W/app.log" && break; sleep 0.25; done
grep -q 'Bouncer alarm: stray' "$W/app.log" && ok "stray alarm notified: $(grep -m1 'Bouncer alarm: stray' "$W/app.log")" || bad "no stray alarm"

exp1=$(c "$B/v1/admin/tokens" | python3 -c 'import json,sys; print(json.load(sys.stdin)[-1]["expires"])')
c -X POST -H 'Content-Type: application/json' -d "{\"id\":\"$TID\",\"add_seconds\":3600}" "$B/v1/admin/tokens/extend" >/dev/null
exp2=$(c "$B/v1/admin/tokens" | python3 -c 'import json,sys; print(json.load(sys.stdin)[-1]["expires"])')
[ "$exp2" \> "$exp1" ] && ok "Extend TTL: $exp1 -> $exp2" || bad "extend"

c -X POST -H 'Content-Type: application/json' -d "{\"kind\":\"token\",\"value\":\"$TID\"}" "$B/v1/admin/revoke" >/dev/null
sleep 1
code=$(box sh -c 'curl -s -o /dev/null -w %{http_code} -u "u:$DEMO_KEY" https://httpbin.org/headers')
[ "$code" != 200 ] && ok "revoked token refused (curl status $code)" || bad "revoked token still works"

[ -n "${SMOKE_DEBUG:-}" ] && c "$B/v1/admin/events?limit=50" | python3 -c 'import json,sys; [print(e["kind"], e["mode"], e["host"], e.get("secrets"), e.get("stray"), e.get("note","")) for e in json.load(sys.stdin)]'
echo "--- $fails failures"
exit $((fails > 0))

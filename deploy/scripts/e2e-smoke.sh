#!/usr/bin/env bash
# Builds gwctl, gwcp and gwd, runs them on loopback against httpbin.org with a
# fake secret, and shows swap, scrubbing, tunnel, reverse mode and revocation.
# Needs internet access, openssl and curl. Nothing it uses is a real secret.
set -uo pipefail
command -v go >/dev/null || export PATH=$PATH:/usr/local/go/bin
R=$(cd "$(dirname "$0")/../.." && pwd); W=$(mktemp -d); B=$W/bin
cd $R && go build -o $B/ ./cmd/... && cd $W
trap 'kill $(jobs -p) 2>/dev/null || true' EXIT
export GW_CONFIG=$W/admin GW_CP_URL=http://127.0.0.1:18090 GW_ADMIN_TOKEN=smoke-admin-token
ADMIN_PUB=$($B/gwctl admin keygen 2>/dev/null)
CTL_PUB=$($B/gwcp keygen --out $W/control.key 2>/dev/null)
NODE_PUB=$($B/gwd keygen --out $W/node.key 2>/dev/null)
echo -n $GW_ADMIN_TOKEN > $W/admin-token
$B/gwcp serve --admin-pub $ADMIN_PUB --control-key $W/control.key --admin-token $W/admin-token --data $W/cp --listen 127.0.0.1:18090 --logins admin@example.com 2>$W/gwcp.log &
sleep 0.5
$B/gwctl init 2>/dev/null
$B/gwctl control add $CTL_PUB --max-ttl 48h 2>/dev/null
$B/gwctl node add smoke-1 --pubkey $NODE_PUB --proxy-url https://localhost:18443 --reverse-url http://127.0.0.1:18081 2>/dev/null > $W/node-token
printf 'FAKEsmokeValue12345\n' | $B/gwctl secret set ECHO_KEY --hosts httpbin.org 2>/dev/null
$B/gwctl project add default 2>/dev/null; $B/gwctl grant default ECHO_KEY 2>/dev/null
$B/gwctl ca init --out $W/ca 2>&1 | tail -1
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=localhost -addext subjectAltName=DNS:localhost -keyout $W/px.key -out $W/px.crt 2>/dev/null
$B/gwd serve --node-id smoke-1 --admin-pub $ADMIN_PUB --node-key $W/node.key --ca-cert $W/ca/ca.pem --ca-key $W/ca/ca.key \
  --control-url $GW_CP_URL --node-token $W/node-token --cache $W/cache.enc --tls-cert $W/px.crt --tls-key $W/px.key \
  --proxy-addr 127.0.0.1:18443 --reverse-addr 127.0.0.1:18081 --metrics-addr 127.0.0.1:19108 2>$W/gwd.log &
sleep 1.5
$B/gwctl token mint --project project-a --box smoke-box --ttl 1h 2>/dev/null > $W/box.env
grep -v GW_TOKEN $W/box.env
set -a; . $W/box.env; set +a
cat $W/ca/ca.pem $W/px.crt > $W/gwca.pem; export GW_CA_FILE=$W/gwca.pem HOME=$W
GWENV=$R/deploy/box/gw-env
echo "--- pick: $($GWENV pick)"
echo "--- MITM swap: httpbin echoes Authorization; the base64 is not scrubbed, so it shows what upstream got:"
$GWENV exec curl --proxy-cacert $W/px.crt -s -w '\nhttp=%{http_version}\n' -u "gwuser:$ECHO_KEY" "https://httpbin.org/headers?k=$ECHO_KEY" | tee $W/h.json | python3 -c 'import json,sys,base64; d=json.loads(sys.stdin.read().split(chr(10)+"http=")[0]); print("upstream saw basic:", base64.b64decode(d["headers"]["Authorization"][6:]).decode())'; tail -1 $W/h.json
echo "--- path swap (basic-auth endpoint needs path == password):"
$GWENV exec curl --proxy-cacert $W/px.crt -s -o /dev/null -w 'status=%{http_code} http=%{http_version}\n' -u "gwuser:$ECHO_KEY" "https://httpbin.org/basic-auth/gwuser/$ECHO_KEY"
echo "--- path placeholder vs real password (200 only if the path was swapped):"
$GWENV exec curl --proxy-cacert $W/px.crt -s -o /dev/null -w 'status=%{http_code}\n' -u "gwuser:FAKEsmokeValue12345" "https://httpbin.org/basic-auth/gwuser/$ECHO_KEY"
echo "--- scrubbing: httpbin echoes headers back"
$GWENV exec curl --proxy-cacert $W/px.crt -s -H "X-Key: $ECHO_KEY" https://httpbin.org/headers | grep -i x-key
echo "--- blind tunnel, cert issuer for example.com:"
$GWENV exec curl --proxy-cacert $W/px.crt -sv -o /dev/null https://example.com/ 2>&1 | grep -i "issuer:"
echo "--- reverse mode:"
curl -s -o /dev/null -w 'status=%{http_code}\n' -u "gwuser:$ECHO_KEY" "$GW_REVERSE_NODES/t/$GW_TOKEN/p/ECHO_KEY/basic-auth/gwuser/$ECHO_KEY"
echo "--- gw-env print:"; $GWENV print | sed "s/$GW_TOKEN/<token>/g"
echo "--- revoke, then retry:"
$B/gwctl revoke box project-a/smoke-box 2>&1
sleep 0.3
$GWENV exec curl --proxy-cacert $W/px.crt -s -o /dev/null -w 'status=%{http_code}\n' "https://httpbin.org/get" || echo "curl failed (expected: 407)"
echo "--- metrics:"; curl -s 127.0.0.1:19108/metrics | grep -E "gw_requests_total|gw_bundle|gw_revocation" 
echo "--- logs/state contain the fake value?"; grep -rl FAKEsmokeValue12345 $W/cp $W/*.log $W/cache.enc $W/admin 2>/dev/null || echo none
sleep 2.5; echo "--- events at control plane:"; curl -s -H "Authorization: Bearer $GW_ADMIN_TOKEN" "$GW_CP_URL/v1/admin/events?limit=20" | python3 -c 'import json,sys; [print(e["kind"],e["mode"],e["host"],e.get("path",""),e.get("status"),e.get("secrets")) for e in json.load(sys.stdin)]'

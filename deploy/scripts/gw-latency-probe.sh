#!/usr/bin/env bash
# Measure what the gateway costs from this box: each upstream direct, then
# through the gateway node gw-env picks. Run it from one box per provider
# before deciding where gateway nodes go.
#
#   gw-latency-probe.sh [ROUNDS]        needs the box env (GW_PROJECT, GW_TOKEN, GW_PROXY_NODES)
#
# Requests carry no credentials: a 401 still measures the path.
set -uo pipefail
rounds=${1:-5}
hosts=(api.github.com github.com api.anthropic.com huggingface.co api.notes.test api.exa.ai)
fmt='%{time_namelookup} %{time_connect} %{time_appconnect} %{time_starttransfer}'

median() { sort -n | awk '{a[NR]=$1} END{print (NR ? a[int((NR+1)/2)] : "nan")}'; }
ms() { awk '{printf "%6.0f", $1*1000}'; }

run() { # run LABEL CURL-ARGS... → median ttfb and tls
  local label=$1; shift
  local ttfb=() tls=()
  for ((i = 0; i < rounds; i++)); do
    read -r _ _ t s < <(curl -so /dev/null --max-time 15 -w "$fmt" "$@" 2>/dev/null || echo "0 0 0 0")
    tls+=("$t"); ttfb+=("$s")
  done
  printf '%-34s tls %s ms   ttfb %s ms\n' "$label" \
    "$(printf '%s\n' "${tls[@]}" | median | ms)" "$(printf '%s\n' "${ttfb[@]}" | median | ms)"
}

gwenv=$(command -v gw-env || echo "$(dirname "$0")/../box/gw-env")
node=$("$gwenv" pick) || exit 1
echo "gateway node: $node   rounds: $rounds   (median of cold requests: new TCP+TLS each)"
run "gateway /healthz" "$node/healthz"
for h in "${hosts[@]}"; do
  run "$h direct" "https://$h/"
  "$gwenv" exec curl -so /dev/null --max-time 15 "https://$h/" >/dev/null 2>&1 # warm the node's upstream pool
  run "$h via gateway" -x "$("$gwenv" exec sh -c 'echo $HTTPS_PROXY')" \
    --cacert "${XDG_CACHE_HOME:-$HOME/.cache}/bouncer/ca-bundle.pem" "https://$h/"
done

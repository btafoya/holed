#!/usr/bin/env bash
# Load-test holed and print latency percentiles, loss and holed's RSS per step.
#
# Mode 1 (default): self-contained. Starts a stub upstream and a throwaway holed,
#   so no internet traffic and nothing of yours is touched.
#     ./scripts/loadtest.sh
#
# Mode 2: test a holed you already run (so you can watch it in the web UI).
#   Nothing is started; queries go to TARGET.
#     TARGET=127.0.0.1:5300 ./scripts/loadtest.sh
#     TARGET=127.0.0.1:5300 BLOCKED_FILE=/tmp/blocked.txt MIX=70,0,30 ./scripts/loadtest.sh
#   Misses (unique names) go to YOUR real upstreams, so the default mix has none
#   in this mode. Raise the miss weight only if you accept that traffic.
#   BLOCKED_FILE = domains your instance blocks, one per line, e.g.
#     sqlite3 /tmp/gravity.db 'select domain from gravity limit 1000' > /tmp/blocked.txt
#   Without it the "blocked" share is sent as cache hits instead.
#   Load queries show up in that instance's query log (it drops entries when overloaded).
#
# Env: RATES (1000,2500,5000,10000,20000,35000,50000)  STEP (8s)  WORKERS (64)
#      HOT distinct hot names (1000). Against a recursive holed each one is a real lookup
#      of a nonexistent name under .test, so use a small HOT (e.g. 20) with TARGET.
#      MIX hot,miss,blocked weights (70,20,10; 80,0,20 with TARGET)
#      PID holed pid for RSS (auto-detected with TARGET if one holed is running)
#      CACHE_SIZE, DNS_PORT, STUB_PORT: self-contained mode only (10000, 15300, 15399)
set -euo pipefail
cd "$(dirname "$0")/.."

RATES=${RATES:-1000,2500,5000,10000,20000,35000,50000}
STEP=${STEP:-8s}
WORKERS=${WORKERS:-64}
TARGET=${TARGET:-}
BLOCKED_FILE=${BLOCKED_FILE:-}

tmp=$(mktemp -d)
pids=()
cleanup() {
  for p in "${pids[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  rm -rf "$tmp"
}
trap cleanup EXIT INT TERM

echo "building load generator..."
go build -o "$tmp/dnsload" ./cmd/dnsload
ulimit -n 65536 2>/dev/null || echo "warning: could not raise open-file limit; high WORKERS may fail" >&2

if [ -n "$TARGET" ]; then
  MIX=${MIX:-80,0,20}
  server=$TARGET
  holed=${PID:-$(pgrep -x holed | head -1 || true)}
  [ -n "$BLOCKED_FILE" ] && [ ! -r "$BLOCKED_FILE" ] && { echo "cannot read BLOCKED_FILE $BLOCKED_FILE" >&2; exit 1; }
  echo "testing existing instance at $server (pid ${holed:-unknown})"
else
  MIX=${MIX:-70,20,10}
  CACHE_SIZE=${CACHE_SIZE:-10000}
  DNS_PORT=${DNS_PORT:-15300}
  STUB_PORT=${STUB_PORT:-15399}
  for port in "$DNS_PORT" "$STUB_PORT"; do
    if ss -lun 2>/dev/null | awk '{print $5}' | grep -q ":$port\$"; then
      echo "port $port is already in use; set DNS_PORT/STUB_PORT" >&2
      exit 1
    fi
  done
  go build -o "$tmp/holed" ./cmd/holed

  # 1000 blocked names, loaded through the real gravity path.
  BLOCKED_FILE=$tmp/blocked.txt
  for i in $(seq 1000); do echo "block$i.blocked.test"; done > "$BLOCKED_FILE"

  cat > "$tmp/holed.toml" <<CFG
[log]
level = "warn"
[dns]
listen = ["127.0.0.1:$DNS_PORT"]
mode = "forward"
dnssec = false
upstreams = ["127.0.0.1:$STUB_PORT"]
[dns.cache]
size = $CACHE_SIZE
[storage]
gravity_db = "$tmp/gravity.db"
queries_db = "$tmp/queries.db"
[api]
listen = ""
CFG
  "$tmp/holed" -config "$tmp/holed.toml" -add-list "$BLOCKED_FILE" >/dev/null
  "$tmp/holed" -config "$tmp/holed.toml" -gravity

  "$tmp/dnsload" stub -listen "127.0.0.1:$STUB_PORT" & pids+=($!)
  "$tmp/holed" -config "$tmp/holed.toml" 2>"$tmp/holed.log" & holed=$!; pids+=($holed)
  for _ in $(seq 50); do
    grep -q "holed started" "$tmp/holed.log" 2>/dev/null && break
    kill -0 "$holed" 2>/dev/null || { cat "$tmp/holed.log" >&2; echo "holed exited" >&2; exit 1; }
    sleep 0.2
  done
  sleep 0.5 # let the stub bind
  server=127.0.0.1:$DNS_PORT
fi

echo
echo "server $server | mix hot,miss,blocked = $MIX | $WORKERS workers | $STEP per step"
echo "(loss/servfail are the signals; the query log drops entries when overloaded by design)"
echo
args=(run -server "$server" -rates "$RATES" -step "$STEP" -workers "$WORKERS" -mix "$MIX" -hot "${HOT:-1000}" -pid "${holed:-0}")
[ -n "$BLOCKED_FILE" ] && args+=(-blocked "$BLOCKED_FILE")
"$tmp/dnsload" "${args[@]}"
echo
if [ -z "$TARGET" ] && [ -s "$tmp/holed.log" ]; then echo "holed warnings/errors:"; sort "$tmp/holed.log" | uniq -c | sort -rn | head -5; fi

#!/usr/bin/env bash
# Build hyperbyte-gateway with profile-guided optimisation (PGO).
#
#   pgo/build.sh OUT_BINARY
#
# 1. Builds an instrumented binary (-Cprofile-generate).
# 2. Trains it for about a minute: HTTP/1.1, HTTP/1.1 over TLS and HTTP/2, GETs and
#    gzipped Telegraf-style POSTs, from oha against a local nginx origin.
# 3. Stops it with SIGTERM (a clean exit writes the profile), merges the profile and
#    builds the release binary with -Cprofile-use.
#
# Measured on a 48-core node: 4-9% more requests per CPU-second on HTTP/1.1 and
# HTTP/1.1 over TLS, 30-54% on HTTP/2. The profile always comes from the compiler that
# uses it, on the architecture being built. Needs: cargo, rustup's llvm-tools, nginx,
# oha, openssl.
#
# Environment: PGO_SECS (seconds per load, 10), PGO_CONNS (connections, 64).
set -euo pipefail

OUT=$(readlink -f "$1")
cd "$(dirname "$0")/.."
SECS=${PGO_SECS:-10} CONNS=${PGO_CONNS:-64}
WORK=$(mktemp -d)
HTTP=19180 HTTPS=19543 HEALTH=19154 ORIGIN=19100 HOST=pgo.example.com
PROFDATA=$(ls "$(rustc --print sysroot)"/lib/rustlib/*/bin/llvm-profdata | head -1)

GW="" NGINX=""
cleanup() {
  [ -n "$GW" ] && kill "$GW" 2>/dev/null || true
  [ -n "$NGINX" ] && kill "$NGINX" 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT

echo "== pgo: instrumented build"
RUSTFLAGS="-Cprofile-generate=$WORK/raw" cargo build --release --locked --bin hyperbyte-gateway --target-dir "$WORK/target-gen"

echo "== pgo: training"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=$HOST" -addext "subjectAltName=DNS:$HOST" \
  -keyout "$WORK/key.pem" -out "$WORK/cert.pem" 2>/dev/null
python3 - "$WORK/body.gz" <<'PY'
import gzip, random, sys
random.seed(1)
lines = "".join(f"cpu,cpu=cpu{i},host=h usage_user={random.random()*100:.4f},usage_system={random.random()*100:.4f} 1765000000000000000\n" for i in range(40))
open(sys.argv[1], "wb").write(gzip.compress(lines.encode()))
PY
cat >"$WORK/nginx.conf" <<EOF
daemon off;
worker_processes 2;
pid $WORK/nginx.pid;
error_log stderr error;
events { worker_connections 4096; }
http {
  access_log off; client_body_temp_path $WORK; client_max_body_size 16m;
  keepalive_requests 10000000;
  server { listen 127.0.0.1:$ORIGIN;
    location /api/v2/write { return 204; }
    location / { return 200 "ok"; } }
}
EOF
nginx -c "$WORK/nginx.conf" & NGINX=$!
LLVM_PROFILE_FILE="$WORK/raw/hbg-%p-%m.profraw" "$WORK/target-gen/release/hyperbyte-gateway" \
  --static-mode --threads 2 --http-port $HTTP --https-port $HTTPS --healthz-port $HEALTH \
  --host $HOST --path / --upstream 127.0.0.1:$ORIGIN --tls-cert "$WORK/cert.pem" --tls-key "$WORK/key.pem" \
  --handoff-socket "$WORK/h1.sock" >"$WORK/gateway.log" 2>&1 & GW=$!
for _ in $(seq 100); do (exec 3<>/dev/tcp/127.0.0.1/$HTTPS) 2>/dev/null && break; sleep 0.1; done

load() { # name, oha args...
  local name=$1; shift
  printf '%-9s ' "$name"
  oha --no-tui --insecure -z "${SECS}s" -c "$CONNS" \
    --connect-to "$HOST:$HTTP:127.0.0.1:$HTTP" --connect-to "$HOST:$HTTPS:127.0.0.1:$HTTPS" "$@" \
    | grep -E "Success rate|Requests/sec" | tr -s ' \t' ' ' | tr '\n' ' '
  echo
}
POST=(-m POST -D "$WORK/body.gz" -H "Content-Encoding: gzip" -H "Content-Type: text/plain; charset=utf-8")
load "h1 GET"   "http://$HOST:$HTTP/"
load "h1s GET"  "https://$HOST:$HTTPS/"
load "h2 GET"   --http2 "https://$HOST:$HTTPS/"
load "h1 POST"  "${POST[@]}" "http://$HOST:$HTTP/api/v2/write"
load "h1s POST" "${POST[@]}" "https://$HOST:$HTTPS/api/v2/write"
load "h2 POST"  --http2 "${POST[@]}" "https://$HOST:$HTTPS/api/v2/write"

kill -TERM "$GW"; wait "$GW" || true; GW=""
"$PROFDATA" merge -o "$WORK/merged.profdata" "$WORK"/raw/*.profraw
echo "== pgo: profile $(du -h "$WORK/merged.profdata" | cut -f1)"

echo "== pgo: optimised build"
RUSTFLAGS="-Cprofile-use=$WORK/merged.profdata" cargo build --release --locked --bin hyperbyte-gateway --target-dir "$WORK/target-use"
cp "$WORK/target-use/release/hyperbyte-gateway" "$OUT"
echo "== pgo: built $OUT"

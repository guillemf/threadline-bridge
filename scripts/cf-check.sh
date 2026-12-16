#!/usr/bin/env bash
# Checks the hosted bridge end to end, locally: the production wasm carries no dev surface, the
# worker runs under `wrangler dev` (workerd, no Cloudflare account, no network to Cloudflare),
# and the shared protocol suite plus the Cloudflare scenarios pass against it over HTTP.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
crate="$root/crates/bridge-cloudflare"
port="${BRIDGE_CF_PORT:-8787}"
log="$(mktemp -t wrangler-dev.XXXXXX)"
export WRANGLER_SEND_METRICS=false CI=1

echo "== production build has no dev surface"
cargo build --release --target wasm32-unknown-unknown -p bridge-cloudflare --manifest-path "$root/Cargo.toml"
if grep -aq "__dev" "$root/target/wasm32-unknown-unknown/release/bridge_cloudflare.wasm"; then
    echo "the production wasm contains the dev surface" >&2
    exit 1
fi

echo "== local worker"
(cd "$root" && cargo run --release -q -p bridge-tokens --bin dev-keys >"$crate/.dev.vars")
(cd "$crate" && npm ci --ignore-scripts --no-audit --no-fund >/dev/null)
# A clean slate for the state-scanning test: only this run's data is on disk.
rm -rf "$crate/.wrangler/state"
if curl -s -o /dev/null "http://127.0.0.1:$port/health"; then
    echo "port $port is in use" >&2
    exit 1
fi
(cd "$crate" && exec npx wrangler dev --config wrangler.dev.toml --port "$port" --ip 127.0.0.1 >"$log" 2>&1) &
worker=$!
trap 'kill "$worker" 2>/dev/null || true; wait "$worker" 2>/dev/null || true' EXIT

for _ in $(seq 1 150); do
    if curl -s -m 5 "http://127.0.0.1:$port/health" | grep -q '^ok$'; then ready=1; break; fi
    kill -0 "$worker" 2>/dev/null || { echo "wrangler dev exited:" >&2; cat "$log" >&2; exit 1; }
    sleep 2
done
[ "${ready:-0}" = 1 ] || { echo "the worker did not come up:" >&2; tail -40 "$log" >&2; exit 1; }

echo "== protocol suite and Cloudflare scenarios"
BRIDGE_CF_URL="http://127.0.0.1:$port" cargo test --manifest-path "$root/Cargo.toml" -p bridge-cloudflare-tests

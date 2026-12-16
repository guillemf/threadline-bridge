# Same gates as CI.
check:
    cargo fmt --all --check
    cargo clippy --workspace --all-targets -- -D warnings
    cargo test --workspace
    cargo deny check

# The hosted bridge (Cloudflare Worker), all local: wasm clippy, then the protocol suite against
# `wrangler dev`. Needs the wasm32 target, `worker-build` and Node. Never touches a Cloudflare account.
cf-check:
    cargo clippy --target wasm32-unknown-unknown -p bridge-cloudflare -- -D warnings
    cargo clippy --target wasm32-unknown-unknown -p bridge-cloudflare --features dev -- -D warnings
    scripts/cf-check.sh

# Throwaway issuer keys for local runs, into the git-ignored .dev.vars.
dev-keys:
    cargo run --release -q -p bridge-tokens --bin dev-keys > crates/bridge-cloudflare/.dev.vars

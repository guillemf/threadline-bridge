//! The hosted Threadline bridge as a Cloudflare Worker.
//!
//! One Durable Object per mailbox holds its SQLite storage and runs `bridge-core` over it; a
//! spent-token Durable Object per (month, shard) makes tokens single-use across mailboxes;
//! an issuer Durable Object per licence-key hash keeps the monthly draw counts. The Worker
//! itself routes and issues tokens. It never reads a client address, and `wrangler.toml` keeps
//! Cloudflare's own logging off. See the README for the design.

// The pure modules are used by the wasm code only; on the host they exist to be unit-tested.
#![cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]

mod alarm;
mod route;
mod status;

#[cfg(target_arch = "wasm32")]
mod wasm;

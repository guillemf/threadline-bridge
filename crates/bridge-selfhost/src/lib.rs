//! Self-hosted Threadline bridge: an axum HTTP API over bridge-core, SQLite storage and an
//! operator access key. The server never reads the peer address.

pub mod app;
pub mod authority;
pub mod config;
pub mod runtime;
pub mod store;

pub use app::{router, SharedBridge};
pub use config::{Config, ConfigError};

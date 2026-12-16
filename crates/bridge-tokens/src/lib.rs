//! Single-use write tokens for the hosted Threadline bridge: RFC 9474 blind RSA
//! (RSABSSA-SHA384-PSS-Randomized, 2048-bit), one key per calendar month.
//!
//! No I/O and no async: the Cloudflare adapter, the Threadline app and the tests share this
//! one definition of the wire format, the validity rules and the issuance policy.
//! See `docs/tokens.md`.

mod client;
mod error;
mod issuer;
mod keys;
mod month;
pub mod policy;
mod token;

pub use client::PendingToken;
pub use error::TokenError;
pub use issuer::{polar_verdict, IssueError, Verdict};
pub use keys::{MonthPublic, MonthSecret, KEY_BITS};
pub use month::{Month, GRACE_SECS};
pub use token::{Token, TokenId, SHARDS, SIGNATURE_LEN, WIRE_LEN};

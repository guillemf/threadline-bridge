//! Protocol types, mailbox rules, quotas and expiry for the Threadline bridge.
//!
//! No I/O and no async runtime: adapters supply storage, time, randomness and write
//! authorisation through the traits in [`ports`]. The bridge has no notion of sync groups.

mod bridge;
mod error;
mod limits;
mod ports;
mod types;

pub use bridge::Bridge;
pub use error::{BridgeError, StoreError};
pub use limits::Limits;
pub use ports::{Clock, Entropy, MailboxKeys, MailboxRecord, MailboxStore, Totals, UsageKind, WriteAuthority};
pub use types::*;

#[cfg(test)]
mod test_support;
#[cfg(test)]
mod tests;

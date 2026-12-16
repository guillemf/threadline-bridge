//! Quotas, caps and lifetimes. Every value is configurable by the adapter.

use crate::types::Timestamp;

/// Per-mailbox quotas, global caps and lifetimes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    /// Envelopes one mailbox may hold unacknowledged.
    pub max_envelopes_per_mailbox: u64,
    /// Bytes one mailbox may hold unacknowledged.
    pub max_bytes_per_mailbox: u64,
    /// Mailboxes the bridge may hold in total.
    pub max_mailboxes: u64,
    /// Bytes the bridge may hold in total.
    pub max_total_bytes: u64,
    /// Seconds an unacknowledged envelope lives.
    pub envelope_ttl_secs: Timestamp,
    /// Seconds a challenge nonce stays valid.
    pub challenge_ttl_secs: Timestamp,
    /// Live challenges one mailbox may have outstanding.
    pub max_pending_challenges: u64,
    /// Largest page a list request may return.
    pub max_list_page: usize,
}

impl Default for Limits {
    /// Spike §3.4 defaults: 500 envelopes and 5 MiB per mailbox, 14 days TTL.
    fn default() -> Self {
        Self {
            max_envelopes_per_mailbox: 500,
            max_bytes_per_mailbox: 5 * 1024 * 1024,
            max_mailboxes: 10_000,
            max_total_bytes: 1024 * 1024 * 1024,
            envelope_ttl_secs: 14 * 24 * 60 * 60,
            challenge_ttl_secs: 60,
            max_pending_challenges: 16,
            max_list_page: 100,
        }
    }
}

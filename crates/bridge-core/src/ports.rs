//! Ports an adapter implements. The core calls them under external serialisation: one
//! operation at a time per bridge (self-host: a mutex; Cloudflare: one Durable Object).

use crate::error::{BridgeError, StoreError};
use crate::types::{EnvelopeId, MailboxId, Nonce, StoredEnvelope, Timestamp};

/// Source of the current time.
pub trait Clock {
    /// Seconds since the Unix epoch.
    fn now(&self) -> Timestamp;
}

impl<T: Clock + ?Sized> Clock for std::sync::Arc<T> {
    fn now(&self) -> Timestamp {
        (**self).now()
    }
}

/// Source of cryptographically secure random bytes (challenge nonces).
pub trait Entropy {
    /// Fills `buffer` with random bytes.
    fn fill(&self, buffer: &mut [u8]);
}

/// Decides whether a request may create or renew a mailbox. Posting is authorised by the
/// mailbox's own delivery capability and reads, acks and deletion by its signature; neither goes
/// through here.
///
/// Authorising may *redeem* the credential: a single-use token is spent by the call that accepts
/// it, so the authority (not the core) owns the spent-token record. A reusable key (self-host)
/// just stays valid.
pub trait WriteAuthority {
    /// `credential` is the bearer credential from the `Authorization` header, if any; `now` lets
    /// a token authority check the credential's validity period.
    ///
    /// # Errors
    /// [`BridgeError::NotAuthorised`] to refuse.
    fn authorise(&mut self, credential: Option<&str>, now: Timestamp) -> Result<(), BridgeError>;
}

/// The two counters a mailbox keeps, each over its own period.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum UsageKind {
    /// Every request addressed to the mailbox, per minute.
    Requests = 1,
    /// Envelopes posted, per UTC day.
    Posts = 2,
}

/// A mailbox as stored: its key and what it currently holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailboxRecord {
    /// Ed25519 verification key bytes.
    pub verification_key: [u8; 32],
    /// SHA-256 of the delivery capability; the capability itself is never stored.
    pub delivery_verifier: [u8; 32],
    /// Envelopes held.
    pub envelopes: u64,
    /// Bytes held.
    pub bytes: u64,
    /// When the mailbox was created or last renewed.
    pub renewed_at: Timestamp,
}

/// The two secrets-derived values a client registers when it creates a mailbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MailboxKeys {
    /// Ed25519 verification key: reads, acks and deletion are signed with it.
    pub verification_key: [u8; 32],
    /// SHA-256 of the delivery capability: posting presents the capability itself.
    pub delivery_verifier: [u8; 32],
}

/// What the whole bridge holds, for the global caps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Totals {
    /// Mailboxes held.
    pub mailboxes: u64,
    /// Envelope bytes held.
    pub bytes: u64,
}

/// Persistence for mailboxes, envelopes and challenges. Rules live in the core; this only stores.
pub trait MailboxStore {
    /// Returns the mailbox, if present.
    ///
    /// # Errors
    /// [`StoreError`] when the backend fails.
    fn mailbox(&self, id: &MailboxId) -> Result<Option<MailboxRecord>, StoreError>;
    /// Counts of mailboxes and bytes across the bridge.
    ///
    /// # Errors
    /// [`StoreError`] when the backend fails.
    fn totals(&self) -> Result<Totals, StoreError>;
    /// Inserts a mailbox. The core has checked it does not exist.
    ///
    /// # Errors
    /// [`StoreError`] when the backend fails.
    fn create_mailbox(&mut self, id: &MailboxId, keys: &MailboxKeys, now: Timestamp) -> Result<(), StoreError>;
    /// Records a renewal at `now`.
    ///
    /// # Errors
    /// [`StoreError`] when the backend fails.
    fn renew_mailbox(&mut self, id: &MailboxId, now: Timestamp) -> Result<(), StoreError>;
    /// Adds one to the mailbox's `kind` counter for `period` and returns the new count. A
    /// counter whose stored period differs starts again from one, so only the current period
    /// is kept.
    ///
    /// # Errors
    /// [`StoreError`] when the backend fails.
    fn bump_usage(&mut self, id: &MailboxId, kind: UsageKind, period: u64) -> Result<u64, StoreError>;
    /// Removes the mailbox with its envelopes, challenges and counters.
    ///
    /// # Errors
    /// [`StoreError`] when the backend fails.
    fn delete_mailbox(&mut self, id: &MailboxId) -> Result<(), StoreError>;
    /// Appends an envelope and returns its id.
    ///
    /// # Errors
    /// [`StoreError`] when the backend fails.
    fn append_envelope(&mut self, id: &MailboxId, body: &[u8], now: Timestamp) -> Result<EnvelopeId, StoreError>;
    /// Up to `limit` envelopes with id greater than `after`, oldest first.
    ///
    /// # Errors
    /// [`StoreError`] when the backend fails.
    fn envelopes_after(
        &self,
        id: &MailboxId,
        after: EnvelopeId,
        limit: usize,
    ) -> Result<Vec<StoredEnvelope>, StoreError>;
    /// Deletes the given envelopes in one transaction; ids that are already gone are skipped.
    ///
    /// # Errors
    /// [`StoreError`] when the backend fails.
    fn delete_envelopes(&mut self, id: &MailboxId, envelopes: &[EnvelopeId]) -> Result<(), StoreError>;
    /// Deletes envelopes received strictly before `cutoff`; returns how many.
    ///
    /// # Errors
    /// [`StoreError`] when the backend fails.
    fn delete_envelopes_received_before(&mut self, cutoff: Timestamp) -> Result<u64, StoreError>;
    /// Stores an issued challenge.
    ///
    /// # Errors
    /// [`StoreError`] when the backend fails.
    fn put_challenge(&mut self, id: &MailboxId, nonce: &Nonce, expires_at: Timestamp) -> Result<(), StoreError>;
    /// Removes the challenge and returns its expiry, so a nonce works once.
    ///
    /// # Errors
    /// [`StoreError`] when the backend fails.
    fn take_challenge(&mut self, id: &MailboxId, nonce: &Nonce) -> Result<Option<Timestamp>, StoreError>;
    /// Challenges of this mailbox that have not expired at `now`.
    ///
    /// # Errors
    /// [`StoreError`] when the backend fails.
    fn live_challenges(&self, id: &MailboxId, now: Timestamp) -> Result<u64, StoreError>;
    /// Deletes challenges that expired at or before `now`.
    ///
    /// # Errors
    /// [`StoreError`] when the backend fails.
    fn delete_challenges_expired_by(&mut self, now: Timestamp) -> Result<(), StoreError>;
}

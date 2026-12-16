//! The bridge service: every rule, expressed over the ports.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::error::BridgeError;
use crate::limits::Limits;
use crate::ports::{Clock, Entropy, MailboxKeys, MailboxRecord, MailboxStore, WriteAuthority};
use crate::types::{
    challenge_message, Action, Challenge, EnvelopeId, EnvelopeList, EnvelopeView, MailboxId, Nonce, PostedEnvelope,
    SignedChallenge, BUCKET_SIZES,
};

/// Mailbox rules over an adapter's storage, clock, entropy and write authority.
pub struct Bridge<S, A, C, E> {
    store: S,
    authority: A,
    clock: C,
    entropy: E,
    limits: Limits,
}

impl<S: MailboxStore, A: WriteAuthority, C: Clock, E: Entropy> Bridge<S, A, C, E> {
    /// Assembles a bridge.
    pub fn new(store: S, authority: A, clock: C, entropy: E, limits: Limits) -> Self {
        Self {
            store,
            authority,
            clock,
            entropy,
            limits,
        }
    }

    /// Creates a mailbox with a client-chosen id and its verification key.
    ///
    /// # Errors
    /// Not authorised, invalid key, duplicate id, global mailbox cap, or storage failure.
    pub fn create_mailbox(
        &mut self,
        credential: Option<&str>,
        id: &MailboxId,
        keys: &MailboxKeys,
    ) -> Result<(), BridgeError> {
        self.authority.authorise(credential)?;
        VerifyingKey::from_bytes(&keys.verification_key).map_err(|_| BridgeError::InvalidKey)?;
        if self.store.mailbox(id)?.is_some() {
            return Err(BridgeError::MailboxExists);
        }
        if self.store.totals()?.mailboxes >= self.limits.max_mailboxes {
            return Err(BridgeError::GlobalCap);
        }
        Ok(self.store.create_mailbox(id, keys, self.clock.now())?)
    }

    /// Stores an opaque envelope. Its length must be exactly one bucket size, and the caller
    /// must present the mailbox's delivery capability (base64url, no padding). An unknown
    /// mailbox answers like a wrong capability, so posting reveals no mailbox exists.
    ///
    /// # Errors
    /// Not authorised, bad size, a quota or cap reached, or storage failure.
    pub fn post(
        &mut self,
        capability: Option<&str>,
        id: &MailboxId,
        body: &[u8],
    ) -> Result<PostedEnvelope, BridgeError> {
        let mailbox = self.store.mailbox(id)?;
        let mailbox = mailbox
            .filter(|m| holds_capability(m, capability))
            .ok_or(BridgeError::NotAuthorised)?;
        if !BUCKET_SIZES.contains(&body.len()) {
            return Err(BridgeError::EnvelopeSizeInvalid);
        }
        let size = body.len() as u64;
        if mailbox.envelopes >= self.limits.max_envelopes_per_mailbox
            || mailbox.bytes + size > self.limits.max_bytes_per_mailbox
        {
            return Err(BridgeError::MailboxQuota);
        }
        if self.store.totals()?.bytes + size > self.limits.max_total_bytes {
            return Err(BridgeError::GlobalCap);
        }
        let envelope_id = self.store.append_envelope(id, body, self.clock.now())?;
        Ok(PostedEnvelope { envelope_id })
    }

    /// Issues a single-use, short-lived nonce for the mailbox.
    ///
    /// # Errors
    /// Unknown mailbox, too many live challenges, or storage failure.
    pub fn challenge(&mut self, id: &MailboxId) -> Result<Challenge, BridgeError> {
        self.store.mailbox(id)?.ok_or(BridgeError::MailboxNotFound)?;
        let now = self.clock.now();
        if self.store.live_challenges(id, now)? >= self.limits.max_pending_challenges {
            return Err(BridgeError::TooManyChallenges);
        }
        let mut nonce = Nonce([0; 32]);
        self.entropy.fill(&mut nonce.0);
        let expires_at = now + self.limits.challenge_ttl_secs;
        self.store.put_challenge(id, &nonce, expires_at)?;
        Ok(Challenge {
            nonce: nonce.to_string(),
            expires_at,
        })
    }

    /// Lists envelopes after the cursor. Needs the mailbox's signature.
    ///
    /// # Errors
    /// Challenge rejected, unknown mailbox, or storage failure.
    pub fn list(
        &mut self,
        id: &MailboxId,
        proof: &SignedChallenge,
        after: EnvelopeId,
        limit: Option<usize>,
    ) -> Result<EnvelopeList, BridgeError> {
        self.verify(Action::Read, id, proof)?;
        let limit = limit
            .unwrap_or(self.limits.max_list_page)
            .min(self.limits.max_list_page);
        let stored = self.store.envelopes_after(id, after, limit)?;
        Ok(EnvelopeList {
            envelopes: stored.into_iter().map(EnvelopeView::from).collect(),
        })
    }

    /// Acknowledges (deletes) one envelope. Needs the mailbox's signature.
    ///
    /// # Errors
    /// Challenge rejected, unknown mailbox, or storage failure. Acknowledging an envelope
    /// that is already gone is not an error: acks are idempotent.
    pub fn acknowledge(
        &mut self,
        id: &MailboxId,
        envelope: EnvelopeId,
        proof: &SignedChallenge,
    ) -> Result<(), BridgeError> {
        self.verify(Action::Acknowledge, id, proof)?;
        self.store.delete_envelope(id, envelope)?;
        Ok(())
    }

    /// Deletes the mailbox and everything in it. Needs the mailbox's signature.
    ///
    /// # Errors
    /// Challenge rejected, unknown mailbox, or storage failure.
    pub fn delete_mailbox(&mut self, id: &MailboxId, proof: &SignedChallenge) -> Result<(), BridgeError> {
        self.verify(Action::DeleteMailbox, id, proof)?;
        Ok(self.store.delete_mailbox(id)?)
    }

    /// Expiry pass: drops envelopes past their TTL and expired challenges. Returns the
    /// number of envelopes dropped. Adapters call it on a timer.
    ///
    /// # Errors
    /// Storage failure.
    pub fn expire(&mut self) -> Result<u64, BridgeError> {
        let now = self.clock.now();
        self.store.delete_challenges_expired_by(now)?;
        let cutoff = now.saturating_sub(self.limits.envelope_ttl_secs);
        Ok(self.store.delete_envelopes_received_before(cutoff)?)
    }

    /// Consumes the nonce (whatever the outcome) and checks it is live and signed by the key
    /// for this action.
    fn verify(&mut self, action: Action, id: &MailboxId, proof: &SignedChallenge) -> Result<(), BridgeError> {
        let mailbox = self.store.mailbox(id)?.ok_or(BridgeError::MailboxNotFound)?;
        let expires_at = self
            .store
            .take_challenge(id, &proof.nonce)?
            .ok_or(BridgeError::ChallengeRejected)?;
        if expires_at <= self.clock.now() {
            return Err(BridgeError::ChallengeRejected);
        }
        let key = VerifyingKey::from_bytes(&mailbox.verification_key).map_err(|_| BridgeError::InvalidKey)?;
        let signature = Signature::from_bytes(&proof.signature);
        key.verify_strict(&challenge_message(action, id, &proof.nonce), &signature)
            .map_err(|_| BridgeError::ChallengeRejected)
    }
}

/// Constant-time check of a presented capability against the stored SHA-256 verifier.
fn holds_capability(mailbox: &MailboxRecord, capability: Option<&str>) -> bool {
    let Some(raw) = capability.and_then(|text| URL_SAFE_NO_PAD.decode(text).ok()) else {
        return false;
    };
    bool::from(Sha256::digest(raw).as_slice().ct_eq(&mailbox.delivery_verifier))
}

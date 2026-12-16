//! The bridge service: every rule, expressed over the ports.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::error::BridgeError;
use crate::limits::Limits;
use crate::ports::{Clock, Entropy, MailboxKeys, MailboxRecord, MailboxStore, UsageKind, WriteAuthority};
use crate::types::{
    challenge_message, Action, Challenge, EnvelopeId, EnvelopeList, EnvelopeView, MailboxId, Nonce, PostedEnvelope,
    SignedChallenge, BUCKET_SIZES,
};

const SECS_PER_MINUTE: u64 = 60;
const SECS_PER_DAY: u64 = 24 * 60 * 60;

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
        self.authority.authorise(credential, self.clock.now())?;
        self.check_creatable(id, keys)?;
        Ok(self.store.create_mailbox(id, keys, self.clock.now())?)
    }

    /// Whether [`Bridge::create_mailbox`] would get past everything but authorisation: a valid
    /// key, a free id and room under the global cap. Changes nothing. An adapter that spends a
    /// single-use credential asynchronously calls this first, so a request that was never going
    /// to succeed does not cost a token. Only call it for an already authorised caller: the
    /// answer tells whether an id is taken.
    ///
    /// # Errors
    /// Invalid key, duplicate id, global mailbox cap, or storage failure.
    pub fn check_creatable(&self, id: &MailboxId, keys: &MailboxKeys) -> Result<(), BridgeError> {
        VerifyingKey::from_bytes(&keys.verification_key).map_err(|_| BridgeError::InvalidKey)?;
        if self.store.mailbox(id)?.is_some() {
            return Err(BridgeError::MailboxExists);
        }
        if let Some(cap) = self.limits.max_mailboxes {
            if self.store.totals()?.mailboxes >= cap {
                return Err(BridgeError::GlobalCap);
            }
        }
        Ok(())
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
        let mailbox = self.store.mailbox(id)?.ok_or(BridgeError::NotAuthorised)?;
        self.throttle(id)?;
        if !holds_capability(&mailbox, capability) {
            return Err(BridgeError::NotAuthorised);
        }
        self.check_posting_window(&mailbox)?;
        if !BUCKET_SIZES.contains(&body.len()) {
            return Err(BridgeError::EnvelopeSizeInvalid);
        }
        let size = body.len() as u64;
        // A post refused below (mailbox quota, global cap) still spends today's allowance:
        // counting before the checks keeps the counter to one write.
        if self
            .store
            .bump_usage(id, UsageKind::Posts, self.clock.now() / SECS_PER_DAY)?
            > self.limits.max_posts_per_day
        {
            return Err(BridgeError::DailyPostQuota);
        }
        if mailbox.envelopes >= self.limits.max_envelopes_per_mailbox
            || mailbox.bytes + size > self.limits.max_bytes_per_mailbox
        {
            return Err(BridgeError::MailboxQuota);
        }
        if let Some(cap) = self.limits.max_total_bytes {
            if self.store.totals()?.bytes + size > cap {
                return Err(BridgeError::GlobalCap);
            }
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
        self.throttle(id)?;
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

    /// Acknowledges (deletes) the named envelopes under one signature, so a receiver can leave
    /// some queued (for instance one it cannot read yet). Needs the mailbox's signature.
    ///
    /// # Errors
    /// [`BridgeError::AckBatchInvalid`] for an empty list or more than one list page of ids
    /// (checked before the nonce is spent); challenge rejected, unknown mailbox, or storage
    /// failure. An id that is already gone is not an error: acks are idempotent.
    pub fn acknowledge(
        &mut self,
        id: &MailboxId,
        envelopes: &[EnvelopeId],
        proof: &SignedChallenge,
    ) -> Result<(), BridgeError> {
        if envelopes.is_empty() || envelopes.len() > self.limits.max_list_page {
            return Err(BridgeError::AckBatchInvalid);
        }
        self.verify(Action::Acknowledge, id, proof)?;
        Ok(self.store.delete_envelopes(id, envelopes)?)
    }

    /// Deletes the mailbox and everything in it. Needs the mailbox's signature.
    ///
    /// # Errors
    /// Challenge rejected, unknown mailbox, or storage failure.
    pub fn delete_mailbox(&mut self, id: &MailboxId, proof: &SignedChallenge) -> Result<(), BridgeError> {
        self.verify(Action::DeleteMailbox, id, proof)?;
        Ok(self.store.delete_mailbox(id)?)
    }

    /// Renews the mailbox: reopens its posting window from now. Needs a valid write credential
    /// (a token spent per renewal) and the mailbox's signature over a challenge made for
    /// [`Action::Renew`]. The signature is checked first, so a bad proof never spends a token.
    ///
    /// # Errors
    /// Challenge rejected, not authorised, unknown mailbox, or storage failure.
    pub fn renew_mailbox(
        &mut self,
        credential: Option<&str>,
        id: &MailboxId,
        proof: &SignedChallenge,
    ) -> Result<(), BridgeError> {
        self.verify_renewal_proof(id, proof)?;
        self.renew_after_proof(credential, id)
    }

    /// First half of [`Bridge::renew_mailbox`]: consumes the nonce and checks the renewal
    /// signature. An adapter whose credential can only be spent asynchronously runs this, spends
    /// the credential, then calls [`Bridge::renew_after_proof`], so a bad proof never reaches the
    /// spending step.
    ///
    /// # Errors
    /// Challenge rejected, unknown mailbox, rate limited, or storage failure.
    pub fn verify_renewal_proof(&mut self, id: &MailboxId, proof: &SignedChallenge) -> Result<(), BridgeError> {
        self.verify(Action::Renew, id, proof)
    }

    /// Second half of [`Bridge::renew_mailbox`]: authorises the credential and records the
    /// renewal. The caller has just run [`Bridge::verify_renewal_proof`].
    ///
    /// # Errors
    /// Not authorised, or storage failure.
    pub fn renew_after_proof(&mut self, credential: Option<&str>, id: &MailboxId) -> Result<(), BridgeError> {
        self.authority.authorise(credential, self.clock.now())?;
        Ok(self.store.renew_mailbox(id, self.clock.now())?)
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
        self.throttle(id)?;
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

impl<S: MailboxStore, A: WriteAuthority, C: Clock, E: Entropy> Bridge<S, A, C, E> {
    /// Counts one request against the mailbox's per-minute allowance (fixed one-minute windows).
    fn throttle(&mut self, id: &MailboxId) -> Result<(), BridgeError> {
        let window = self.clock.now() / SECS_PER_MINUTE;
        if self.store.bump_usage(id, UsageKind::Requests, window)? > self.limits.max_requests_per_minute {
            return Err(BridgeError::RateLimited);
        }
        Ok(())
    }

    fn check_posting_window(&self, mailbox: &MailboxRecord) -> Result<(), BridgeError> {
        match self.limits.posting_window_secs {
            Some(window) if self.clock.now().saturating_sub(mailbox.renewed_at) > window => {
                Err(BridgeError::PostingWindowClosed)
            }
            _ => Ok(()),
        }
    }
}

/// Constant-time check of a presented capability against the stored SHA-256 verifier.
fn holds_capability(mailbox: &MailboxRecord, capability: Option<&str>) -> bool {
    let Some(raw) = capability.and_then(|text| URL_SAFE_NO_PAD.decode(text).ok()) else {
        return false;
    };
    bool::from(Sha256::digest(raw).as_slice().ct_eq(&mailbox.delivery_verifier))
}

//! Hand-written fakes for the ports.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

use crate::*;

/// A clock the test moves by hand.
#[derive(Clone, Default)]
pub struct ManualClock(pub Rc<Cell<u64>>);

impl Clock for ManualClock {
    fn now(&self) -> Timestamp {
        self.0.get()
    }
}

/// Counter-based "randomness": distinct, deterministic nonces.
#[derive(Default)]
pub struct CountingEntropy(Cell<u8>);

impl Entropy for CountingEntropy {
    fn fill(&self, buffer: &mut [u8]) {
        self.0.set(self.0.get() + 1);
        buffer.fill(self.0.get());
    }
}

/// Accepts exactly one credential.
pub struct FixedKey(pub &'static str);

impl WriteAuthority for FixedKey {
    fn authorise(&mut self, credential: Option<&str>, _now: Timestamp) -> Result<(), BridgeError> {
        if credential == Some(self.0) {
            Ok(())
        } else {
            Err(BridgeError::NotAuthorised)
        }
    }
}

/// Accepts any `token-*` credential once; a second presentation is refused.
#[derive(Default)]
pub struct SingleUseTokens(BTreeSet<String>);

impl WriteAuthority for SingleUseTokens {
    fn authorise(&mut self, credential: Option<&str>, _now: Timestamp) -> Result<(), BridgeError> {
        match credential {
            Some(token) if token.starts_with("token-") && self.0.insert(token.to_owned()) => Ok(()),
            _ => Err(BridgeError::NotAuthorised),
        }
    }
}

#[derive(Default)]
pub struct MemoryStore {
    mailboxes: BTreeMap<MailboxId, (MailboxKeys, Timestamp)>,
    usage: BTreeMap<(MailboxId, UsageKind), (u64, u64)>,
    envelopes: BTreeMap<(MailboxId, EnvelopeId), StoredEnvelope>,
    challenges: BTreeMap<(MailboxId, Nonce), Timestamp>,
    next_id: EnvelopeId,
}

impl MailboxStore for MemoryStore {
    fn mailbox(&self, id: &MailboxId) -> Result<Option<MailboxRecord>, StoreError> {
        let held = || self.envelopes.range((*id, 0)..=(*id, u64::MAX)).map(|(_, e)| e);
        Ok(self.mailboxes.get(id).map(|(keys, renewed_at)| MailboxRecord {
            renewed_at: *renewed_at,
            verification_key: keys.verification_key,
            delivery_verifier: keys.delivery_verifier,
            envelopes: held().count() as u64,
            bytes: held().map(|e| e.body.len() as u64).sum(),
        }))
    }
    fn totals(&self) -> Result<Totals, StoreError> {
        let bytes = self.envelopes.values().map(|e| e.body.len() as u64).sum();
        Ok(Totals {
            mailboxes: self.mailboxes.len() as u64,
            bytes,
        })
    }
    fn create_mailbox(&mut self, id: &MailboxId, keys: &MailboxKeys, now: Timestamp) -> Result<(), StoreError> {
        self.mailboxes.insert(*id, (*keys, now));
        Ok(())
    }
    fn renew_mailbox(&mut self, id: &MailboxId, now: Timestamp) -> Result<(), StoreError> {
        if let Some((_, renewed_at)) = self.mailboxes.get_mut(id) {
            *renewed_at = now;
        }
        Ok(())
    }
    fn bump_usage(&mut self, id: &MailboxId, kind: UsageKind, period: u64) -> Result<u64, StoreError> {
        let entry = self.usage.entry((*id, kind)).or_insert((period, 0));
        if entry.0 != period {
            *entry = (period, 0);
        }
        entry.1 += 1;
        Ok(entry.1)
    }
    fn delete_mailbox(&mut self, id: &MailboxId) -> Result<(), StoreError> {
        self.mailboxes.remove(id);
        self.usage.retain(|(m, _), _| m != id);
        self.envelopes.retain(|(m, _), _| m != id);
        self.challenges.retain(|(m, _), _| m != id);
        Ok(())
    }
    fn append_envelope(&mut self, id: &MailboxId, body: &[u8], now: Timestamp) -> Result<EnvelopeId, StoreError> {
        self.next_id += 1;
        let envelope = StoredEnvelope {
            id: self.next_id,
            received_at: now,
            body: body.to_vec(),
        };
        self.envelopes.insert((*id, self.next_id), envelope);
        Ok(self.next_id)
    }
    fn envelopes_after(
        &self,
        id: &MailboxId,
        after: EnvelopeId,
        limit: usize,
    ) -> Result<Vec<StoredEnvelope>, StoreError> {
        let from = (*id, after.saturating_add(1));
        Ok(self
            .envelopes
            .range(from..=(*id, u64::MAX))
            .take(limit)
            .map(|(_, e)| e.clone())
            .collect())
    }
    fn delete_envelopes(&mut self, id: &MailboxId, envelopes: &[EnvelopeId]) -> Result<(), StoreError> {
        for envelope in envelopes {
            self.envelopes.remove(&(*id, *envelope));
        }
        Ok(())
    }
    fn delete_envelopes_received_before(&mut self, cutoff: Timestamp) -> Result<u64, StoreError> {
        let before = self.envelopes.len();
        self.envelopes.retain(|_, e| e.received_at >= cutoff);
        Ok((before - self.envelopes.len()) as u64)
    }
    fn put_challenge(&mut self, id: &MailboxId, nonce: &Nonce, expires_at: Timestamp) -> Result<(), StoreError> {
        self.challenges.insert((*id, *nonce), expires_at);
        Ok(())
    }
    fn take_challenge(&mut self, id: &MailboxId, nonce: &Nonce) -> Result<Option<Timestamp>, StoreError> {
        Ok(self.challenges.remove(&(*id, *nonce)))
    }
    fn live_challenges(&self, id: &MailboxId, now: Timestamp) -> Result<u64, StoreError> {
        Ok(self
            .challenges
            .iter()
            .filter(|((m, _), exp)| m == id && **exp > now)
            .count() as u64)
    }
    fn delete_challenges_expired_by(&mut self, now: Timestamp) -> Result<(), StoreError> {
        self.challenges.retain(|_, exp| *exp > now);
        Ok(())
    }
}

pub type TestBridge = Bridge<MemoryStore, FixedKey, ManualClock, CountingEntropy>;

pub const ACCESS: &str = "operator-key";
/// Capability of every mailbox made by `open_mailbox` (seed 1).
pub const CAPABILITY: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";

pub fn bridge_with(limits: Limits) -> (TestBridge, ManualClock) {
    let clock = ManualClock::default();
    let bridge = Bridge::new(
        MemoryStore::default(),
        FixedKey(ACCESS),
        clock.clone(),
        CountingEntropy::default(),
        limits,
    );
    (bridge, clock)
}

pub fn new_signing_key() -> SigningKey {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).expect("os randomness");
    SigningKey::from_bytes(&seed)
}

pub fn new_mailbox_id() -> MailboxId {
    let mut id = [0u8; 16];
    getrandom::fill(&mut id).expect("os randomness");
    MailboxId(id)
}

/// The delivery capability every test mailbox uses, base64url of 32 bytes.
pub fn capability_for(seed: u8) -> String {
    URL_SAFE_NO_PAD.encode([seed; 32])
}

pub fn keys_for(key: &SigningKey, capability_seed: u8) -> MailboxKeys {
    MailboxKeys {
        verification_key: key.verifying_key().to_bytes(),
        delivery_verifier: Sha256::digest([capability_seed; 32]).into(),
    }
}

/// Creates a mailbox the test can sign for; its delivery capability is [`CAPABILITY`].
pub fn open_mailbox(bridge: &mut TestBridge) -> (MailboxId, SigningKey) {
    let (id, key) = (new_mailbox_id(), new_signing_key());
    bridge.create_mailbox(Some(ACCESS), &id, &keys_for(&key, 1)).unwrap();
    (id, key)
}

/// Asks for a challenge and signs it with `key`.
pub fn sign_challenge(bridge: &mut TestBridge, id: &MailboxId, key: &SigningKey, action: Action) -> SignedChallenge {
    let challenge = bridge.challenge(id).unwrap();
    let nonce: Nonce = challenge.nonce.parse().unwrap();
    let signature = key.sign(&challenge_message(action, id, &nonce)).to_bytes();
    SignedChallenge { nonce, signature }
}

pub fn envelope(size: usize) -> Vec<u8> {
    vec![7u8; size]
}

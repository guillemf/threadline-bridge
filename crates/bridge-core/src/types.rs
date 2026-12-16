//! Identifiers, wire shapes and the signed-challenge message.

use std::fmt;
use std::str::FromStr;

use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};

use crate::error::BridgeError;

/// Seconds since the Unix epoch, as given by the injected [`crate::Clock`].
pub type Timestamp = u64;
/// Position of an envelope in its mailbox; grows with arrival order. Opaque to clients.
pub type EnvelopeId = u64;

/// Allowed envelope sizes in bytes (1, 4, 16, 64 KiB); Threadline pads every envelope to one.
pub const BUCKET_SIZES: [usize; 4] = [1024, 4096, 16 * 1024, 64 * 1024];
/// Domain label signed together with the mailbox id and the nonce.
pub const CHALLENGE_LABEL: &[u8] = b"threadline-bridge/v1/challenge";

macro_rules! hex_id {
    ($(#[$doc:meta])* $name:ident, $len:expr) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
        pub struct $name(pub [u8; $len]);

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&hex::encode(self.0))
            }
        }

        impl FromStr for $name {
            type Err = hex::FromHexError;
            fn from_str(text: &str) -> Result<Self, Self::Err> {
                let mut bytes = [0u8; $len];
                hex::decode_to_slice(text, &mut bytes)?;
                Ok(Self(bytes))
            }
        }
    };
}

hex_id!(
    /// A client-chosen random 128-bit mailbox id, written as 32 hex characters.
    MailboxId, 16
);
hex_id!(
    /// A single-use challenge nonce, written as 64 hex characters.
    Nonce, 32
);

/// What a signed challenge authorises. Its tag is part of the signed bytes, so a signature
/// made for one action cannot authorise another.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Action {
    /// List envelopes.
    Read = 1,
    /// Acknowledge (delete) one envelope.
    Acknowledge = 2,
    /// Delete the mailbox.
    DeleteMailbox = 3,
    /// Renew the mailbox, reopening its posting window.
    Renew = 4,
}

/// The exact bytes a client signs: label ‖ action tag (1 byte) ‖ mailbox id ‖ nonce.
#[must_use]
pub fn challenge_message(action: Action, mailbox: &MailboxId, nonce: &Nonce) -> Vec<u8> {
    [CHALLENGE_LABEL, &[action as u8], &mailbox.0, &nonce.0].concat()
}

/// A nonce the bridge issued and the client's Ed25519 signature over [`challenge_message`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedChallenge {
    /// The nonce from [`Challenge`].
    pub nonce: Nonce,
    /// Signature bytes.
    pub signature: [u8; 64],
}

impl SignedChallenge {
    /// Parses the hex nonce and signature a client sent. Missing or malformed input is a
    /// rejected challenge, the same answer as a bad signature.
    ///
    /// # Errors
    /// [`BridgeError::ChallengeRejected`] when either part is absent or not valid hex.
    pub fn parse(nonce: Option<&str>, signature: Option<&str>) -> Result<Self, BridgeError> {
        let (Some(nonce), Some(signature)) = (nonce, signature) else {
            return Err(BridgeError::ChallengeRejected);
        };
        let mut bytes = [0u8; 64];
        hex::decode_to_slice(signature, &mut bytes).map_err(|_| BridgeError::ChallengeRejected)?;
        let nonce = nonce.parse().map_err(|_| BridgeError::ChallengeRejected)?;
        Ok(Self {
            nonce,
            signature: bytes,
        })
    }
}

/// Body of the request that creates a mailbox.
#[derive(Debug, Serialize, Deserialize)]
pub struct CreateMailboxRequest {
    /// Client-chosen random 128-bit id, 32 hex characters.
    pub mailbox_id: String,
    /// Ed25519 verification key, 64 hex characters.
    pub verification_key: String,
    /// SHA-256 of the delivery capability, 64 hex characters.
    pub delivery_verifier: String,
}

/// A fresh challenge for one mailbox.
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Challenge {
    /// Hex nonce to sign.
    pub nonce: String,
    /// Time after which the nonce is refused.
    pub expires_at: Timestamp,
}

/// Reply to a successful post.
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PostedEnvelope {
    /// Id to acknowledge with.
    pub envelope_id: EnvelopeId,
}

/// One stored envelope as the adapter holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredEnvelope {
    /// Position in the mailbox.
    pub id: EnvelopeId,
    /// Arrival time.
    pub received_at: Timestamp,
    /// Opaque bytes, exactly one bucket long.
    pub body: Vec<u8>,
}

/// An envelope on the wire; the body is base64.
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnvelopeView {
    /// Id to acknowledge with and to pass as the `after` cursor.
    pub id: EnvelopeId,
    /// Arrival time.
    pub received_at: Timestamp,
    /// Standard base64 of the envelope bytes.
    pub body: String,
}

impl From<StoredEnvelope> for EnvelopeView {
    fn from(stored: StoredEnvelope) -> Self {
        Self {
            id: stored.id,
            received_at: stored.received_at,
            body: STANDARD.encode(stored.body),
        }
    }
}

/// Reply to a signed list request.
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnvelopeList {
    /// Envelopes after the cursor, in arrival order.
    pub envelopes: Vec<EnvelopeView>,
}

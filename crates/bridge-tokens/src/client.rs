//! The client half: blind a fresh message, then turn the issuer's answer into a token. The
//! Threadline app reuses this; the dev surface and the tests use it too.

use blind_rsa_signatures::{BlindSignature, BlindingResult, DefaultRng};

use crate::error::TokenError;
use crate::keys::MonthPublic;
use crate::month::Month;
use crate::token::Token;

/// A blinded message waiting for its signature. Keep it until the issuer answers.
pub struct PendingToken {
    month: Month,
    message: [u8; 32],
    blinding: BlindingResult,
}

impl PendingToken {
    /// Blinds 32 fresh random bytes for `month`'s key. Returns the pending token and the 256
    /// bytes to send to the issuer.
    ///
    /// # Errors
    /// [`TokenError::Signing`] when blinding fails.
    pub fn blind(month: Month, key: &MonthPublic) -> Result<(Self, Vec<u8>), TokenError> {
        let message: [u8; 32] = random_message();
        let blinding = key.0.blind(&mut DefaultRng, message).map_err(|_| TokenError::Signing)?;
        let blinded = blinding.blind_message.0.clone();
        Ok((
            Self {
                month,
                message,
                blinding,
            },
            blinded,
        ))
    }

    /// Unblinds the issuer's signature into a token, verifying it on the way.
    ///
    /// # Errors
    /// [`TokenError::BadSignature`] when the signature is not valid for this message and key.
    pub fn finalize(self, key: &MonthPublic, blind_signature: Vec<u8>) -> Result<Token, TokenError> {
        let signature = key
            .0
            .finalize(&BlindSignature(blind_signature), &self.blinding, self.message)
            .map_err(|_| TokenError::BadSignature)?;
        Ok(Token {
            month: self.month,
            randomizer: self.blinding.msg_randomizer.ok_or(TokenError::Signing)?.0,
            message: self.message,
            signature: signature.0.try_into().map_err(|_| TokenError::BadSignature)?,
        })
    }
}

/// Fresh random bytes. Without OS randomness there is no safe token, so the only answer is to stop.
fn random_message() -> [u8; 32] {
    let mut bytes = [0u8; 32];
    if getrandom::fill(&mut bytes).is_err() {
        std::process::abort();
    }
    bytes
}

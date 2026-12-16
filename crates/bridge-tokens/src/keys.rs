//! A month's key pair, and the three operations on it: blind-sign, verify, publish.

use base64::{engine::general_purpose::STANDARD, Engine};
use blind_rsa_signatures::{
    DefaultRng, KeyPairSha384PSSRandomized, MessageRandomizer, PublicKeySha384PSSRandomized,
    SecretKeySha384PSSRandomized, Signature,
};

use crate::error::TokenError;
use crate::month::Month;
use crate::token::{Token, SIGNATURE_LEN};

/// Modulus size of every monthly key.
pub const KEY_BITS: usize = 2048;

/// The issuer's private key for one month.
pub struct MonthSecret(SecretKeySha384PSSRandomized);

/// The public key for one month; this is what the apps pin and the bridge verifies with.
#[derive(Clone)]
pub struct MonthPublic(pub(crate) PublicKeySha384PSSRandomized);

impl MonthSecret {
    /// Generates a fresh key. Slow (seconds): for tooling and tests, never a request path.
    ///
    /// # Errors
    /// [`TokenError::InvalidKey`] when generation fails.
    pub fn generate() -> Result<Self, TokenError> {
        let pair =
            KeyPairSha384PSSRandomized::generate(&mut DefaultRng, KEY_BITS).map_err(|_| TokenError::InvalidKey)?;
        Ok(Self(pair.sk))
    }

    /// Reads a key from base64 (standard alphabet) of its PKCS#8 DER, the form kept in a secret.
    ///
    /// # Errors
    /// [`TokenError::InvalidKey`] when it is not a usable RSA-2048 key.
    pub fn from_base64(text: &str) -> Result<Self, TokenError> {
        let der = STANDARD.decode(text.trim()).map_err(|_| TokenError::InvalidKey)?;
        let key = SecretKeySha384PSSRandomized::from_der(&der).map_err(|_| TokenError::InvalidKey)?;
        Ok(Self(key))
    }

    /// Base64 of the PKCS#8 DER, for storing as a secret.
    ///
    /// # Errors
    /// [`TokenError::InvalidKey`] when encoding fails.
    pub fn to_base64(&self) -> Result<String, TokenError> {
        Ok(STANDARD.encode(self.0.to_der().map_err(|_| TokenError::InvalidKey)?))
    }

    /// The matching public key.
    ///
    /// # Errors
    /// [`TokenError::InvalidKey`] when it cannot be derived.
    pub fn public(&self) -> Result<MonthPublic, TokenError> {
        Ok(MonthPublic(self.0.public_key().map_err(|_| TokenError::InvalidKey)?))
    }

    /// Signs one blinded message (exactly 256 bytes); the issuer learns nothing of its content.
    ///
    /// # Errors
    /// [`TokenError::Signing`] when the message is not a valid blinded value.
    pub fn blind_sign(&self, blinded: &[u8]) -> Result<Vec<u8>, TokenError> {
        let signature = self.0.blind_sign(blinded).map_err(|_| TokenError::Signing)?;
        Ok(signature.0)
    }
}

impl MonthPublic {
    /// Reads the SPKI DER form that [`MonthPublic::to_spki`] writes.
    ///
    /// # Errors
    /// [`TokenError::InvalidKey`] when it is not a usable RSA-2048 key.
    pub fn from_spki(der: &[u8]) -> Result<Self, TokenError> {
        let key = PublicKeySha384PSSRandomized::from_spki(der).map_err(|_| TokenError::InvalidKey)?;
        Ok(Self(key))
    }

    /// SPKI DER, what the issuer publishes at `GET /v1/tokens/keys` (base64url).
    ///
    /// # Errors
    /// [`TokenError::InvalidKey`] when encoding fails.
    pub fn to_spki(&self) -> Result<Vec<u8>, TokenError> {
        self.0.to_spki().map_err(|_| TokenError::InvalidKey)
    }

    /// Checks the signature and that `token.month` is `month` and valid at `now`.
    ///
    /// # Errors
    /// [`TokenError::Expired`] outside the validity period, [`TokenError::BadSignature`] when the
    /// signature or month does not match this key.
    pub fn verify(&self, month: Month, token: &Token, now: u64) -> Result<(), TokenError> {
        if token.month != month {
            return Err(TokenError::BadSignature);
        }
        if !month.accepts_tokens_at(now) {
            return Err(TokenError::Expired);
        }
        debug_assert_eq!(token.signature.len(), SIGNATURE_LEN);
        self.0
            .verify(
                &Signature(token.signature.to_vec()),
                Some(MessageRandomizer(token.randomizer)),
                token.message,
            )
            .map_err(|_| TokenError::BadSignature)
    }
}

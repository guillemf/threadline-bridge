//! The blind-signature flow end to end, with one throwaway key per test run.

use std::sync::OnceLock;

use bridge_tokens::{Month, MonthPublic, MonthSecret, PendingToken, Token, TokenError};

const DEC_2026: u64 = 1_797_379_200; // 2026-12-16 00:00 UTC

fn secret() -> &'static MonthSecret {
    static KEY: OnceLock<MonthSecret> = OnceLock::new();
    KEY.get_or_init(|| MonthSecret::generate().unwrap())
}

fn month() -> Month {
    Month::containing(DEC_2026)
}

fn issue(public: &MonthPublic) -> Token {
    let (pending, blinded) = PendingToken::blind(month(), public).unwrap();
    let signature = secret().blind_sign(&blinded).unwrap();
    pending.finalize(public, signature).unwrap()
}

#[test]
fn a_blind_signed_token_verifies_within_its_month() {
    let public = secret().public().unwrap();
    let token = issue(&public);
    assert_eq!(public.verify(month(), &token, DEC_2026), Ok(()));
    assert_eq!(Token::decode(&token.encode()), Ok(token));
}

#[test]
fn every_issued_token_is_distinct_and_unlinkable_to_the_blinded_message() {
    let public = secret().public().unwrap();
    let (a, b) = (issue(&public), issue(&public));
    assert_ne!(a.id(), b.id());
    let (pending, blinded) = PendingToken::blind(month(), &public).unwrap();
    let token = pending
        .finalize(&public, secret().blind_sign(&blinded).unwrap())
        .unwrap();
    assert!(
        !blinded.windows(32).any(|w| w == token.message),
        "the issuer never sees the message"
    );
}

#[test]
fn a_token_is_refused_before_its_month_and_after_its_grace() {
    let public = secret().public().unwrap();
    let token = issue(&public);
    assert_eq!(
        public.verify(month(), &token, month().starts_at() - 1),
        Err(TokenError::Expired)
    );
    assert_eq!(
        public.verify(month(), &token, month().valid_until()),
        Err(TokenError::Expired)
    );
    assert_eq!(public.verify(month(), &token, month().valid_until() - 1), Ok(()));
}

#[test]
fn a_token_labelled_with_another_month_is_refused() {
    let public = secret().public().unwrap();
    let mut token = issue(&public);
    token.month = month().next();
    assert_eq!(public.verify(month(), &token, DEC_2026), Err(TokenError::BadSignature));
}

#[test]
fn a_tampered_token_or_another_key_is_refused() {
    let public = secret().public().unwrap();
    let token = issue(&public);
    for tamper in [
        |t: &mut Token| t.message[0] ^= 1,
        |t: &mut Token| t.randomizer[0] ^= 1,
        |t: &mut Token| t.signature[0] ^= 1,
    ] {
        let mut bad = token.clone();
        tamper(&mut bad);
        assert_eq!(public.verify(month(), &bad, DEC_2026), Err(TokenError::BadSignature));
    }
    let stranger = MonthSecret::generate().unwrap().public().unwrap();
    assert_eq!(
        stranger.verify(month(), &token, DEC_2026),
        Err(TokenError::BadSignature)
    );
}

#[test]
fn keys_round_trip_through_their_secret_and_published_forms() {
    let reread = MonthSecret::from_base64(&secret().to_base64().unwrap()).unwrap();
    let public = secret().public().unwrap();
    let spki = public.to_spki().unwrap();
    assert_eq!(reread.public().unwrap().to_spki().unwrap(), spki);
    assert!(MonthPublic::from_spki(&spki).is_ok());
    assert_eq!(
        MonthSecret::from_base64("not a key").err(),
        Some(TokenError::InvalidKey)
    );
    assert_eq!(secret().blind_sign(&[0; 10]), Err(TokenError::Signing));
}

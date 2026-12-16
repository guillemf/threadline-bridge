//! `docs/token-test-vectors.json` for other implementations (the Threadline app). The file is
//! checked here on every run; set `UPDATE_TOKEN_VECTORS=1` to regenerate it with a fresh key.

use std::path::PathBuf;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use bridge_tokens::{Month, MonthPublic, MonthSecret, PendingToken, Token, TokenError};
use serde_json::{json, Value};

const NOW: u64 = 1_797_379_200; // 2026-12-16 00:00 UTC

fn file() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/token-test-vectors.json")
}

fn issue(secret: &MonthSecret, public: &MonthPublic, month: Month) -> Token {
    let (pending, blinded) = PendingToken::blind(month, public).unwrap();
    pending.finalize(public, secret.blind_sign(&blinded).unwrap()).unwrap()
}

fn describe(token: &Token) -> Value {
    json!({
        "token": token.encode(),
        "month": token.month.to_string(),
        "randomizer_hex": hex::encode(token.randomizer),
        "message_hex": hex::encode(token.message),
        "signature_hex": hex::encode(token.signature),
        "token_id_hex": token.id().hex(),
        "shard": token.id().shard(),
    })
}

fn generate() -> Value {
    let secret = MonthSecret::generate().unwrap();
    let public = secret.public().unwrap();
    let month = Month::containing(NOW);
    let valid = issue(&secret, &public, month);
    let mut flipped = valid.clone();
    flipped.signature[0] ^= 1;
    let mut relabelled = issue(&secret, &public, month);
    relabelled.month = month.next();
    let case = |name: &str, token: &Token, now: u64, expect: &str| json!({ "name": name, "now": now, "expect": expect, "token": describe(token) });
    json!({
        "suite": "RSABSSA-SHA384-PSS-Randomized (RFC 9474), RSA-2048",
        "wire": "base64url(no padding) of month(7 ASCII 'YYYY-MM') || randomizer(32) || message(32) || signature(256)",
        "token_id": "SHA-256(month ascii || randomizer || message); shard = first byte mod 16",
        "month": month.to_string(),
        "public_key_spki_b64url": URL_SAFE_NO_PAD.encode(public.to_spki().unwrap()),
        "secret_key_pkcs8_b64": secret.to_base64().unwrap(),
        "cases": [
            case("valid at the start of its month", &valid, month.starts_at(), "ok"),
            case("valid at the end of its grace", &valid, month.valid_until() - 1, "ok"),
            case("refused before its month", &valid, month.starts_at() - 1, "expired"),
            case("refused after its grace", &valid, month.valid_until(), "expired"),
            case("refused with a flipped signature bit", &flipped, NOW, "bad_signature"),
            case("refused when labelled with another month", &relabelled, NOW, "bad_signature"),
        ],
    })
}

fn check(vectors: &Value) {
    let spki = URL_SAFE_NO_PAD
        .decode(vectors["public_key_spki_b64url"].as_str().unwrap())
        .unwrap();
    let public = MonthPublic::from_spki(&spki).unwrap();
    let month: Month = vectors["month"].as_str().unwrap().parse().unwrap();
    for case in vectors["cases"].as_array().unwrap() {
        let wire = case["token"]["token"].as_str().unwrap();
        let token = Token::decode(wire).unwrap();
        assert_eq!(token.id().hex(), case["token"]["token_id_hex"].as_str().unwrap());
        assert_eq!(u64::from(token.id().shard()), case["token"]["shard"].as_u64().unwrap());
        let result = public.verify(month, &token, case["now"].as_u64().unwrap());
        let expect = match case["expect"].as_str().unwrap() {
            "ok" => Ok(()),
            "expired" => Err(TokenError::Expired),
            _ => Err(TokenError::BadSignature),
        };
        assert_eq!(result, expect, "{}", case["name"]);
    }
}

#[test]
fn the_committed_test_vectors_verify_as_documented() {
    if std::env::var_os("UPDATE_TOKEN_VECTORS").is_some() {
        let text = serde_json::to_string_pretty(&generate()).unwrap() + "\n";
        std::fs::write(file(), text).unwrap();
    }
    let vectors: Value = serde_json::from_str(&std::fs::read_to_string(file()).unwrap()).unwrap();
    check(&vectors);
}

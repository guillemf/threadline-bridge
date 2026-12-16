use ed25519_dalek::Signer;

use crate::test_support::*;
use crate::*;

const KIB: usize = 1024;

fn post_one(bridge: &mut TestBridge, id: &MailboxId, size: usize) -> EnvelopeId {
    bridge.post(Some(CAPABILITY), id, &envelope(size)).unwrap().envelope_id
}

fn read_ids(bridge: &mut TestBridge, id: &MailboxId, key: &ed25519_dalek::SigningKey) -> Vec<EnvelopeId> {
    let proof = sign_challenge(bridge, id, key, Action::Read);
    bridge
        .list(id, &proof, 0, None)
        .unwrap()
        .envelopes
        .iter()
        .map(|e| e.id)
        .collect()
}

#[test]
fn an_envelope_is_deleted_after_acknowledgement() {
    let (mut bridge, _) = bridge_with(Limits::default());
    let (id, key) = open_mailbox(&mut bridge);
    let sent = post_one(&mut bridge, &id, KIB);
    assert_eq!(read_ids(&mut bridge, &id, &key), vec![sent]);
    let proof = sign_challenge(&mut bridge, &id, &key, Action::Acknowledge);
    bridge.acknowledge(&id, sent, &proof).unwrap();
    assert_eq!(read_ids(&mut bridge, &id, &key), Vec::<EnvelopeId>::new());
}

#[test]
fn unacknowledged_envelopes_expire() {
    let (mut bridge, clock) = bridge_with(Limits::default());
    let (id, key) = open_mailbox(&mut bridge);
    post_one(&mut bridge, &id, KIB);
    clock.0.set(Limits::default().envelope_ttl_secs - 1);
    assert_eq!(bridge.expire().unwrap(), 0);
    clock.0.set(Limits::default().envelope_ttl_secs + 1);
    assert_eq!(bridge.expire().unwrap(), 1);
    assert_eq!(read_ids(&mut bridge, &id, &key), Vec::<EnvelopeId>::new());
}

#[test]
fn reading_without_a_signature_is_refused() {
    let (mut bridge, _) = bridge_with(Limits::default());
    let (id, _) = open_mailbox(&mut bridge);
    assert_eq!(SignedChallenge::parse(None, None), Err(BridgeError::ChallengeRejected));
    let challenge = bridge.challenge(&id).unwrap();
    let unsigned = SignedChallenge {
        nonce: challenge.nonce.parse().unwrap(),
        signature: [0; 64],
    };
    assert_eq!(
        bridge.list(&id, &unsigned, 0, None),
        Err(BridgeError::ChallengeRejected)
    );
}

#[test]
fn reading_with_the_wrong_key_is_refused() {
    let (mut bridge, _) = bridge_with(Limits::default());
    let (id, _) = open_mailbox(&mut bridge);
    let proof = sign_challenge(&mut bridge, &id, &new_signing_key(), Action::Read);
    assert_eq!(bridge.list(&id, &proof, 0, None), Err(BridgeError::ChallengeRejected));
}

#[test]
fn a_signature_for_another_mailbox_is_refused() {
    let (mut bridge, _) = bridge_with(Limits::default());
    let (first, key) = open_mailbox(&mut bridge);
    let (second, _) = open_mailbox(&mut bridge);
    let nonce: Nonce = bridge.challenge(&second).unwrap().nonce.parse().unwrap();
    let signature = key.sign(&challenge_message(Action::Read, &first, &nonce)).to_bytes();
    let proof = SignedChallenge { nonce, signature };
    assert_eq!(
        bridge.list(&second, &proof, 0, None),
        Err(BridgeError::ChallengeRejected)
    );
}

#[test]
fn a_reused_nonce_is_refused() {
    let (mut bridge, _) = bridge_with(Limits::default());
    let (id, key) = open_mailbox(&mut bridge);
    let proof = sign_challenge(&mut bridge, &id, &key, Action::Read);
    bridge.list(&id, &proof, 0, None).unwrap();
    assert_eq!(bridge.list(&id, &proof, 0, None), Err(BridgeError::ChallengeRejected));
}

#[test]
fn an_expired_nonce_is_refused() {
    let (mut bridge, clock) = bridge_with(Limits::default());
    let (id, key) = open_mailbox(&mut bridge);
    let proof = sign_challenge(&mut bridge, &id, &key, Action::Read);
    clock.0.set(Limits::default().challenge_ttl_secs + 1);
    assert_eq!(bridge.list(&id, &proof, 0, None), Err(BridgeError::ChallengeRejected));
}

#[test]
fn a_nonce_the_bridge_never_issued_is_refused() {
    let (mut bridge, _) = bridge_with(Limits::default());
    let (id, key) = open_mailbox(&mut bridge);
    let nonce = Nonce([9; 32]);
    let signature = key.sign(&challenge_message(Action::Read, &id, &nonce)).to_bytes();
    assert_eq!(
        bridge.list(&id, &SignedChallenge { nonce, signature }, 0, None),
        Err(BridgeError::ChallengeRejected)
    );
}

#[test]
fn creating_a_mailbox_needs_the_access_key() {
    let (mut bridge, _) = bridge_with(Limits::default());
    let (id, key) = (new_mailbox_id(), new_signing_key());
    let keys = keys_for(&key, 1);
    assert_eq!(bridge.create_mailbox(None, &id, &keys), Err(BridgeError::NotAuthorised));
    assert_eq!(
        bridge.create_mailbox(Some("wrong"), &id, &keys),
        Err(BridgeError::NotAuthorised)
    );
    assert_eq!(
        bridge.create_mailbox(Some(CAPABILITY), &id, &keys),
        Err(BridgeError::NotAuthorised)
    );
}

#[test]
fn posting_needs_the_mailbox_delivery_capability_not_the_access_key() {
    let (mut bridge, _) = bridge_with(Limits::default());
    let (id, _) = open_mailbox(&mut bridge);
    let other = new_mailbox_id();
    let other_key = new_signing_key();
    bridge
        .create_mailbox(Some(ACCESS), &other, &keys_for(&other_key, 2))
        .unwrap();
    let body = envelope(KIB);
    assert!(bridge.post(Some(CAPABILITY), &id, &body).is_ok());
    for refused in [
        None,
        Some(ACCESS),
        Some("not base64 !"),
        Some(capability_for(9).as_str()),
    ] {
        assert_eq!(
            bridge.post(refused, &id, &body),
            Err(BridgeError::NotAuthorised),
            "{refused:?}"
        );
    }
    // The capability of mailbox A does not open mailbox B.
    assert_eq!(
        bridge.post(Some(CAPABILITY), &other, &body),
        Err(BridgeError::NotAuthorised)
    );
    assert!(bridge.post(Some(capability_for(2).as_str()), &other, &body).is_ok());
}

#[test]
fn an_envelope_that_is_not_a_bucket_size_is_refused() {
    let (mut bridge, _) = bridge_with(Limits::default());
    let (id, _) = open_mailbox(&mut bridge);
    for size in [0, 1, KIB - 1, KIB + 1, 2 * KIB, 64 * KIB + 1] {
        assert_eq!(
            bridge.post(Some(CAPABILITY), &id, &envelope(size)),
            Err(BridgeError::EnvelopeSizeInvalid),
            "size {size}"
        );
    }
    for size in BUCKET_SIZES {
        post_one(&mut bridge, &id, size);
    }
}

#[test]
fn posting_to_an_unknown_mailbox_is_refused_like_a_wrong_capability() {
    let (mut bridge, _) = bridge_with(Limits::default());
    assert_eq!(
        bridge.post(Some(CAPABILITY), &new_mailbox_id(), &envelope(KIB)),
        Err(BridgeError::NotAuthorised)
    );
}

#[test]
fn a_duplicate_mailbox_id_is_refused() {
    let (mut bridge, _) = bridge_with(Limits::default());
    let (id, _) = open_mailbox(&mut bridge);
    let other = keys_for(&new_signing_key(), 1);
    assert_eq!(
        bridge.create_mailbox(Some(ACCESS), &id, &other),
        Err(BridgeError::MailboxExists)
    );
}

#[test]
fn a_mailbox_stops_accepting_at_its_envelope_quota() {
    let limits = Limits {
        max_envelopes_per_mailbox: 3,
        ..Limits::default()
    };
    let (mut bridge, _) = bridge_with(limits);
    let (id, _) = open_mailbox(&mut bridge);
    for _ in 0..3 {
        post_one(&mut bridge, &id, KIB);
    }
    assert_eq!(
        bridge.post(Some(CAPABILITY), &id, &envelope(KIB)),
        Err(BridgeError::MailboxQuota)
    );
}

#[test]
fn a_mailbox_stops_accepting_at_its_byte_quota() {
    let limits = Limits {
        max_bytes_per_mailbox: 5 * KIB as u64,
        ..Limits::default()
    };
    let (mut bridge, _) = bridge_with(limits);
    let (id, _) = open_mailbox(&mut bridge);
    post_one(&mut bridge, &id, 4 * KIB);
    post_one(&mut bridge, &id, KIB);
    assert_eq!(
        bridge.post(Some(CAPABILITY), &id, &envelope(KIB)),
        Err(BridgeError::MailboxQuota)
    );
}

#[test]
fn the_bridge_stops_creating_mailboxes_at_its_global_cap() {
    let (mut bridge, _) = bridge_with(Limits {
        max_mailboxes: 2,
        ..Limits::default()
    });
    open_mailbox(&mut bridge);
    open_mailbox(&mut bridge);
    let keys = keys_for(&new_signing_key(), 1);
    assert_eq!(
        bridge.create_mailbox(Some(ACCESS), &new_mailbox_id(), &keys),
        Err(BridgeError::GlobalCap)
    );
}

#[test]
fn the_bridge_stops_accepting_at_its_global_byte_cap() {
    let (mut bridge, _) = bridge_with(Limits {
        max_total_bytes: 2 * KIB as u64,
        ..Limits::default()
    });
    let (first, _) = open_mailbox(&mut bridge);
    let (second, _) = open_mailbox(&mut bridge);
    post_one(&mut bridge, &first, KIB);
    post_one(&mut bridge, &second, KIB);
    assert_eq!(
        bridge.post(Some(CAPABILITY), &first, &envelope(KIB)),
        Err(BridgeError::GlobalCap)
    );
}

#[test]
fn a_mailbox_with_too_many_live_challenges_gets_no_more() {
    let (mut bridge, clock) = bridge_with(Limits {
        max_pending_challenges: 2,
        ..Limits::default()
    });
    let (id, _) = open_mailbox(&mut bridge);
    bridge.challenge(&id).unwrap();
    bridge.challenge(&id).unwrap();
    assert_eq!(bridge.challenge(&id), Err(BridgeError::TooManyChallenges));
    clock.0.set(Limits::default().challenge_ttl_secs + 1);
    bridge.challenge(&id).unwrap();
}

#[test]
fn a_mailbox_is_deleted_by_its_key() {
    let (mut bridge, _) = bridge_with(Limits::default());
    let (id, key) = open_mailbox(&mut bridge);
    post_one(&mut bridge, &id, KIB);
    let wrong = sign_challenge(&mut bridge, &id, &new_signing_key(), Action::Read);
    assert_eq!(bridge.delete_mailbox(&id, &wrong), Err(BridgeError::ChallengeRejected));
    let proof = sign_challenge(&mut bridge, &id, &key, Action::DeleteMailbox);
    bridge.delete_mailbox(&id, &proof).unwrap();
    assert_eq!(bridge.challenge(&id), Err(BridgeError::MailboxNotFound));
}

#[test]
fn a_full_group_can_still_rotate() {
    // Five devices, each with an active mailbox plus a second one during rotation: ten.
    // The bridge has no group concept; the per-seat cap of ten lives in the token issuer (#511).
    let (mut bridge, _) = bridge_with(Limits::default());
    let mailboxes: Vec<_> = (0..10).map(|_| open_mailbox(&mut bridge)).collect();
    for (id, _) in &mailboxes {
        post_one(&mut bridge, id, 4 * KIB);
    }
    for (id, key) in mailboxes.iter().take(5) {
        let proof = sign_challenge(&mut bridge, id, key, Action::DeleteMailbox);
        bridge.delete_mailbox(id, &proof).unwrap();
    }
    assert_eq!(read_ids(&mut bridge, &mailboxes[5].0, &mailboxes[5].1).len(), 1);
}

#[test]
fn acknowledging_an_envelope_twice_is_harmless() {
    let (mut bridge, _) = bridge_with(Limits::default());
    let (id, key) = open_mailbox(&mut bridge);
    let sent = post_one(&mut bridge, &id, KIB);
    for _ in 0..2 {
        let proof = sign_challenge(&mut bridge, &id, &key, Action::Acknowledge);
        bridge.acknowledge(&id, sent, &proof).unwrap();
    }
}

#[test]
fn a_key_that_is_not_a_curve_point_is_refused() {
    let (mut bridge, _) = bridge_with(Limits::default());
    // About half of all y values are not on the curve; take the first one that is not.
    let bad = (0u8..=255)
        .map(|y| {
            let mut bytes = [0u8; 32];
            bytes[0] = y;
            bytes
        })
        .find(|bytes| ed25519_dalek::VerifyingKey::from_bytes(bytes).is_err())
        .unwrap();
    let result = bridge.create_mailbox(
        Some(ACCESS),
        &new_mailbox_id(),
        &MailboxKeys {
            verification_key: bad,
            ..keys_for(&new_signing_key(), 1)
        },
    );
    assert_eq!(result, Err(BridgeError::InvalidKey));
}

#[test]
fn listing_resumes_after_the_cursor() {
    let (mut bridge, _) = bridge_with(Limits::default());
    let (id, key) = open_mailbox(&mut bridge);
    let first = post_one(&mut bridge, &id, KIB);
    let second = post_one(&mut bridge, &id, KIB);
    let proof = sign_challenge(&mut bridge, &id, &key, Action::Read);
    let ids: Vec<_> = bridge
        .list(&id, &proof, first, None)
        .unwrap()
        .envelopes
        .iter()
        .map(|e| e.id)
        .collect();
    assert_eq!(ids, vec![second]);
}

#[test]
fn a_signature_for_reading_cannot_delete_the_mailbox() {
    let (mut bridge, _) = bridge_with(Limits::default());
    let (id, key) = open_mailbox(&mut bridge);
    let read_proof = sign_challenge(&mut bridge, &id, &key, Action::Read);
    assert_eq!(
        bridge.delete_mailbox(&id, &read_proof),
        Err(BridgeError::ChallengeRejected)
    );
    assert!(bridge.challenge(&id).is_ok(), "the mailbox is still there");
}

#[test]
fn a_signature_for_reading_cannot_acknowledge() {
    let (mut bridge, _) = bridge_with(Limits::default());
    let (id, key) = open_mailbox(&mut bridge);
    let sent = post_one(&mut bridge, &id, KIB);
    let read_proof = sign_challenge(&mut bridge, &id, &key, Action::Read);
    assert_eq!(
        bridge.acknowledge(&id, sent, &read_proof),
        Err(BridgeError::ChallengeRejected)
    );
    assert_eq!(read_ids(&mut bridge, &id, &key), vec![sent]);
}

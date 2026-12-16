//! The scenarios. Each takes a fresh harness and panics on the first deviation.

use crate::client::{sign, TestMailbox};
use bridge_core::Action;

use crate::{Client, Harness};

const KIB: usize = 1024;

fn client(harness: &impl Harness) -> Client {
    Client::new(harness.base_url())
}

fn envelopes_path(mailbox: &TestMailbox) -> String {
    format!("/v1/mailboxes/{}/envelopes", mailbox.id)
}

/// Gherkin: an envelope is deleted after acknowledgement.
pub fn an_envelope_is_deleted_after_acknowledgement(harness: &impl Harness) {
    let bridge = client(harness);
    let mailbox = bridge.open(&harness.access_key());
    let sent = bridge.deliver(&mailbox, KIB);
    assert_eq!(bridge.list_ids(&mailbox), vec![sent]);
    let path = format!("{}/{sent}", envelopes_path(&mailbox));
    assert_eq!(
        bridge
            .signed("DELETE", &path, &mailbox.id, &mailbox.key, Action::Acknowledge)
            .status,
        204
    );
    assert_eq!(bridge.list_ids(&mailbox), Vec::<u64>::new());
}

/// Gherkin: unacknowledged envelopes expire.
pub fn unacknowledged_envelopes_expire(harness: &impl Harness) {
    let bridge = client(harness);
    let mailbox = bridge.open(&harness.access_key());
    bridge.deliver(&mailbox, KIB);
    let ttl = harness.limits().envelope_ttl_secs;
    harness.advance_clock(ttl - 10);
    harness.run_expiry();
    assert_eq!(bridge.list_ids(&mailbox).len(), 1);
    harness.advance_clock(20);
    harness.run_expiry();
    assert_eq!(bridge.list_ids(&mailbox), Vec::<u64>::new());
}

/// Gherkin: only the mailbox key can read (no signature, wrong key, reused or expired nonce).
pub fn only_the_mailbox_key_can_read(harness: &impl Harness) {
    let bridge = client(harness);
    let mailbox = bridge.open(&harness.access_key());
    bridge.deliver(&mailbox, KIB);
    let path = envelopes_path(&mailbox);
    assert_eq!(bridge.send("GET", &path, &[], vec![]).status, 401);
    let stranger = TestMailbox::random();
    assert_eq!(
        bridge
            .signed("GET", &path, &mailbox.id, &stranger.key, Action::Read)
            .status,
        401
    );
    let (nonce, signature) = bridge.sign_for(&mailbox.id, &mailbox.key, Action::Read);
    assert_eq!(bridge.send_with_proof("GET", &path, &nonce, &signature).status, 200);
    assert_eq!(
        bridge.send_with_proof("GET", &path, &nonce, &signature).status,
        401,
        "reused nonce"
    );
    let (nonce, signature) = bridge.sign_for(&mailbox.id, &mailbox.key, Action::Read);
    harness.advance_clock(harness.limits().challenge_ttl_secs + 1);
    assert_eq!(
        bridge.send_with_proof("GET", &path, &nonce, &signature).status,
        401,
        "expired nonce"
    );
    let forged = sign(Action::Read, &mailbox.id, &nonce, &stranger.key);
    assert_eq!(bridge.send_with_proof("GET", &path, &nonce, &forged).status, 401);
}

/// Ten mailboxes (five devices, two each during rotation) fit the default quotas; the old five
/// are then deleted. The per-seat cap of ten lives in the token issuer, not here.
pub fn a_full_group_can_still_rotate(harness: &impl Harness) {
    let bridge = client(harness);
    let mailboxes: Vec<_> = (0..10).map(|_| bridge.open(&harness.access_key())).collect();
    for mailbox in &mailboxes {
        bridge.deliver(mailbox, 4 * KIB);
    }
    for old in &mailboxes[..5] {
        let reply = bridge.signed(
            "DELETE",
            &format!("/v1/mailboxes/{}", old.id),
            &old.id,
            &old.key,
            Action::DeleteMailbox,
        );
        assert_eq!(reply.status, 204);
    }
    assert_eq!(bridge.list_ids(&mailboxes[9]).len(), 1);
}

/// Creating a mailbox needs the access key, in the `Authorization` header only.
pub fn creating_a_mailbox_needs_the_access_key(harness: &impl Harness) {
    let bridge = client(harness);
    let key = harness.access_key();
    let mailbox = TestMailbox::random();
    assert_eq!(bridge.create_raw(None, "/v1/mailboxes", &mailbox).status, 401);
    assert_eq!(
        bridge
            .create_raw(Some("wrong-wrong-wrong-wrong"), "/v1/mailboxes", &mailbox)
            .status,
        401
    );
    let in_query = format!("/v1/mailboxes?access_key={key}&key={key}&token={key}");
    assert_eq!(
        bridge.create_raw(None, &in_query, &mailbox).status,
        401,
        "query parameter ignored"
    );
    assert_eq!(bridge.create_raw(Some(&key), "/v1/mailboxes", &mailbox).status, 201);
}

/// A post needs that mailbox's capability: not the access key, not another mailbox's.
pub fn posting_needs_the_mailbox_delivery_capability_not_the_access_key(harness: &impl Harness) {
    let bridge = client(harness);
    let (first, second) = (bridge.open(&harness.access_key()), bridge.open(&harness.access_key()));
    let body = vec![1; KIB];
    let capability = |mailbox: &TestMailbox| format!("Capability {}", mailbox.capability);
    assert_eq!(
        bridge.post(&first.id, Some(&capability(&first)), body.clone()).status,
        201
    );
    let access = format!("Bearer {}", harness.access_key());
    assert_eq!(bridge.post(&first.id, Some(&access), body.clone()).status, 401);
    assert_eq!(
        bridge
            .post(
                &first.id,
                Some(&format!("Capability {}", harness.access_key())),
                body.clone()
            )
            .status,
        401
    );
    assert_eq!(bridge.post(&first.id, None, body.clone()).status, 401);
    assert_eq!(
        bridge
            .post(&first.id, Some(&capability(&TestMailbox::random())), body.clone())
            .status,
        401
    );
    assert_eq!(
        bridge.post(&second.id, Some(&capability(&first)), body.clone()).status,
        401
    );
    let in_query = format!("{}?capability={}", envelopes_path(&first), first.capability);
    assert_eq!(
        bridge.send("POST", &in_query, &[], body).status,
        401,
        "query parameter ignored"
    );
}

/// Only exact bucket sizes (1, 4, 16, 64 KiB) are stored.
pub fn an_envelope_that_is_not_a_bucket_size_is_refused(harness: &impl Harness) {
    let bridge = client(harness);
    let mailbox = bridge.open(&harness.access_key());
    let auth = format!("Capability {}", mailbox.capability);
    for size in [0, 1, KIB - 1, KIB + 1, 2 * KIB, 64 * KIB + 1] {
        let status = bridge.post(&mailbox.id, Some(&auth), vec![0; size]).status;
        assert!(status == 400 || status == 413, "size {size} gave {status}");
    }
    for size in [KIB, 4 * KIB, 16 * KIB, 64 * KIB] {
        bridge.deliver(&mailbox, size);
    }
}

/// A mailbox id can be created once.
pub fn a_duplicate_mailbox_id_is_refused(harness: &impl Harness) {
    let bridge = client(harness);
    let mailbox = bridge.open(&harness.access_key());
    let again = bridge.create_raw(Some(&harness.access_key()), "/v1/mailboxes", &mailbox);
    assert_eq!(again.status, 409);
}

/// A mailbox holds at most its configured number of envelopes.
pub fn a_mailbox_stops_accepting_at_its_envelope_quota(harness: &impl Harness) {
    let bridge = client(harness);
    let mailbox = bridge.open(&harness.access_key());
    for _ in 0..harness.limits().max_envelopes_per_mailbox {
        bridge.deliver(&mailbox, KIB);
    }
    let auth = format!("Capability {}", mailbox.capability);
    assert_eq!(bridge.post(&mailbox.id, Some(&auth), vec![0; KIB]).status, 429);
}

/// A mailbox is deleted by its key, with its envelopes.
pub fn a_mailbox_is_deleted_by_its_key(harness: &impl Harness) {
    let bridge = client(harness);
    let mailbox = bridge.open(&harness.access_key());
    bridge.deliver(&mailbox, KIB);
    let path = format!("/v1/mailboxes/{}", mailbox.id);
    assert_eq!(
        bridge
            .signed(
                "DELETE",
                &path,
                &mailbox.id,
                &TestMailbox::random().key,
                Action::DeleteMailbox
            )
            .status,
        401
    );
    assert_eq!(
        bridge
            .signed("DELETE", &path, &mailbox.id, &mailbox.key, Action::DeleteMailbox)
            .status,
        204
    );
    assert_eq!(bridge.challenge(&mailbox.id).status, 404);
}

/// A signature made for reading cannot delete the mailbox.
pub fn a_signature_for_reading_cannot_delete_the_mailbox(harness: &impl Harness) {
    let bridge = client(harness);
    let mailbox = bridge.open(&harness.access_key());
    let path = format!("/v1/mailboxes/{}", mailbox.id);
    assert_eq!(
        bridge
            .signed("DELETE", &path, &mailbox.id, &mailbox.key, Action::Read)
            .status,
        401
    );
    assert_eq!(bridge.challenge(&mailbox.id).status, 200, "the mailbox is still there");
}

/// A signature made for reading cannot acknowledge an envelope.
pub fn a_signature_for_reading_cannot_acknowledge(harness: &impl Harness) {
    let bridge = client(harness);
    let mailbox = bridge.open(&harness.access_key());
    let sent = bridge.deliver(&mailbox, KIB);
    let path = format!("{}/{sent}", envelopes_path(&mailbox));
    assert_eq!(
        bridge
            .signed("DELETE", &path, &mailbox.id, &mailbox.key, Action::Read)
            .status,
        401
    );
    assert_eq!(bridge.list_ids(&mailbox), vec![sent]);
}

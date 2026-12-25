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
    let mailbox = bridge.open(&harness.write_credential());
    let sent = bridge.deliver(&mailbox, KIB);
    assert_eq!(bridge.list_ids(&mailbox), vec![sent]);
    assert_eq!(
        bridge.ack(&mailbox, &[sent], &mailbox.key, Action::Acknowledge).status,
        204
    );
    assert_eq!(bridge.list_ids(&mailbox), Vec::<u64>::new());
}

/// One signed request acknowledges several envelopes; one left out stays readable, an id
/// that is already gone is harmless, and an empty or oversized list is a 400.
pub fn a_batch_acknowledgement_leaves_the_skipped_envelope_readable(harness: &impl Harness) {
    let bridge = client(harness);
    let mailbox = bridge.open(&harness.write_credential());
    let sent: Vec<u64> = (0..3).map(|_| bridge.deliver(&mailbox, KIB)).collect();
    let ack = |ids: &[u64]| bridge.ack(&mailbox, ids, &mailbox.key, Action::Acknowledge);
    let reply = ack(&[sent[0], sent[2], 999_999]);
    assert_eq!(reply.status, 204);
    assert_eq!(bridge.list_ids(&mailbox), vec![sent[1]]);
    assert_eq!(ack(&[sent[0]]).status, 204, "already gone");
    let empty = ack(&[]);
    assert_eq!(
        (empty.status, empty.json["error"].as_str()),
        (400, Some("ack_batch_invalid"))
    );
    let page = harness.limits().max_list_page as u64;
    assert_eq!(ack(&(1..=page + 1).collect::<Vec<_>>()).status, 400);
    assert_eq!(bridge.list_ids(&mailbox), vec![sent[1]]);
}

/// Gherkin: unacknowledged envelopes expire.
pub fn unacknowledged_envelopes_expire(harness: &impl Harness) {
    let bridge = client(harness);
    let mailbox = bridge.open(&harness.write_credential());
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
    let mailbox = bridge.open(&harness.write_credential());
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
    let mailboxes: Vec<_> = (0..10).map(|_| bridge.open(&harness.write_credential())).collect();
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
    let key = harness.write_credential();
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
    let fresh = harness.write_credential();
    assert_eq!(bridge.create_raw(Some(&fresh), "/v1/mailboxes", &mailbox).status, 201);
}

/// A post needs that mailbox's capability: not the access key, not another mailbox's.
pub fn posting_needs_the_mailbox_delivery_capability_not_the_access_key(harness: &impl Harness) {
    let bridge = client(harness);
    let (first, second) = (
        bridge.open(&harness.write_credential()),
        bridge.open(&harness.write_credential()),
    );
    let body = vec![1; KIB];
    let capability = |mailbox: &TestMailbox| format!("Capability {}", mailbox.capability);
    assert_eq!(
        bridge.post(&first.id, Some(&capability(&first)), body.clone()).status,
        201
    );
    let access = format!("Bearer {}", harness.write_credential());
    assert_eq!(bridge.post(&first.id, Some(&access), body.clone()).status, 401);
    assert_eq!(
        bridge
            .post(
                &first.id,
                Some(&format!("Capability {}", harness.write_credential())),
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
    let mailbox = bridge.open(&harness.write_credential());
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
    let mailbox = bridge.open(&harness.write_credential());
    let again = bridge.create_raw(Some(&harness.write_credential()), "/v1/mailboxes", &mailbox);
    assert_eq!(again.status, 409);
}

/// A mailbox holds at most its configured number of envelopes.
pub fn a_mailbox_stops_accepting_at_its_envelope_quota(harness: &impl Harness) {
    let bridge = client(harness);
    let mailbox = bridge.open(&harness.write_credential());
    let limits = harness.limits();
    // A minute passes every few posts so the rate limit does not trip first.
    let chunk = (limits.max_requests_per_minute / 2).max(1);
    for sent in 0..limits.max_envelopes_per_mailbox {
        if sent % chunk == 0 {
            harness.advance_clock(60);
        }
        bridge.deliver(&mailbox, KIB);
    }
    harness.advance_clock(60);
    let auth = format!("Capability {}", mailbox.capability);
    assert_eq!(bridge.post(&mailbox.id, Some(&auth), vec![0; KIB]).status, 429);
}

/// A mailbox is deleted by its key, with its envelopes.
pub fn a_mailbox_is_deleted_by_its_key(harness: &impl Harness) {
    let bridge = client(harness);
    let mailbox = bridge.open(&harness.write_credential());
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
    let mailbox = bridge.open(&harness.write_credential());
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
    let mailbox = bridge.open(&harness.write_credential());
    let sent = bridge.deliver(&mailbox, KIB);
    assert_eq!(bridge.ack(&mailbox, &[sent], &mailbox.key, Action::Read).status, 401);
    assert_eq!(bridge.list_ids(&mailbox), vec![sent]);
}

fn error_code(reply: &crate::Reply) -> &str {
    reply.json["error"].as_str().unwrap_or_default()
}

/// A single-use credential works once: a second mailbox with the same one is refused.
pub fn a_reused_write_credential_is_refused(harness: &impl Harness) {
    if !harness.single_use_credentials() {
        return;
    }
    let bridge = client(harness);
    let credential = harness.write_credential();
    assert_eq!(
        bridge
            .create_raw(Some(&credential), "/v1/mailboxes", &TestMailbox::random())
            .status,
        201
    );
    assert_eq!(
        bridge
            .create_raw(Some(&credential), "/v1/mailboxes", &TestMailbox::random())
            .status,
        401
    );
}

/// Renewal needs the mailbox's signature over a renew challenge and a valid write credential.
pub fn renewal_needs_a_valid_challenge_and_credential(harness: &impl Harness) {
    let bridge = client(harness);
    let mailbox = bridge.open(&harness.write_credential());
    let renew = |credential: &str, key, action| bridge.renew(&mailbox, Some(credential), key, action).status;
    let stranger = TestMailbox::random();
    assert_eq!(renew(&harness.write_credential(), &stranger.key, Action::Renew), 401);
    assert_eq!(renew(&harness.write_credential(), &mailbox.key, Action::Read), 401);
    assert_eq!(renew("wrong-wrong-wrong-wrong", &mailbox.key, Action::Renew), 401);
    assert_eq!(bridge.renew(&mailbox, None, &mailbox.key, Action::Renew).status, 401);
    assert_eq!(renew(&harness.write_credential(), &mailbox.key, Action::Renew), 204);
}

/// With a posting window configured, a mailbox that is not renewed stops taking posts (403,
/// `posting_window_closed`) but can still be read; renewing reopens it. No window, no check.
pub fn posts_are_refused_after_the_posting_window_lapses(harness: &impl Harness) {
    let Some(window) = harness.limits().posting_window_secs else {
        return;
    };
    let bridge = client(harness);
    let mailbox = bridge.open(&harness.write_credential());
    bridge.deliver(&mailbox, KIB);
    harness.advance_clock(window + 1);
    let auth = format!("Capability {}", mailbox.capability);
    let refused = bridge.post(&mailbox.id, Some(&auth), vec![0; KIB]);
    assert_eq!((refused.status, error_code(&refused)), (403, "posting_window_closed"));
    assert_eq!(bridge.list_ids(&mailbox).len(), 1, "reads keep working");
    let renewed = bridge.renew(&mailbox, Some(&harness.write_credential()), &mailbox.key, Action::Renew);
    assert_eq!(renewed.status, 204);
    bridge.deliver(&mailbox, KIB);
}

/// A mailbox takes at most `max_posts_per_day` envelopes per UTC day (429, `daily_post_quota`).
pub fn the_daily_post_quota_is_enforced(harness: &impl Harness) {
    let limits = harness.limits();
    if limits.max_posts_per_day > limits.max_envelopes_per_mailbox {
        return;
    }
    let bridge = client(harness);
    let mailbox = bridge.open(&harness.write_credential());
    // Move the clock a minute every few posts so the rate limit never gets in the way.
    let chunk = (limits.max_requests_per_minute / 2).max(1);
    for sent in 0..limits.max_posts_per_day {
        if sent % chunk == 0 {
            harness.advance_clock(60);
        }
        bridge.deliver(&mailbox, KIB);
    }
    let auth = format!("Capability {}", mailbox.capability);
    let refused = bridge.post(&mailbox.id, Some(&auth), vec![0; KIB]);
    assert_eq!((refused.status, error_code(&refused)), (429, "daily_post_quota"));
    if limits.max_posts_per_day < limits.max_envelopes_per_mailbox {
        harness.advance_clock(24 * 60 * 60);
        bridge.deliver(&mailbox, KIB);
    }
}

/// A mailbox answers at most `max_requests_per_minute` requests a minute, counting refused
/// ones too (429, `rate_limited`), and recovers in the next minute.
pub fn a_mailbox_is_rate_limited_per_minute(harness: &impl Harness) {
    let bridge = client(harness);
    let mailbox = bridge.open(&harness.write_credential());
    let wrong = Some("Capability not-the-capability");
    let burst = || {
        harness.advance_clock(60);
        for _ in 0..harness.limits().max_requests_per_minute {
            assert_eq!(bridge.post(&mailbox.id, wrong, vec![0; KIB]).status, 401);
        }
        bridge.post(&mailbox.id, wrong, vec![0; KIB])
    };
    let mut limited = burst();
    if limited.status == 401 {
        // The real clock entered a new minute mid-burst, which restarts the count.
        limited = burst();
    }
    assert_eq!((limited.status, error_code(&limited)), (429, "rate_limited"));
    harness.advance_clock(60);
    assert_eq!(bridge.post(&mailbox.id, wrong, vec![0; KIB]).status, 401);
}

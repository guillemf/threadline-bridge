//! Scenarios only the hosted bridge has: single-use tokens across mailboxes, monthly validity,
//! the renewal ordering rule, and the token issuer. They need a running worker.

mod support;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use bridge_core::Action;
use bridge_protocol_tests::TestMailbox;
use bridge_tokens::GRACE_SECS;
use serde_json::json;
use support::{polar_stub, Worker};

fn error_code(reply: &bridge_protocol_tests::Reply) -> &str {
    reply.json["error"].as_str().unwrap_or_default()
}

/// Runs `body` with a worker, or prints that it was skipped.
fn with_worker(body: impl FnOnce(&Worker)) {
    if let Some(worker) = Worker::connect() {
        polar_stub();
        body(&worker);
    }
}

#[test]
fn a_token_is_spent_once_across_two_different_mailboxes() {
    with_worker(|worker| {
        let token = worker.token();
        assert_eq!(worker.create(&token).1.status, 201);
        let (_, second) = worker.create(&token);
        assert_eq!((second.status, error_code(&second)), (401, "not_authorised"));
    });
}

#[test]
fn a_token_is_spent_once_across_creating_and_renewing() {
    with_worker(|worker| {
        let token = worker.token();
        let (mailbox, created) = worker.create(&token);
        assert_eq!(created.status, 201);
        let renewed = worker.client.renew(&mailbox, Some(&token), &mailbox.key, Action::Renew);
        assert_eq!(renewed.status, 401);
        assert_eq!(
            worker
                .client
                .renew(&mailbox, Some(&worker.token()), &mailbox.key, Action::Renew)
                .status,
            204
        );
    });
}

#[test]
fn a_token_for_a_month_that_has_not_begun_is_refused() {
    with_worker(|worker| {
        let next = worker.month().next();
        let token = worker.token_for(Some(next));
        assert_eq!(worker.create(&token).1.status, 401);
        worker.advance(next.starts_at() - worker.now());
        assert_eq!(worker.create(&token).1.status, 201, "valid once its month begins");
    });
}

#[test]
fn a_token_works_through_its_grace_and_not_after() {
    with_worker(|worker| {
        let month = worker.month();
        let (late, expired) = (worker.token(), worker.token());
        worker.advance(month.ends_at() + GRACE_SECS - 1 - worker.now());
        assert_eq!(worker.create(&late).1.status, 201, "last second of the grace");
        worker.advance(1);
        let (_, reply) = worker.create(&expired);
        assert_eq!((reply.status, error_code(&reply)), (401, "not_authorised"));
    });
}

#[test]
fn a_malformed_or_tampered_token_is_refused() {
    with_worker(|worker| {
        let token = worker.token();
        let mut bytes = URL_SAFE_NO_PAD.decode(&token).unwrap();
        bytes[100] ^= 1;
        for bad in [URL_SAFE_NO_PAD.encode(&bytes), token[1..].to_owned(), "x".repeat(436)] {
            assert_eq!(worker.create(&bad).1.status, 401, "{}", &bad[..8]);
        }
        assert_eq!(worker.create(&token).1.status, 201, "refusals spent nothing");
    });
}

#[test]
fn a_bad_renewal_proof_does_not_burn_the_token() {
    with_worker(|worker| {
        let (mailbox, _) = worker.create(&worker.token());
        let token = worker.token();
        let stranger = TestMailbox::random();
        let wrong_key = worker
            .client
            .renew(&mailbox, Some(&token), &stranger.key, Action::Renew);
        let wrong_action = worker.client.renew(&mailbox, Some(&token), &mailbox.key, Action::Read);
        assert_eq!((wrong_key.status, wrong_action.status), (401, 401));
        assert_eq!(worker.create(&token).1.status, 201, "the token was never spent");
    });
}

#[test]
fn a_renewal_with_a_bad_token_leaves_the_mailbox_unrenewed_and_spends_nothing() {
    with_worker(|worker| {
        let (mailbox, _) = worker.create(&worker.token());
        let refused = worker
            .client
            .renew(&mailbox, Some("not-a-token"), &mailbox.key, Action::Renew);
        assert_eq!(refused.status, 401);
        worker.advance(48 * 3600 + 1);
        let auth = format!("Capability {}", mailbox.capability);
        assert_eq!(worker.client.post(&mailbox.id, Some(&auth), vec![0; 1024]).status, 403);
        let renewed = worker
            .client
            .renew(&mailbox, Some(&worker.token()), &mailbox.key, Action::Renew);
        assert_eq!(renewed.status, 204);
        assert_eq!(worker.client.post(&mailbox.id, Some(&auth), vec![0; 1024]).status, 201);
    });
}

#[test]
fn a_create_that_cannot_succeed_does_not_burn_the_token() {
    with_worker(|worker| {
        let (existing, _) = worker.create(&worker.token());
        let token = worker.token();
        let duplicate = worker.client.create_raw(Some(&token), "/v1/mailboxes", &existing);
        assert_eq!((duplicate.status, error_code(&duplicate)), (409, "mailbox_exists"));
        assert_eq!(worker.create(&token).1.status, 201);
    });
}

#[test]
fn a_mailbox_with_nothing_left_is_removed_once_it_can_hold_nothing() {
    with_worker(|worker| {
        let (mailbox, _) = worker.create(&worker.token());
        worker.advance((48 + 14 * 24) * 3600 + 60);
        worker.expire();
        let reply = worker.client.challenge(&mailbox.id);
        assert_eq!((reply.status, error_code(&reply)), (404, "mailbox_not_found"));
    });
}

#[test]
fn the_expiry_alarm_rings_when_the_first_envelope_turns_fourteen_days_old() {
    with_worker(|worker| {
        let (mailbox, _) = worker.create(&worker.token());
        let auth = format!("Capability {}", mailbox.capability);
        let post = || worker.client.post(&mailbox.id, Some(&auth), vec![0; 1024]).status;
        let posted_at = worker.now();
        assert_eq!(post(), 201);
        let rings = worker.alarm(&mailbox);
        assert!(
            rings.abs_diff(posted_at + 14 * 24 * 3600) <= 5,
            "rings {} s after the first post",
            rings - posted_at
        );
        worker.advance(3600);
        assert_eq!(post(), 201);
        assert_eq!(worker.alarm(&mailbox), rings, "a later post leaves the alarm alone");
        let renewed = worker
            .client
            .renew(&mailbox, Some(&worker.token()), &mailbox.key, Action::Renew);
        assert_eq!(renewed.status, 204);
        assert_eq!(worker.alarm(&mailbox), rings, "a renewal leaves the alarm alone");
    });
}

#[test]
fn a_lapsed_licence_gets_no_tokens() {
    with_worker(|worker| {
        let (_, blinded) = worker.blind(worker.month(), 2);
        let reply = worker.issue(&worker.draw("lapsed-licence-key", &blinded));
        assert_eq!((reply.status, error_code(&reply)), (401, "licence_invalid"));
        let revoked = worker.issue(&worker.draw("revoked-licence-key", &blinded));
        assert_eq!((revoked.status, error_code(&revoked)), (401, "licence_invalid"));
    });
}

#[test]
fn a_vendor_outage_or_throttle_is_retry_later() {
    with_worker(|worker| {
        let (_, blinded) = worker.blind(worker.month(), 1);
        for key in ["down-licence-key", "throttled-licence-key"] {
            let reply = worker.issue(&worker.draw(key, &blinded));
            assert_eq!((reply.status, error_code(&reply)), (503, "vendor_unavailable"), "{key}");
        }
    });
}

#[test]
fn a_valid_licence_gets_tokens_that_open_mailboxes_once_each() {
    with_worker(|worker| {
        let month = worker.month();
        let (pending, blinded) = worker.blind(month, 3);
        let reply = worker.issue(&worker.draw("granted-licence-key-1", &blinded));
        assert_eq!(reply.status, 200, "{:?}", reply.json);
        let public = worker.public_key(month);
        let signatures = reply.json["signatures"].as_array().unwrap();
        let tokens: Vec<String> = pending
            .into_iter()
            .zip(signatures)
            .map(|(pending, signature)| {
                let signature = URL_SAFE_NO_PAD.decode(signature.as_str().unwrap()).unwrap();
                pending.finalize(&public, signature).unwrap().encode()
            })
            .collect();
        for token in &tokens {
            assert_eq!(worker.create(token).1.status, 201);
            assert_eq!(worker.create(token).1.status, 401);
        }
    });
}

#[test]
fn a_draw_must_carry_one_to_eighty_well_formed_messages() {
    with_worker(|worker| {
        let (_, many) = worker.blind(worker.month(), 81);
        let too_many = worker.issue(&worker.draw("granted-licence-key-size", &many));
        assert_eq!((too_many.status, error_code(&too_many)), (400, "draw_size_invalid"));
        let none = worker.issue(&worker.draw("granted-licence-key-size", &[]));
        assert_eq!((none.status, error_code(&none)), (400, "draw_size_invalid"));
        let malformed = worker.issue(&worker.draw("granted-licence-key-size", &["AAAA".to_owned()]));
        assert_eq!((malformed.status, error_code(&malformed)), (400, "invalid_request"));
    });
}

#[test]
fn a_licence_is_limited_to_five_draws_and_four_hundred_tokens_a_month() {
    with_worker(|worker| {
        let key = "granted-licence-key-caps";
        let (_, full) = worker.blind(worker.month(), 80);
        for draw in 1..=5 {
            let reply = worker.issue(&worker.draw(key, &full));
            assert_eq!(reply.status, 200, "draw {draw}: {:?}", reply.json);
            assert_eq!(reply.json["signatures"].as_array().unwrap().len(), 80);
        }
        let sixth = worker.issue(&worker.draw(key, &full[..1]));
        assert_eq!((sixth.status, error_code(&sixth)), (429, "draws_exhausted"));
        let other = worker.issue(&worker.draw("granted-licence-key-other", &full[..1]));
        assert_eq!(other.status, 200, "another licence has its own allowance");
    });
}

#[test]
fn a_licences_record_deletes_itself_when_its_last_month_ends() {
    with_worker(|worker| {
        let key = "granted-licence-key-ended";
        let (_, blinded) = worker.blind(worker.month(), 1);
        assert_eq!(worker.issue(&worker.draw(key, &blinded)).status, 200);
        let state = worker.quota(key, "state").json;
        assert_eq!(state["tables"], 1);
        let rings = state["alarm"].as_u64().expect("an alarm is set");
        assert!(
            rings.abs_diff(worker.month().valid_until()) <= 5,
            "rings at the end of the grace, not {rings}"
        );
        assert_eq!(worker.quota(key, "alarm").status, 200);
        assert_eq!(worker.quota(key, "state").json["tables"], 0, "nothing is left");
        assert_eq!(
            worker.issue(&worker.draw(key, &blinded)).status,
            200,
            "a later draw starts afresh"
        );
    });
}

#[test]
fn only_the_current_month_is_issuable() {
    with_worker(|worker| {
        let (_, blinded) = worker.blind(worker.month().next(), 1);
        let mut body = worker.draw("granted-licence-key-month", &blinded);
        body["month"] = json!(worker.month().next().to_string());
        let reply = worker.issue(&body);
        assert_eq!((reply.status, error_code(&reply)), (400, "month_not_issuable"));
        body["month"] = json!("not-a-month");
        assert_eq!(worker.issue(&body).status, 400);
    });
}

#[test]
fn the_issuer_stores_neither_the_licence_key_nor_the_activation() {
    with_worker(|worker| {
        let (key, activation) = ("granted-licence-key-private-7f3a", "activation-private-91c2");
        let (_, blinded) = worker.blind(worker.month(), 1);
        let mut body = worker.draw(key, &blinded);
        body["activation_id"] = json!(activation);
        assert_eq!(worker.issue(&body).status, 200);
        let state = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../bridge-cloudflare/.wrangler/state");
        let found = scan(&state, &[key.as_bytes(), activation.as_bytes(), b"quota"]);
        assert!(
            found[2],
            "the scan must find the quota table, or it looks in the wrong place"
        );
        assert!(!found[0], "the raw licence key is on disk");
        assert!(!found[1], "the activation id is on disk");
    });
}

/// For each needle, whether any file under `dir` contains it.
fn scan(dir: &std::path::Path, needles: &[&[u8]]) -> Vec<bool> {
    let mut found = vec![false; needles.len()];
    let mut pending = vec![dir.to_path_buf()];
    while let Some(path) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&path) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                pending.push(path);
            } else if let Ok(bytes) = std::fs::read(&path) {
                for (hit, needle) in found.iter_mut().zip(needles) {
                    *hit |= bytes.windows(needle.len()).any(|window| window == *needle);
                }
            }
        }
    }
    found
}

#[test]
fn the_public_keys_are_published_for_tooling() {
    with_worker(|worker| {
        let reply = worker.client.send("GET", "/v1/tokens/keys", &[], vec![]);
        assert_eq!(reply.status, 200);
        let keys = reply.json["keys"].as_array().unwrap();
        assert!(keys.iter().any(|key| key["month"] == worker.month().to_string()));
        assert!(keys
            .iter()
            .all(|key| key.get("secret").is_none() && key.get("private_key").is_none()));
    });
}

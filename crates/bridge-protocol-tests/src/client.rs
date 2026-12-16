//! A tiny HTTP client speaking the bridge protocol, plus mailbox helpers.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use bridge_core::{challenge_message, Action, MailboxId, Nonce};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// Status and JSON body of a reply (`Null` when the body is empty).
#[derive(Debug)]
pub struct Reply {
    /// HTTP status.
    pub status: u16,
    /// Parsed body.
    pub json: Value,
}

/// A client for one bridge.
pub struct Client {
    agent: ureq::Agent,
    base: String,
}

/// A mailbox the suite created, with the secrets that open it.
pub struct TestMailbox {
    /// Hex id.
    pub id: String,
    /// Mailbox signing key.
    pub key: SigningKey,
    /// Delivery capability, base64url.
    pub capability: String,
}

fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).expect("os randomness");
    bytes
}

impl Client {
    /// Connects to `base` (no trailing slash).
    #[must_use]
    pub fn new(base: String) -> Self {
        let agent = ureq::Agent::config_builder().http_status_as_error(false).build().into();
        Self { agent, base }
    }

    /// Sends one request. `headers` are `(name, value)` pairs.
    pub fn send(&self, method: &str, path: &str, headers: &[(&str, &str)], body: Vec<u8>) -> Reply {
        let mut request = ureq::http::Request::builder()
            .method(method)
            .uri(format!("{}{path}", self.base));
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let mut response = self
            .agent
            .run(request.body(body).expect("request"))
            .expect("bridge reachable");
        let text = response.body_mut().read_to_string().expect("body");
        Reply {
            status: response.status().as_u16(),
            json: serde_json::from_str(&text).unwrap_or(Value::Null),
        }
    }

    /// Creates a mailbox, authorised with `bearer` (if any).
    pub fn create_raw(&self, bearer: Option<&str>, path: &str, mailbox: &TestMailbox) -> Reply {
        let body = json!({
            "mailbox_id": mailbox.id,
            "verification_key": hex::encode(mailbox.key.verifying_key().to_bytes()),
            "delivery_verifier": hex::encode(Sha256::digest(URL_SAFE_NO_PAD.decode(&mailbox.capability).expect("capability"))),
        });
        let auth = bearer.map(|key| format!("Bearer {key}"));
        let mut headers = vec![("content-type", "application/json")];
        headers.extend(auth.iter().map(|value| ("authorization", value.as_str())));
        self.send("POST", path, &headers, body.to_string().into_bytes())
    }

    /// Creates a mailbox with the access key and asserts success.
    pub fn open(&self, access_key: &str) -> TestMailbox {
        let mailbox = TestMailbox::random();
        assert_eq!(self.create_raw(Some(access_key), "/v1/mailboxes", &mailbox).status, 201);
        mailbox
    }

    /// Posts with `Authorization: <authorization>` and returns the reply.
    pub fn post(&self, mailbox_id: &str, authorization: Option<&str>, body: Vec<u8>) -> Reply {
        let headers: Vec<(&str, &str)> = authorization.iter().map(|value| ("authorization", *value)).collect();
        self.send("POST", &format!("/v1/mailboxes/{mailbox_id}/envelopes"), &headers, body)
    }

    /// Posts with the mailbox's own capability and asserts success; returns the envelope id.
    pub fn deliver(&self, mailbox: &TestMailbox, size: usize) -> u64 {
        let reply = self.post(
            &mailbox.id,
            Some(&format!("Capability {}", mailbox.capability)),
            vec![5; size],
        );
        assert_eq!(reply.status, 201, "{:?}", reply.json);
        reply.json["envelope_id"].as_u64().expect("envelope id")
    }

    /// Asks for a challenge.
    pub fn challenge(&self, mailbox_id: &str) -> Reply {
        self.send("POST", &format!("/v1/mailboxes/{mailbox_id}/challenge"), &[], vec![])
    }

    /// Fetches a nonce and signs it with `key`; returns the `(nonce, signature)` headers.
    pub fn sign_for(&self, mailbox_id: &str, key: &SigningKey, action: Action) -> (String, String) {
        let nonce = self.challenge(mailbox_id).json["nonce"]
            .as_str()
            .expect("nonce")
            .to_owned();
        (nonce.clone(), sign(action, mailbox_id, &nonce, key))
    }

    /// A signed request: fetches a fresh nonce, signs it with `key`, sends.
    pub fn signed(&self, method: &str, path: &str, mailbox_id: &str, key: &SigningKey, action: Action) -> Reply {
        let (nonce, signature) = self.sign_for(mailbox_id, key, action);
        self.send_with_proof(method, path, &nonce, &signature)
    }

    /// Sends a request carrying the given proof headers.
    pub fn send_with_proof(&self, method: &str, path: &str, nonce: &str, signature: &str) -> Reply {
        self.send(
            method,
            path,
            &[("x-bridge-nonce", nonce), ("x-bridge-signature", signature)],
            vec![],
        )
    }

    /// Acknowledges `ids` in one request, under one fresh `action` proof signed by `key`.
    pub fn ack(&self, mailbox: &TestMailbox, ids: &[u64], key: &SigningKey, action: Action) -> Reply {
        let (nonce, signature) = self.sign_for(&mailbox.id, key, action);
        let headers = [
            ("x-bridge-nonce", nonce.as_str()),
            ("x-bridge-signature", signature.as_str()),
            ("content-type", "application/json"),
        ];
        let body = json!({ "ids": ids }).to_string().into_bytes();
        self.send("POST", &format!("/v1/mailboxes/{}/ack", mailbox.id), &headers, body)
    }

    /// Renews a mailbox: a fresh `action` proof signed by `key`, plus the bearer credential.
    pub fn renew(&self, mailbox: &TestMailbox, bearer: Option<&str>, key: &SigningKey, action: Action) -> Reply {
        let (nonce, signature) = self.sign_for(&mailbox.id, key, action);
        let auth = bearer.map(|credential| format!("Bearer {credential}"));
        let mut headers = vec![
            ("x-bridge-nonce", nonce.as_str()),
            ("x-bridge-signature", signature.as_str()),
        ];
        headers.extend(auth.iter().map(|value| ("authorization", value.as_str())));
        self.send("POST", &format!("/v1/mailboxes/{}/renew", mailbox.id), &headers, vec![])
    }

    /// Lists envelope ids with a fresh proof; asserts success.
    pub fn list_ids(&self, mailbox: &TestMailbox) -> Vec<u64> {
        let reply = self.signed(
            "GET",
            &format!("/v1/mailboxes/{}/envelopes", mailbox.id),
            &mailbox.id,
            &mailbox.key,
            Action::Read,
        );
        assert_eq!(reply.status, 200, "{:?}", reply.json);
        reply.json["envelopes"]
            .as_array()
            .expect("list")
            .iter()
            .map(|e| e["id"].as_u64().expect("id"))
            .collect()
    }
}

/// Signs `label ‖ action ‖ mailbox id ‖ nonce` the way a real client does.
#[must_use]
pub fn sign(action: Action, mailbox_id: &str, nonce: &str, key: &SigningKey) -> String {
    let id: MailboxId = mailbox_id.parse().expect("id");
    let nonce: Nonce = nonce.parse().expect("nonce");
    hex::encode(key.sign(&challenge_message(action, &id, &nonce)).to_bytes())
}

impl TestMailbox {
    /// A mailbox with a random id, key and capability.
    #[must_use]
    pub fn random() -> Self {
        Self {
            id: hex::encode(random::<16>()),
            key: SigningKey::from_bytes(&random()),
            capability: URL_SAFE_NO_PAD.encode(random::<32>()),
        }
    }
}

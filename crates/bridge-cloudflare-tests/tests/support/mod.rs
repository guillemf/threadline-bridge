//! A client for the running worker and a stand-in for Polar.

#![allow(dead_code, clippy::missing_panics_doc, clippy::must_use_candidate)]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use bridge_core::Limits;
use bridge_protocol_tests::{Client, Harness, Reply, TestMailbox};
use bridge_tokens::{Month, MonthPublic, PendingToken};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// Address the worker's `wrangler.dev.toml` points `POLAR_API_BASE` at.
const POLAR_ADDRESS: &str = "127.0.0.1:8791";
/// The organisation id `wrangler.dev.toml` sends to Polar.
const ORGANISATION: &str = "dev-organisation";

/// The worker's base URL, or `None` (with a message) when no worker is configured.
pub fn worker_url() -> Option<String> {
    let url = std::env::var("BRIDGE_CF_URL").ok().filter(|url| !url.is_empty());
    if url.is_none() {
        eprintln!("skipped: BRIDGE_CF_URL is not set (run `just cf-check`)");
    }
    url
}

/// One test's hold on the worker. The dev clock is shared by every request, so tests take turns;
/// each starts with the clock back at the system time.
pub struct Worker {
    pub client: Client,
    base: String,
    _turn: MutexGuard<'static, ()>,
}

impl Worker {
    pub fn connect() -> Option<Self> {
        static TURN: Mutex<()> = Mutex::new(());
        let base = worker_url()?;
        let turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
        let worker = Self {
            client: Client::new(base.clone()),
            base,
            _turn: turn,
        };
        assert_eq!(
            worker.client.send("POST", "/__dev/clock/reset", &[], vec![]).status,
            200
        );
        Some(worker)
    }

    /// The worker's idea of now, in seconds.
    pub fn now(&self) -> u64 {
        self.client.send("GET", "/__dev/now", &[], vec![]).json["now"]
            .as_u64()
            .expect("now")
    }

    pub fn month(&self) -> Month {
        Month::containing(self.now())
    }

    /// A fresh single-use token for the current month, minted with the dev key.
    pub fn token(&self) -> String {
        self.token_for(None)
    }

    /// A fresh token for `month`.
    pub fn token_for(&self, month: Option<Month>) -> String {
        let path = month.map_or("/__dev/token".to_owned(), |month| format!("/__dev/token?month={month}"));
        let reply = self.client.send("POST", &path, &[], vec![]);
        assert_eq!(reply.status, 200, "{:?}", reply.json);
        reply.json["token"].as_str().expect("token").to_owned()
    }

    pub fn advance(&self, secs: u64) {
        let reply = self
            .client
            .send("POST", &format!("/__dev/clock/advance?secs={secs}"), &[], vec![]);
        assert_eq!(reply.status, 200);
    }

    pub fn expire(&self) {
        assert_eq!(self.client.send("POST", "/__dev/expire", &[], vec![]).status, 200);
    }

    pub fn create(&self, token: &str) -> (TestMailbox, Reply) {
        let mailbox = TestMailbox::random();
        let reply = self.client.create_raw(Some(token), "/v1/mailboxes", &mailbox);
        (mailbox, reply)
    }

    /// POST `/v1/tokens` with a JSON body.
    pub fn issue(&self, body: &Value) -> Reply {
        let headers = [("content-type", "application/json")];
        self.client
            .send("POST", "/v1/tokens", &headers, body.to_string().into_bytes())
    }

    /// Calls the dev surface of a licence's quota object: `state` or `alarm`.
    pub fn quota(&self, licence_key: &str, what: &str) -> Reply {
        let licence = hex::encode(Sha256::digest(licence_key.as_bytes()));
        self.client
            .send("POST", &format!("/__dev/quota/{what}?licence={licence}"), &[], vec![])
    }

    /// When a mailbox object's alarm rings, in Unix seconds.
    pub fn alarm(&self, mailbox: &TestMailbox) -> u64 {
        let path = format!("/__dev/mailbox/alarm?mailbox={}", mailbox.id);
        let reply = self.client.send("POST", &path, &[], vec![]);
        reply.json.as_u64().expect("an alarm is set")
    }

    /// The published public key for `month`.
    pub fn public_key(&self, month: Month) -> MonthPublic {
        let reply = self.client.send("GET", "/v1/tokens/keys", &[], vec![]);
        let keys = reply.json["keys"].as_array().expect("keys");
        let entry = keys
            .iter()
            .find(|key| key["month"] == month.to_string())
            .expect("month key");
        let der = URL_SAFE_NO_PAD
            .decode(entry["public_key"].as_str().expect("key"))
            .expect("base64url");
        MonthPublic::from_spki(&der).expect("spki")
    }

    /// Blinds `count` messages for `month`, returning what to send and what to keep.
    pub fn blind(&self, month: Month, count: usize) -> (Vec<PendingToken>, Vec<String>) {
        let public = self.public_key(month);
        let (pending, blinded): (Vec<_>, Vec<_>) = (0..count)
            .map(|_| PendingToken::blind(month, &public).expect("blind"))
            .unzip();
        (
            pending,
            blinded.iter().map(|bytes| URL_SAFE_NO_PAD.encode(bytes)).collect(),
        )
    }

    /// A draw request for the current month with a fresh activation.
    pub fn draw(&self, licence_key: &str, blinded: &[String]) -> Value {
        json!({
            "licence_key": licence_key,
            "activation_id": "activation-1",
            "month": self.month().to_string(),
            "blinded": blinded,
        })
    }

    pub fn base(&self) -> &str {
        &self.base
    }
}

/// The hosted bridge as the shared protocol suite sees it.
pub struct CloudflareHarness(pub Worker);

impl CloudflareHarness {
    pub fn connect() -> Option<Self> {
        Worker::connect().map(Self)
    }
}

impl Harness for CloudflareHarness {
    fn base_url(&self) -> String {
        self.0.base().to_owned()
    }
    fn write_credential(&self) -> String {
        self.0.token()
    }
    fn single_use_credentials(&self) -> bool {
        true
    }
    fn limits(&self) -> Limits {
        Limits::hosted()
    }
    fn advance_clock(&self, secs: u64) {
        self.0.advance(secs);
    }
    fn run_expiry(&self) {
        self.0.expire();
    }
}

/// Starts the Polar stand-in once per test binary. It answers `validate` by the licence key's
/// prefix: `lapsed-` 404, `revoked-` 200 revoked, `throttled-` 429, `down-` 503, anything else
/// granted; and 404 unless the request names the dev organisation and an activation.
pub fn polar_stub() {
    static STARTED: OnceLock<()> = OnceLock::new();
    STARTED.get_or_init(|| {
        let listener = TcpListener::bind(POLAR_ADDRESS).expect("the Polar stub port is free");
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let _ = answer(stream);
            }
        });
    });
}

fn answer(mut stream: std::net::TcpStream) -> std::io::Result<()> {
    let mut received = Vec::new();
    let mut chunk = [0u8; 4096];
    let body = loop {
        let read = stream.read(&mut chunk)?;
        received.extend_from_slice(&chunk[..read]);
        if let Some(body) = complete_body(&received) {
            break body;
        }
        if read == 0 {
            return Ok(());
        }
    };
    let request: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let (status, reply) = polar_answer(&request);
    let text = reply.to_string();
    write!(
        stream,
        "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{text}",
        text.len()
    )
}

fn complete_body(received: &[u8]) -> Option<Vec<u8>> {
    let split = received.windows(4).position(|window| window == b"\r\n\r\n")? + 4;
    let head = String::from_utf8_lossy(&received[..split]).to_lowercase();
    let length: usize = head
        .lines()
        .find_map(|line| line.strip_prefix("content-length:"))?
        .trim()
        .parse()
        .ok()?;
    (received.len() >= split + length).then(|| received[split..split + length].to_vec())
}

fn polar_answer(request: &Value) -> (u16, Value) {
    let key = request["key"].as_str().unwrap_or_default();
    let named = request["organization_id"] == ORGANISATION
        && request["activation_id"].as_str().is_some_and(|id| !id.is_empty());
    match key {
        _ if !named => (404, json!({ "detail": "Not found" })),
        _ if key.starts_with("lapsed-") => (404, json!({ "detail": "Not found" })),
        _ if key.starts_with("revoked-") => (200, json!({ "status": "revoked" })),
        _ if key.starts_with("throttled-") => (429, json!({ "detail": "slow down" })),
        _ if key.starts_with("down-") => (503, json!({ "detail": "unavailable" })),
        _ => (200, json!({ "status": "granted" })),
    }
}

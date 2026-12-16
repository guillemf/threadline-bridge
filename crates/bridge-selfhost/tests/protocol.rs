//! Runs the shared protocol suite against the self-host server over real HTTP on 127.0.0.1.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use bridge_core::{Bridge, Clock, Limits};
use bridge_protocol_tests::{protocol_suite, Harness};
use bridge_selfhost::app::SelfHostBridge;
use bridge_selfhost::authority::AccessKeyAuthority;
use bridge_selfhost::runtime::OsEntropy;
use bridge_selfhost::store::SqliteStore;
use bridge_selfhost::{router, SharedBridge};

const ACCESS_KEY: &str = "test-access-key-0123456789";

struct TestClock(AtomicU64);

impl Clock for TestClock {
    fn now(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// A server on its own runtime thread, with a clock the suite can move.
struct SelfHostHarness {
    base: String,
    clock: Arc<TestClock>,
    bridge: SharedBridge,
    limits: Limits,
}

impl SelfHostHarness {
    fn start(limits: Limits) -> Self {
        let clock = Arc::new(TestClock(AtomicU64::new(1_000_000)));
        let store = SqliteStore::in_memory().unwrap();
        let shared_clock: Arc<dyn Clock + Send + Sync> = clock.clone();
        let bridge: SelfHostBridge = Bridge::new(
            store,
            AccessKeyAuthority::new(ACCESS_KEY),
            shared_clock,
            OsEntropy,
            limits.clone(),
        );
        let bridge: SharedBridge = Arc::new(Mutex::new(bridge));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let app = router(bridge.clone());
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                axum::serve(listener, app).await.unwrap();
            });
        });
        Self {
            base,
            clock,
            bridge,
            limits,
        }
    }
}

impl Harness for SelfHostHarness {
    fn base_url(&self) -> String {
        self.base.clone()
    }
    fn access_key(&self) -> String {
        ACCESS_KEY.into()
    }
    fn limits(&self) -> Limits {
        self.limits.clone()
    }
    fn advance_clock(&self, secs: u64) {
        self.clock.0.fetch_add(secs, Ordering::SeqCst);
    }
    fn run_expiry(&self) {
        self.bridge
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .expire()
            .unwrap();
    }
}

protocol_suite!(SelfHostHarness::start(Limits::default()));

fn small(limits: Limits) -> (SelfHostHarness, bridge_protocol_tests::Client) {
    let harness = SelfHostHarness::start(limits);
    let client = bridge_protocol_tests::Client::new(harness.base_url());
    (harness, client)
}

#[test]
fn the_bridge_refuses_new_mailboxes_at_its_global_cap() {
    let (harness, client) = small(Limits {
        max_mailboxes: 2,
        ..Limits::default()
    });
    client.open(ACCESS_KEY);
    client.open(ACCESS_KEY);
    let third = bridge_protocol_tests::TestMailbox::random();
    assert_eq!(client.create_raw(Some(ACCESS_KEY), "/v1/mailboxes", &third).status, 503);
    drop(harness);
}

#[test]
fn the_bridge_refuses_envelopes_at_its_global_byte_cap() {
    let (_harness, client) = small(Limits {
        max_total_bytes: 1024,
        ..Limits::default()
    });
    let (first, second) = (client.open(ACCESS_KEY), client.open(ACCESS_KEY));
    client.deliver(&first, 1024);
    let auth = format!("Capability {}", second.capability);
    assert_eq!(client.post(&second.id, Some(&auth), vec![0; 1024]).status, 503);
}

#[test]
fn a_malformed_mailbox_id_is_a_bad_request() {
    let (_harness, client) = small(Limits::default());
    assert_eq!(client.challenge("not-hex").status, 400);
}

#[test]
fn the_health_route_answers_without_credentials() {
    let (_harness, client) = small(Limits::default());
    assert_eq!(client.send("GET", "/health", &[], vec![]).status, 200);
}

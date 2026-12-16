//! The shared protocol suite against the hosted bridge, over HTTP, on a running `wrangler dev`.

mod support;

use bridge_protocol_tests::protocol_suite;
use support::CloudflareHarness;

protocol_suite!(optional CloudflareHarness::connect());

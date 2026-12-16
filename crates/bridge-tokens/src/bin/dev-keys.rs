//! Prints local-development issuer keys as `.dev.vars` lines: `just dev-keys`.
//!
//! Usage: `dev-keys [--months N]` (default 6). Starts at the month before the current one so
//! the test clock can run a few weeks either way. The keys are throwaway; never use them in
//! production, where keys come from the operator's secret store.

use std::error::Error;
use std::time::{SystemTime, UNIX_EPOCH};

use bridge_tokens::{Month, MonthSecret};

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    let months: u32 = match (args.next().as_deref(), args.next()) {
        (Some("--months"), Some(count)) => count.parse()?,
        (None, _) => 6,
        _ => return Err("usage: dev-keys [--months N]".into()),
    };
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let current = Month::containing(now);
    let first = Month::containing(current.starts_at().saturating_sub(1));
    for month in (0..months).map(|offset| first.plus(offset)) {
        println!("{}=\"{}\"", month.secret_name(), MonthSecret::generate()?.to_base64()?);
    }
    Ok(())
}

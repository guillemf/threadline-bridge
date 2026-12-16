//! The monthly issuer keys, read from Worker secrets.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use bridge_tokens::{Month, MonthPublic, MonthSecret};
use worker::Env;

/// A month's key pair.
pub struct MonthKeys {
    /// Signs blinded messages.
    pub secret: MonthSecret,
    /// Verifies tokens and is published.
    pub public: MonthPublic,
}

thread_local! {
    // A cache, not shared state: reading an RSA key validates it, which is too slow to repeat
    // per request. A Worker isolate is single-threaded and secrets only change with a redeploy,
    // which starts new isolates.
    static CACHE: RefCell<HashMap<Month, Rc<MonthKeys>>> = RefCell::new(HashMap::new());
}

/// The keys for `month` from the secret `ISSUER_KEY_YYYY_MM`, or `None` when it is missing or
/// unusable.
pub fn month_keys(env: &Env, month: Month) -> Option<Rc<MonthKeys>> {
    if let Some(found) = CACHE.with(|cache| cache.borrow().get(&month).cloned()) {
        return Some(found);
    }
    let text = env.secret(&month.secret_name()).ok()?.to_string();
    let secret = MonthSecret::from_base64(&text).ok()?;
    let keys = Rc::new(MonthKeys {
        public: secret.public().ok()?,
        secret,
    });
    CACHE.with(|cache| cache.borrow_mut().insert(month, keys.clone()));
    Some(keys)
}

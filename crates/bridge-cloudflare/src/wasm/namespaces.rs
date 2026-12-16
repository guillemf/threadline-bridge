//! Durable Object namespaces, pinned to a jurisdiction when the deployment asks for one.

use worker::js_sys::{Function, Reflect};
use worker::wasm_bindgen::JsCast;
use worker::{Env, ObjectNamespace, Result, Stub};

/// Binding names, as in `wrangler.toml`.
pub const MAILBOX: &str = "MAILBOX";
/// The spent-token lists.
pub const SPENT: &str = "SPENT";
/// The issuer's per-licence quota records.
pub const ISSUER: &str = "ISSUER";

/// The namespace bound as `binding`. When the `DO_JURISDICTION` variable is set (production:
/// `eu`) the objects are created and stored only in that jurisdiction. `workers-rs` has no
/// call for a jurisdiction with a name-derived id, so this calls the runtime's
/// `namespace.jurisdiction(name)` directly.
pub fn namespace(env: &Env, binding: &str) -> Result<ObjectNamespace> {
    let namespace = env.durable_object(binding)?;
    let jurisdiction = env
        .var("DO_JURISDICTION")
        .map(|value| value.to_string())
        .unwrap_or_default();
    if jurisdiction.is_empty() {
        return Ok(namespace);
    }
    let method = Reflect::get(namespace.as_ref(), &"jurisdiction".into())?;
    let restricted = method
        .dyn_into::<Function>()
        .map_err(|_| worker::Error::from("jurisdiction is not a function"))?
        .call1(namespace.as_ref(), &jurisdiction.into())?;
    Ok(ObjectNamespace::unchecked_from_js(restricted))
}

/// The object named `name` in `binding`.
pub fn stub(env: &Env, binding: &str, name: &str) -> Result<Stub> {
    namespace(env, binding)?.id_from_name(name)?.get_stub()
}

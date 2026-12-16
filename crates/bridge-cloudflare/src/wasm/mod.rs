//! Everything that needs the Workers runtime. Compiled for wasm32 only.

mod api;
#[cfg(feature = "dev")]
mod dev;
mod issuer;
mod keys;
mod mailbox;
mod namespaces;
mod polar;
mod router;
mod runtime;
mod spent;
mod store;
mod tokens;

use worker::{event, Context, Env, Request, Response, Result};

#[event(fetch)]
async fn fetch(request: Request, env: Env, _context: Context) -> Result<Response> {
    match router::handle(request, env).await {
        Ok(reply) => Ok(reply),
        Err(error) => error.into_response(),
    }
}

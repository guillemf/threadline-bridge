//! Which operation a request asks for. Pure: the Worker and the mailbox object both use it.

use bridge_core::MailboxId;

/// The HTTP methods the bridge answers to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Method {
    /// GET.
    Get,
    /// POST.
    Post,
    /// DELETE.
    Delete,
    /// Anything else.
    Other,
}

/// An operation on one mailbox.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MailboxOp {
    /// `POST /v1/mailboxes/{id}/challenge`
    Challenge,
    /// `POST /v1/mailboxes/{id}/renew`
    Renew,
    /// `POST /v1/mailboxes/{id}/envelopes`
    Post,
    /// `GET /v1/mailboxes/{id}/envelopes`
    List,
    /// `POST /v1/mailboxes/{id}/ack`
    Ack,
    /// `DELETE /v1/mailboxes/{id}`
    Delete,
}

/// A request's destination.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Route {
    /// `GET /health`
    Health,
    /// `POST /v1/tokens`
    IssueTokens,
    /// `GET /v1/tokens/keys`
    IssuerKeys,
    /// `POST /v1/mailboxes`
    CreateMailbox,
    /// An operation on the mailbox with this id.
    Mailbox(MailboxId, MailboxOp),
}

/// Why a path is not a route.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RouteError {
    /// No such route.
    NotFound,
    /// A mailbox route whose id is not 32 hex characters.
    InvalidId,
}

/// Maps a method and path (no query) to a route.
///
/// # Errors
/// [`RouteError`] when nothing matches or the mailbox id is malformed.
pub fn parse(method: Method, path: &str) -> Result<Route, RouteError> {
    let segments: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();
    match (method, segments.as_slice()) {
        (Method::Get, ["health"]) => Ok(Route::Health),
        (Method::Post, ["v1", "tokens"]) => Ok(Route::IssueTokens),
        (Method::Get, ["v1", "tokens", "keys"]) => Ok(Route::IssuerKeys),
        (Method::Post, ["v1", "mailboxes"]) => Ok(Route::CreateMailbox),
        (method, ["v1", "mailboxes", id, rest @ ..]) => {
            let op = mailbox_op(method, rest).ok_or(RouteError::NotFound)?;
            Ok(Route::Mailbox(id.parse().map_err(|_| RouteError::InvalidId)?, op))
        }
        _ => Err(RouteError::NotFound),
    }
}

fn mailbox_op(method: Method, rest: &[&str]) -> Option<MailboxOp> {
    match (method, rest) {
        (Method::Delete, []) => Some(MailboxOp::Delete),
        (Method::Post, ["challenge"]) => Some(MailboxOp::Challenge),
        (Method::Post, ["renew"]) => Some(MailboxOp::Renew),
        (Method::Post, ["envelopes"]) => Some(MailboxOp::Post),
        (Method::Get, ["envelopes"]) => Some(MailboxOp::List),
        (Method::Post, ["ack"]) => Some(MailboxOp::Ack),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "00112233445566778899aabbccddeeff";

    #[test]
    fn every_documented_route_parses() {
        let id: MailboxId = ID.parse().unwrap();
        let cases = [
            (Method::Get, "/health".to_owned(), Route::Health),
            (Method::Post, "/v1/tokens".into(), Route::IssueTokens),
            (Method::Get, "/v1/tokens/keys".into(), Route::IssuerKeys),
            (Method::Post, "/v1/mailboxes".into(), Route::CreateMailbox),
            (
                Method::Post,
                format!("/v1/mailboxes/{ID}/challenge"),
                Route::Mailbox(id, MailboxOp::Challenge),
            ),
            (
                Method::Post,
                format!("/v1/mailboxes/{ID}/renew"),
                Route::Mailbox(id, MailboxOp::Renew),
            ),
            (
                Method::Post,
                format!("/v1/mailboxes/{ID}/envelopes"),
                Route::Mailbox(id, MailboxOp::Post),
            ),
            (
                Method::Get,
                format!("/v1/mailboxes/{ID}/envelopes"),
                Route::Mailbox(id, MailboxOp::List),
            ),
            (
                Method::Post,
                format!("/v1/mailboxes/{ID}/ack"),
                Route::Mailbox(id, MailboxOp::Ack),
            ),
            (
                Method::Delete,
                format!("/v1/mailboxes/{ID}"),
                Route::Mailbox(id, MailboxOp::Delete),
            ),
        ];
        for (method, path, route) in cases {
            assert_eq!(parse(method, &path), Ok(route), "{path}");
        }
    }

    #[test]
    fn a_malformed_mailbox_id_is_told_apart_from_an_unknown_path() {
        assert_eq!(
            parse(Method::Post, "/v1/mailboxes/not-hex/challenge"),
            Err(RouteError::InvalidId)
        );
        assert_eq!(parse(Method::Post, "/v1/elsewhere"), Err(RouteError::NotFound));
        assert_eq!(parse(Method::Get, "/v1/mailboxes"), Err(RouteError::NotFound));
    }

    #[test]
    fn the_wrong_method_is_not_a_route() {
        for (method, path) in [
            (Method::Get, format!("/v1/mailboxes/{ID}/ack")),
            (Method::Delete, format!("/v1/mailboxes/{ID}/envelopes")),
            (Method::Post, format!("/v1/mailboxes/{ID}")),
            (Method::Other, "/health".to_owned()),
        ] {
            assert_eq!(parse(method, &path), Err(RouteError::NotFound), "{path}");
        }
    }

    #[test]
    fn a_development_path_is_not_a_production_route() {
        assert_eq!(parse(Method::Post, "/__dev/token"), Err(RouteError::NotFound));
    }
}

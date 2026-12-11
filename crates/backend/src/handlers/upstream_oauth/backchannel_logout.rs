use std::collections::{HashMap, HashSet};

use coauth_data::oauth::OAuthSessionFilter;
use coauth_data::queue::{QueueJobRepositoryExt as _, SyncDevicesJob};
use coauth_data::upstream_oauth::{UpstreamOAuthSessionFilter, provider};
use coauth_data::user::BrowserSessionFilter;
use coauth_data::{Pagination, UpstreamOAuthProvider};
use coauth_jose::claims::{self, Claim, TimeOptions};
use coauth_jose::jwt::JwtDecodeError;
use coauth_oauth_types::errors::{ClientError, ClientErrorCode};
use salvo::prelude::*;
use serde::Deserialize;
use serde_json::Value;
use thiserror::Error;
use ulid::Ulid;

use crate::handlers::account::DepotExt;
use crate::handlers::upstream_oauth::cache::LazyProviderInfos;
use crate::oidc_client::error::JwtVerificationError;
use crate::oidc_client::requests::jose::{JwtVerificationData, verify_signed_jwt};
use crate::record_error;

#[derive(Debug, Error)]
pub enum RouteError {
    /// An internal error occurred.
    #[error(transparent)]
    Internal(Box<dyn std::error::Error + Send + Sync + 'static>),

    /// Invalid request body
    #[error("invalid request body: {0}")]
    InvalidRequestBody(String),

    /// Logout token is not a JWT
    #[error("failed to decode logout token")]
    InvalidLogoutToken(#[from] JwtDecodeError),

    /// Logout token failed to be verified
    #[error("failed to verify logout token")]
    LogoutTokenVerification(#[from] JwtVerificationError),

    /// Logout token had invalid claims
    #[error("invalid claims in logout token")]
    InvalidLogoutTokenClaims(#[from] claims::ClaimError),

    /// Logout token has neither a sub nor a sid claim
    #[error("logout token has neither a sub nor a sid claim")]
    NoSubOrSidClaim,

    /// Provider not found
    #[error("provider not found")]
    ProviderNotFound,
}

impl Scribe for RouteError {
    fn render(self, res: &mut Response) {
        let request_id = crate::server::request_id_from_response(res)
            .unwrap_or("unavailable")
            .to_owned();
        let sentry_event_id = record_error!(self, Self::Internal(_));

        match self {
            Self::Internal(e) => {
                let error_chain = crate::salvo_utils::fancy_error::format_error_chain(e.as_ref());
                tracing::error!(
                    request_id = %request_id,
                    error = %error_chain,
                    "Upstream backchannel logout failed internally"
                );
                res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
                res.render(Json(ClientError::from(ClientErrorCode::ServerError)));
            }

            Self::InvalidRequestBody(ref err) => {
                tracing::warn!(
                    request_id = %request_id,
                    error = %err,
                    "Invalid upstream backchannel logout request body"
                );
                res.status_code(StatusCode::BAD_REQUEST);
                res.render(Json(
                    ClientError::from(ClientErrorCode::InvalidRequest)
                        .with_description("invalid request body".to_owned()),
                ));
            }

            e @ (Self::InvalidLogoutToken(_)
            | Self::LogoutTokenVerification(_)
            | Self::InvalidLogoutTokenClaims(_)
            | Self::NoSubOrSidClaim) => {
                tracing::warn!(
                    request_id = %request_id,
                    error = %crate::salvo_utils::fancy_error::format_error_chain(&e),
                    "Invalid upstream backchannel logout token"
                );
                res.status_code(StatusCode::BAD_REQUEST);
                res.render(Json(
                    ClientError::from(ClientErrorCode::InvalidRequest)
                        .with_description(e.to_string()),
                ));
            }

            Self::ProviderNotFound => {
                res.status_code(StatusCode::NOT_FOUND);
                res.render(Json(
                    ClientError::from(ClientErrorCode::InvalidRequest).with_description(
                        "Upstream OAuth provider not found, is the backchannel logout URI right?"
                            .to_owned(),
                    ),
                ));
            }
        }

        if let Some(event_id) = sentry_event_id {
            event_id.write_to_response(res);
        }
    }
}

impl_from_error_for_route!(coauth_data::RepositoryError);
impl_from_error_for_route!(crate::handlers::account::RouteError);
impl_from_error_for_route!(crate::oidc_client::error::DiscoveryError);
impl_from_error_for_route!(crate::oidc_client::error::JwksError);

#[derive(Deserialize)]
pub struct BackchannelLogoutRequest {
    logout_token: String,
}

#[derive(Deserialize)]
struct LogoutTokenEvents {
    #[allow(dead_code)] // We just want to check it deserializes
    #[serde(rename = "http://schemas.openid.net/event/backchannel-logout")]
    backchannel_logout: HashMap<String, Value>,
}

const EVENTS: Claim<LogoutTokenEvents> = Claim::new("events");

#[handler]
#[tracing::instrument(name = "handlers.upstream_oauth.backchannel_logout.post", skip_all)]
pub async fn post(req: &mut Request, depot: &mut Depot) -> Result<(), RouteError> {
    let provider_id: Ulid = req
        .param("provider_id")
        .ok_or(RouteError::ProviderNotFound)?;
    let clock = crate::handlers::account::make_clock();
    let mut rng = crate::handlers::account::make_rng();
    let mut repo = depot.repo().await?;
    let metadata_cache = depot.metadata_cache()?;
    let client = depot.http_client()?;

    let request: BackchannelLogoutRequest = req
        .parse_form()
        .await
        .map_err(|e| RouteError::InvalidRequestBody(e.to_string()))?;

    let provider = repo
        .upstream_oauth_provider()
        .lookup(provider_id)
        .await?
        .filter(UpstreamOAuthProvider::enabled)
        .ok_or(RouteError::ProviderNotFound)?;

    let mut lazy_metadata = LazyProviderInfos::new(&metadata_cache, &provider, &client);

    let jwks =
        crate::oidc_client::requests::jose::fetch_jwks(&client, lazy_metadata.jwks_uri().await?)
            .await?;

    // Validate the logout token. The rules are defined in
    // <https://openid.net/specs/openid-connect-backchannel-1_0.html#Validation>
    //
    // Upon receiving a logout request at the back-channel logout URI, the RP MUST
    // validate the Logout Token as follows:
    //
    //  1. If the Logout Token is encrypted, decrypt it using the keys and algorithms that the
    //     Client specified during Registration that the OP was to use to encrypt ID Tokens. If ID
    //     Token encryption was negotiated with the OP at Registration time and the Logout Token is
    //     not encrypted, the RP SHOULD reject it.
    //  2. Validate the Logout Token signature in the same way that an ID Token signature is
    //     validated, with the following refinements.
    //  3. Validate the alg (algorithm) Header Parameter in the same way it is validated for ID
    //     Tokens. Like ID Tokens, selection of the algorithm used is governed by the
    //     id_token_signing_alg_values_supported Discovery parameter and the
    //     id_token_signed_response_alg Registration parameter when they are used; otherwise, the
    //     value SHOULD be the default of RS256. Additionally, an alg with the value none MUST NOT
    //     be used for Logout Tokens.
    //  4. Validate the iss, aud, iat, and exp Claims in the same way they are validated in ID
    //     Tokens.
    //  5. Verify that the Logout Token contains a sub Claim, a sid Claim, or both.
    //  6. Verify that the Logout Token contains an events Claim whose value is JSON
    //     object containing the member name http://schemas.openid.net/event/backchannel-logout.
    //  7. Verify that the Logout Token does not contain a nonce Claim.
    //  8. Optionally verify that another Logout Token with the same jti value has not been recently
    //     received.
    //  9. Optionally verify that the iss Logout Token Claim matches the iss Claim in an ID Token
    //     issued for the current session or a recent session of this RP with the OP.
    //  10. Optionally verify that any sub Logout Token Claim matches the sub Claim in an ID Token
    //      issued for the current session or a recent session of this RP with the OP.
    //  11. Optionally verify that any sid Logout Token Claim matches the sid Claim in an ID Token
    //      issued for the current session or a recent session of this RP with the OP.
    //
    //  If any of the validation steps fails, reject the Logout Token and return an
    // HTTP 400 Bad Request error. Otherwise, proceed to perform the logout actions.
    //
    // The ISS and AUD claims are already checked by the verify_signed_jwt()
    // function.

    // This verifies (1), (2), (3) and the iss and aud claims for (4)
    let token = verify_signed_jwt(
        &request.logout_token,
        JwtVerificationData {
            issuer: provider.oidc_issuer_uri.as_deref(),
            jwks: &jwks,
            client_id: &provider.client_id,
            signing_algorithm: &provider.id_token_signed_response_alg,
        },
    )?;

    let (_header, mut claims) = token.into_parts();

    let time_options = TimeOptions::new(clock.now());
    claims::EXP.extract_required_with_options(&mut claims, &time_options)?; // (4)
    claims::IAT.extract_required_with_options(&mut claims, &time_options)?; // (4)

    let sub = claims::SUB.extract_optional(&mut claims)?; // (5)
    let sid = claims::SID.extract_optional(&mut claims)?; // (5)
    if sub.is_none() && sid.is_none() {
        return Err(RouteError::NoSubOrSidClaim);
    }

    EVENTS.extract_required(&mut claims)?; // (6)
    claims::NONCE.assert_absent(&claims)?; // (7)

    // Find the corresponding upstream OAuth sessions
    let mut auth_session_filter = UpstreamOAuthSessionFilter::new().for_provider(&provider);
    if let Some(sub) = &sub {
        auth_session_filter = auth_session_filter.with_sub_claim(sub);
    }
    if let Some(sid) = &sid {
        auth_session_filter = auth_session_filter.with_sid_claim(sid);
    }
    let count = repo
        .upstream_oauth_session()
        .count(auth_session_filter)
        .await?;

    tracing::info!(sub, sid, %provider.id, "Backchannel logout received, found {count} corresponding authentication sessions");

    match provider.on_backchannel_logout {
        provider::OnBackchannelLogout::DoNothing => {
            tracing::warn!(%provider.id, "Provider configured to do nothing on backchannel logout");
        }
        provider::OnBackchannelLogout::LogoutBrowserOnly => {
            let filter = BrowserSessionFilter::new()
                .authenticated_by_upstream_sessions_only(auth_session_filter)
                .active_only();
            let affected = repo.browser_session().finish_bulk(&clock, filter).await?;
            tracing::info!("Finished {affected} browser sessions");
        }
        provider::OnBackchannelLogout::LogoutAll => {
            let browser_session_filter = BrowserSessionFilter::new()
                .authenticated_by_upstream_sessions_only(auth_session_filter);

            // We need to loop through all the browser sessions to find all the
            // users affected so that we can trigger a device sync job for them
            let mut cursor = Pagination::first(1000);
            let mut user_ids = HashSet::new();
            loop {
                let browser_sessions = repo
                    .browser_session()
                    .list(browser_session_filter, cursor)
                    .await?;
                for edge in browser_sessions.edges {
                    user_ids.insert(edge.node.user.id);
                    cursor = cursor.after(edge.cursor);
                }

                if !browser_sessions.has_next_page {
                    break;
                }
            }

            let browser_sessions_affected = repo
                .browser_session()
                .finish_bulk(&clock, browser_session_filter.active_only())
                .await?;

            let oauth_session_filter = OAuthSessionFilter::new()
                .active_only()
                .for_browser_sessions(browser_session_filter);

            let oauth_sessions_affected = repo
                .oauth_session()
                .finish_bulk(&clock, oauth_session_filter)
                .await?;

            tracing::info!(
                "Finished {browser_sessions_affected} browser sessions and {oauth_sessions_affected} OAuth sessions"
            );

            for user_id in user_ids {
                tracing::info!(user.id = %user_id, "Queueing a device sync job for user");
                let job = SyncDevicesJob::new_for_id(user_id);
                repo.queue_job().schedule_job(&mut rng, &clock, job).await?;
            }
        }
    }

    repo.save().await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use salvo::test::ResponseExt as _;

    use super::*;

    #[tokio::test]
    async fn backchannel_logout_internal_and_form_errors_sanitize_body() {
        let mut internal_res = Response::new();
        RouteError::Internal(Box::new(std::io::Error::other("secret backend error")))
            .render(&mut internal_res);
        assert_eq!(
            internal_res.status_code,
            Some(StatusCode::INTERNAL_SERVER_ERROR)
        );
        let internal_body = internal_res.take_string().await.unwrap();
        assert!(!internal_body.contains("secret backend error"));

        let mut form_res = Response::new();
        RouteError::InvalidRequestBody("raw parser failure".to_owned()).render(&mut form_res);
        assert_eq!(form_res.status_code, Some(StatusCode::BAD_REQUEST));
        let form_body = form_res.take_string().await.unwrap();
        assert!(!form_body.contains("raw parser failure"));
    }
}

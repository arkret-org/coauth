use coauth_data::oauth::OAuthDeviceCodeGrantParams;
use coauth_oauth_types::errors::{ClientError, ClientErrorCode};
use coauth_oauth_types::requests::{
    DeviceAuthorizationRequest, DeviceAuthorizationResponse, GrantType,
};
use coauth_oauth_types::scope::ScopeToken;
use jiff::SignedDuration;
use rand::distributions::{Alphanumeric, DistString};
use salvo::Extractible;
use salvo::prelude::*;
use thiserror::Error;
use ulid::Ulid;

use crate::handlers::account::DepotExt;
use crate::record_error;
use crate::salvo_utils::client_authorization::{
    ClientAuthorization, CredentialsVerificationError, CredentialsVerificationParams,
};

#[derive(Debug, Error)]
pub enum RouteError {
    #[error(transparent)]
    Internal(Box<dyn std::error::Error + Send + Sync + 'static>),

    #[error("client not found")]
    ClientNotFound,

    #[error("client {0} is not allowed to use the device code grant")]
    ClientNotAllowed(Ulid),

    #[error("invalid client credentials for client {client_id}")]
    InvalidClientCredentials {
        client_id: Ulid,
        #[source]
        source: CredentialsVerificationError,
    },

    #[error("could not verify client credentials for client {client_id}")]
    ClientCredentialsVerification {
        client_id: Ulid,
        #[source]
        source: CredentialsVerificationError,
    },
}

impl_from_error_for_route!(coauth_data::RepositoryError);
impl_from_error_for_route!(crate::handlers::account::RouteError);
impl_from_error_for_route!(crate::salvo_utils::client_authorization::ClientAuthorizationError);

impl Scribe for RouteError {
    fn render(self, res: &mut Response) {
        let sentry_event_id = record_error!(self, Self::Internal(_));

        let (status, body) = match self {
            Self::Internal(_) | Self::ClientCredentialsVerification { .. } => (
                StatusCode::INTERNAL_SERVER_ERROR,
                ClientError::from(ClientErrorCode::ServerError),
            ),
            Self::ClientNotFound | Self::InvalidClientCredentials { .. } => (
                StatusCode::UNAUTHORIZED,
                ClientError::from(ClientErrorCode::InvalidClient),
            ),
            Self::ClientNotAllowed(_) => (
                StatusCode::UNAUTHORIZED,
                ClientError::from(ClientErrorCode::UnauthorizedClient),
            ),
        };

        res.status_code(status);
        res.render(Json(body));

        if let Some(event_id) = sentry_event_id {
            event_id.write_to_response(res);
        }
    }
}

#[handler]
#[tracing::instrument(name = "handlers.oauth.device.request.post", skip_all)]
pub async fn post(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    match handle_post(req, depot).await {
        Ok(response) => {
            res.headers_mut().insert(
                http::header::CACHE_CONTROL,
                http::HeaderValue::from_static("no-store"),
            );
            res.headers_mut().insert(
                http::header::PRAGMA,
                http::HeaderValue::from_static("no-cache"),
            );
            res.render(Json(response));
        }
        Err(e) => e.render(res),
    }
}

async fn handle_post(
    req: &mut Request,
    depot: &mut Depot,
) -> Result<DeviceAuthorizationResponse, RouteError> {
    let client_authorization: ClientAuthorization<DeviceAuthorizationRequest> =
        ClientAuthorization::extract(req, depot).await?;

    let url_builder = depot.url_builder()?;
    let http_client = depot.http_client()?;
    let encrypter = depot.encrypter()?;
    let mut repo = depot.repo().await?;
    let activity_tracker = crate::handlers::account::extract_bound_activity_tracker(req, depot);

    let mut rng = crate::handlers::account::make_rng();
    let clock = crate::handlers::account::make_clock();
    let assertion_replay = depot.dpop_verifier()?;
    let assertion_audience = url_builder
        .oauth_device_authorization_endpoint()
        .to_string();

    let user_agent: Option<String> = req.header("user-agent");

    let client = client_authorization
        .credentials
        .fetch(&mut repo)
        .await?
        .ok_or(RouteError::ClientNotFound)?;

    // Reuse the token endpoint auth method to verify the client
    let method = client
        .token_endpoint_auth_method
        .as_ref()
        .ok_or(RouteError::ClientNotAllowed(client.id))?;

    client_authorization
        .credentials
        .verify(CredentialsVerificationParams {
            http_client: &http_client,
            encrypter: &encrypter,
            method,
            client: &client,
            expected_audience: &assertion_audience,
            now: clock.now(),
            replay_store: &assertion_replay,
        })
        .await
        .map_err(|err| {
            if err.is_internal() {
                RouteError::ClientCredentialsVerification {
                    client_id: client.id,
                    source: err,
                }
            } else {
                RouteError::InvalidClientCredentials {
                    client_id: client.id,
                    source: err,
                }
            }
        })?;

    if !client.grant_types.contains(&GrantType::DeviceCode) {
        return Err(RouteError::ClientNotAllowed(client.id));
    }

    let scope = client_authorization
        .form
        .and_then(|f| f.scope)
        // TODO: Is this really how we do empty scopes?
        .unwrap_or(std::iter::empty::<ScopeToken>().collect());

    let expires_in = SignedDuration::from_micros(20 * 60 * 1000 * 1000);

    let ip_address = activity_tracker.ip();

    let device_code = Alphanumeric.sample_string(&mut rand::thread_rng(), 32);
    // 8-character user code (uppercased): the device-code grant is rate-limited
    // at the token endpoint, but the user code is also the only secret a user
    // types by hand, so we widen it from 6 to 8 alphanumerics to raise the
    // brute-force cost without harming usability.
    let user_code = Alphanumeric
        .sample_string(&mut rand::thread_rng(), 8)
        .to_uppercase();

    let device_code = repo
        .oauth_device_code_grant()
        .add(
            &mut rng,
            &clock,
            OAuthDeviceCodeGrantParams {
                client: &client,
                scope,
                device_code,
                user_code,
                expires_in,
                user_agent,
                ip_address,
            },
        )
        .await?;

    repo.save().await?;

    let response = DeviceAuthorizationResponse {
        device_code: device_code.device_code,
        user_code: device_code.user_code.clone(),
        verification_uri: url_builder.device_code_link(),
        verification_uri_complete: Some(url_builder.device_code_link_full(device_code.user_code)),
        expires_in,
        interval: Some(SignedDuration::from_micros(5 * 1000 * 1000)),
    };

    Ok(response)
}

#[cfg(test)]
mod tests {
    use coauth_oauth_types::registration::ClientRegistrationResponse;
    use coauth_oauth_types::requests::DeviceAuthorizationResponse;
    use hyper::{Request, StatusCode};

    use crate::handlers::test_utils::{RequestBuilderExt, ResponseExt, TestState, setup};

    #[tokio::test]
    async fn test_device_code_request() {
        setup();
        let Some(pool) = coauth_storage_postgres::test_utils::setup_test_pool().await else {
            return;
        };
        let state = TestState::from_pool(pool.clone()).await.unwrap();

        // Provision a client
        let request = Request::post("/oauth/registration").json(serde_json::json!({
            "client_uri": "https://example.com/",
            "token_endpoint_auth_method": "none",
            "grant_types": ["urn:ietf:parameters:oauth:grant-type:device_code"],
            "response_types": [],
        }));

        let response = state.request(request).await;
        response.assert_status(StatusCode::CREATED);

        let response: ClientRegistrationResponse = response.json();
        let client_id = response.client_id;

        // Test the happy path: the client is allowed to use the device code grant type
        let request = Request::post("/oauth/device").form(serde_json::json!({
            "client_id": client_id,
            "scope": "openid",
        }));
        let response = state.request(request).await;
        response.assert_status(StatusCode::OK);

        let response: DeviceAuthorizationResponse = response.json();
        assert_eq!(response.device_code.len(), 32);
        assert_eq!(response.user_code.len(), 8);
    }
}

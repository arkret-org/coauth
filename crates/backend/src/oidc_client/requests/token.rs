// Copyright 2026 Arkret Team
//
// SPDX-License-Identifier: Apache-2.0

//! Requests for the Token endpoint.

use arkret_canonical::Timestamp;
use coauth_oauth_types::requests::{AccessTokenRequest, AccessTokenResponse};
use http::header::ACCEPT;
use mime::APPLICATION_JSON;
use rand_core::RngCore as Rng;
use url::Url;

use super::super::error::{ResponseExt, TokenRequestError};
use super::super::types::client_credentials::ClientCredentials;
use crate::outbound_http::RequestBuilderExt;

/// Request an access token.
///
/// # Arguments
///
/// * `http_client` - The reqwest client to use for making HTTP requests.
///
/// * `client_credentials` - The credentials obtained when registering the client.
///
/// * `token_endpoint` - The URL of the issuer's Token endpoint.
///
/// * `request` - The request to make at the Token endpoint.
///
/// * `now` - The current time.
///
/// * `rng` - A random number generator.
///
/// # Errors
///
/// Returns an error if the request fails or the response is invalid.
#[tracing::instrument(skip_all, fields(token_endpoint, grant_type = request.grant_type()))]
pub async fn request_access_token(
    http_client: &reqwest::Client,
    client_credentials: ClientCredentials,
    token_endpoint: &Url,
    request: AccessTokenRequest,
    now: Timestamp,
    rng: &mut impl Rng,
) -> Result<AccessTokenResponse, TokenRequestError> {
    // Never log the full request body: it carries the single-use authorization
    // code, the PKCE `code_verifier`, and (for refresh grants) the long-lived
    // `refresh_token`. Only the grant type is safe to record.
    tracing::debug!(
        grant_type = request.grant_type(),
        "Requesting access token..."
    );

    let token_request = http_client
        .post(token_endpoint.as_str())
        .header(ACCEPT, APPLICATION_JSON.as_ref());

    let token_response = client_credentials
        .authenticated_form(token_request, &request, now, rng)?
        .send_traced()
        .await?
        .error_from_oauth_error_response()
        .await?
        .json()
        .await?;

    Ok(token_response)
}

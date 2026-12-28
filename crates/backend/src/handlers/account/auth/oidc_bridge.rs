//! OIDC authorization-code → AccountHandoff authentication core.
//!
//! This module is the Account Authority's OIDC proof validator. It used to
//! also serve the product-private `/_coauth/.../auth/oidc/{browser-bridge,
//! exchange}` bridge endpoints; those are removed (account-lifecycle §4.1,
//! service-surface.md §2.5.1). The canonical entry point is now the spec
//! operation `POST /_arkret/gate/account/authentication-handoffs`. SessionGrant
//! issuance consumes only the resulting AccountHandoff and never exchanges an
//! OIDC authorization code directly.

// `IntegrationManifest` (and the nested `IntegrationManifestDependency`
// / `IntegrationManifestSurface`) live in
// `coauth_admin_types::integration_manifest_admin` so the codmin admin SPA
// decodes them through the same typed shape. The `integration_describe`
// endpoint below returns the shared `IntegrationManifest` directly.
use arkret_identifiers::{DeviceId, Did, DidCoreId};
use arkret_models_kernel::objects::account_status::AccountStatus;
use coauth_admin_types::{
    IntegrationManifest, IntegrationManifestDependency, IntegrationManifestSurface,
};
use coauth_data::upstream_oauth::provider;
use coauth_data::{AuthorizationGrant, BoxRepository, RepositoryAccess, Session, User};
use coauth_iana::oauth::OAuthClientAuthenticationMethod;
use coauth_oauth_types::requests::AuthorizationCodeGrant as OAuthAuthorizationCodeGrant;
use salvo::prelude::*;
use ulid::Ulid;

use super::{DepotExt, RouteError, make_clock, make_rng};
use crate::handlers::oauth::token_service::{
    AuthorizationCodeExchangeError, ValidatedAuthorizationCode, end_session_on_code_reuse,
    validate_authorization_code,
};
use crate::oidc_client::requests::discovery;
use crate::outbound_http;
use crate::salvo_utils::endpoint;

/// Typed input for the AccountHandoff OIDC authorization-code exchange. The
/// `token_endpoint` / `userinfo_endpoint` are NOT supplied by the client;
/// the Account Authority derives them from the issuer's OIDC discovery
/// document.
pub(crate) struct OidcCodeExchangeInput {
    /// `proof.authorization_code`.
    pub authorization_code: String,
    /// `proof.code_verifier` (PKCE S256).
    pub code_verifier: String,
    /// `proof.redirect_uri`.
    pub redirect_uri: String,
    /// `proof.issuer`.
    pub issuer: String,
    /// `proof.client_id`.
    pub client_id: String,
    /// `proof.state` — bound to the authorization request.
    pub state: String,
    /// `proof.nonce` — bound to the authorization request and id_token.
    pub nonce: String,
    /// `proof.audience` — the requested station audience.
    pub requested_audience: Option<String>,
}

/// Successful OIDC authentication used to create a short-lived account
/// handoff. No principal binding or device-bound session grant exists yet.
pub(crate) struct OidcHandoffExchangeSuccess {
    pub user: User,
    pub browser_session_id: Option<Ulid>,
    pub audience: String,
}

/// Typed failure of the OIDC exchange, carrying the registry error code the
/// HTTP layer surfaces as the envelope `code`. Binding failures (state,
/// nonce, redirect_uri, principal, device, audience) map to `proof_invalid`.
pub(crate) struct OidcExchangeError {
    pub code: &'static str,
    pub message: String,
}

impl OidcExchangeError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    fn proof_invalid(message: impl Into<String>) -> Self {
        Self::new(arkret_wire::ReasonCode::PROOF_INVALID, message)
    }
}

fn validate_returned_nonce(grant_nonce: Option<&str>, expected_nonce: &str) -> Result<(), String> {
    let returned_nonce = grant_nonce.unwrap_or_default();
    // Constant-time compare (COA-SEC-04): the nonce binds the proof to the
    // authorization grant; compare without leaking a matching-prefix timing
    // side channel.
    if crate::util::constant_time_token_eq(returned_nonce, expected_nonce) {
        return Ok(());
    }
    // The recorded nonce is an internal binding value; keep it out of the
    // client-facing envelope and only surface the detail at debug level.
    tracing::debug!(
        target: "coauth.oidc_exchange",
        expected_nonce = %expected_nonce,
        grant_nonce = %if returned_nonce.is_empty() { "missing" } else { returned_nonce },
        "authorization_code nonce mismatch",
    );
    Err(
        "authorization_code nonce mismatch: the proof nonce does not match the authorization_code"
            .to_owned(),
    )
}

fn coland_account_register_endpoint(principal_endpoint: &str) -> Result<url::Url, String> {
    let base = url::Url::parse(principal_endpoint)
        .map_err(|error| format!("invalid Station endpoint: {error}"))?;
    base.join(arkret_deployment_contracts::ACCOUNT_PROJECTION_PATH)
        .map_err(|error| format!("invalid principal account register endpoint: {error}"))
}

fn coland_account_register_body(
    primary_localpart: &str,
    principal: &VerifiedPrincipalIdentity,
    display_name: Option<&str>,
    device_id: Option<&str>,
) -> Result<arkret_deployment_contracts::AccountProjectionRequestBody, String> {
    Ok(arkret_deployment_contracts::AccountProjectionRequestBody {
        principal_id: principal.principal_id.clone(),
        did: principal.did.clone(),
        primary_localpart: primary_localpart.to_owned(),
        display_name: display_name.map(ToOwned::to_owned),
        device_id: device_id
            .map(|value| {
                DeviceId::new(value.to_owned())
                    .map_err(|error| format!("device_id is invalid for account register: {error}"))
            })
            .transpose()?,
    })
}

async fn send_coland_account_register(
    http_client: &reqwest::Client,
    endpoint: &url::Url,
    bearer: &str,
    body: &arkret_deployment_contracts::AccountProjectionRequestBody,
) -> Result<(reqwest::StatusCode, String), String> {
    let body_bytes = arkret_canonical::canonical_json_bytes(body)
        .map_err(|error| format!("canonicalize principal account register request: {error}"))?;
    let response =
        outbound_http::send_with_policy(outbound_http::coland_policy("account_register"), || {
            http_client
                .post(endpoint.clone())
                .bearer_auth(bearer)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body_bytes.clone())
        })
        .await
        .map_err(|error| format!("principal account register request failed: {error}"))?;
    let status = response.status();
    if status.is_success() {
        return Ok((status, String::new()));
    }
    let body = response.text().await.unwrap_or_default();
    Ok((status, body))
}

fn coland_account_register_failure(status: reqwest::StatusCode, body: &str) -> String {
    format!(
        "principal account register returned {status}: {}",
        body.chars().take(256).collect::<String>()
    )
}

#[derive(Clone, Debug)]
pub(crate) struct VerifiedPrincipalIdentity {
    pub principal_id: DidCoreId,
    pub did: Did,
}

pub(crate) async fn ensure_coland_account_registered(
    http_client: &reqwest::Client,
    principal_endpoint: Option<&str>,
    principal: &VerifiedPrincipalIdentity,
    channel_credential: Option<&str>,
    display_name: Option<&str>,
    device_id: Option<&str>,
    primary_localpart: &str,
) -> Result<(), String> {
    let Some(principal_endpoint) = principal_endpoint else {
        return Ok(());
    };
    let primary_localpart = primary_localpart.trim();
    if primary_localpart.is_empty() {
        return Err("principal account primary localpart is required".to_owned());
    }
    let bearer = channel_credential
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            "canonical principal account registration requires internal_authority_shared_secret"
                .to_owned()
        })?;
    let endpoint = coland_account_register_endpoint(principal_endpoint)?;
    let request_body =
        coland_account_register_body(primary_localpart, principal, display_name, device_id)?;
    let (status, response_body) =
        send_coland_account_register(http_client, &endpoint, bearer, &request_body).await?;
    if !status.is_success() {
        return Err(coland_account_register_failure(status, &response_body));
    }
    Ok(())
}

/// Successful in-process local-issuer authentication for account-handoff
/// creation. Carries the authoritative rows the caller needs to finish the
/// handoff in its own transaction: the user, the bound sessions, and the
/// still-unconsumed authorization grant (row-locked `FOR UPDATE`).
pub(crate) struct LocalHandoffAuthentication {
    pub user: User,
    pub browser_session_id: Ulid,
    pub oauth_session: Session,
    pub authorization_grant: AuthorizationGrant,
    pub audience: String,
}

/// Authenticate a local-issuer OIDC authorization-code proof for account
/// handoff creation without any issuer self-call.
///
/// This replaces the old discovery/token/introspection/userinfo HTTP loop for
/// the `LocalCoauth` handoff path. It performs the same binding checks the
/// bridge always applied locally (PKCE, state, nonce, exact redirect URI,
/// client id, public-client authentication method), delegates the grant
/// stage/session/client/PKCE validation to the shared
/// [`validate_authorization_code`] core (which row-locks the grant
/// `FOR UPDATE`), and keeps the safety gates the skipped HTTP handlers used
/// to enforce: an active OAuth session, an active account, and the `openid`
/// scope.
///
/// The grant is NOT consumed here: the caller consumes it with `exchange` in
/// its own transaction so code consumption and the handoff outcome commit
/// atomically. The repository is never saved or cancelled by this function,
/// and no outbound HTTP is performed.
pub(crate) async fn authenticate_local_handoff_code(
    depot: &Depot,
    repo: &mut BoxRepository,
    clock: &impl coauth_data::Clock,
    input: &OidcCodeExchangeInput,
) -> Result<LocalHandoffAuthentication, OidcExchangeError> {
    let url_builder = depot.url_builder().map_err(exchange_internal_error)?;
    let arkret_config = depot.arkret_config().map_err(exchange_internal_error)?;
    let upstream_oidc = depot
        .upstream_oidc_service()
        .map_err(exchange_internal_error)?;

    // This helper only serves the local issuer; the caller routes federated
    // issuers to `exchange_oidc_code_for_account_handoff`.
    let (redirect_uri, issuer) = validate_oidc_code_exchange_input(input)?;
    if issuer != url_builder.oidc_issuer() {
        return Err(OidcExchangeError::new(
            "internal_error",
            "local handoff authentication called for a non-local issuer",
        ));
    }

    let authz_grant = repo
        .oauth_authorization_grant()
        .find_by_code(input.authorization_code.trim())
        .await
        .map_err(exchange_internal_error)?
        .ok_or_else(|| {
            OidcExchangeError::new(
                "invalid_authorization_code",
                "authorization_code was not issued by this coauth OAuth authorization server",
            )
        })?;
    let authz_code = authz_grant.code.as_ref().ok_or_else(|| {
        OidcExchangeError::new(
            "invalid_authorization_code",
            "authorization_code grant does not contain an authorization_code payload",
        )
    })?;
    let pkce = authz_code.pkce.as_ref().ok_or_else(|| {
        OidcExchangeError::proof_invalid(
            "authorization_code was not issued with PKCE; OIDC exchange requires S256 PKCE",
        )
    })?;
    pkce.verify(input.code_verifier.trim()).map_err(|error| {
        OidcExchangeError::proof_invalid(format!(
            "PKCE verifier did not match authorization_code challenge: {error}"
        ))
    })?;

    // State binding: the proof's `state` MUST equal the state coauth recorded
    // on the authorization grant when the authorize request was issued.
    // Constant-time compare (COA-SEC-04): avoid a matching-prefix timing side
    // channel on the recorded grant state.
    if let Some(expected_state) = authz_grant.state.as_deref()
        && !crate::util::constant_time_token_eq(input.state.trim(), expected_state)
    {
        // The expected state is an internal value bound to the grant; never
        // reflect it (or the supplied state) in the client-facing envelope.
        tracing::debug!(
            target: "coauth.oidc_exchange",
            expected_state = %expected_state,
            supplied_state = %input.state.trim(),
            "callback state mismatch",
        );
        return Err(OidcExchangeError::proof_invalid(
            "callback state mismatch: the proof state does not match the authorization_code",
        ));
    }
    // Nonce binding (id_token nonce equivalent for the local issuer).
    validate_returned_nonce(authz_grant.nonce.as_deref(), input.nonce.trim())
        .map_err(OidcExchangeError::proof_invalid)?;

    if authz_grant.redirect_uri != redirect_uri {
        return Err(OidcExchangeError::proof_invalid(format!(
            "authorization_code was issued for redirect_uri={} rather than {}",
            authz_grant.redirect_uri, redirect_uri
        )));
    }

    let oauth_client = repo
        .oauth_client()
        .lookup(authz_grant.client_id)
        .await
        .map_err(exchange_internal_error)?
        .ok_or_else(|| {
            OidcExchangeError::new(
                "invalid_authorization_code",
                format!(
                    "authorization_code references missing oauth_client={}",
                    authz_grant.client_id
                ),
            )
        })?;
    if oauth_client
        .resolve_redirect_uri(&Some(redirect_uri.clone()))
        .is_err()
    {
        return Err(OidcExchangeError::proof_invalid(format!(
            "authorization_code client={} no longer allows redirect_uri={}",
            oauth_client.client_id, redirect_uri
        )));
    }
    if oauth_client.client_id != input.client_id.trim() {
        return Err(OidcExchangeError::new(
            "invalid_client",
            format!(
                "authorization_code was issued for client_id={} rather than {}",
                oauth_client.client_id,
                input.client_id.trim()
            ),
        ));
    }
    if oauth_client.token_endpoint_auth_method.as_ref()
        != Some(&OAuthClientAuthenticationMethod::None)
    {
        return Err(OidcExchangeError::new(
            "invalid_client",
            format!(
                "authorization_code client_id={} requires token_endpoint_auth_method={}; the OIDC bridge only supports public clients with token_endpoint_auth_method=none",
                oauth_client.client_id,
                oauth_client
                    .token_endpoint_auth_method
                    .as_ref()
                    .map_or_else(|| "missing".to_owned(), ToString::to_string)
            ),
        ));
    }

    // --- shared grant/session validation core (locks the grant row) -------
    let oauth_code_grant = OAuthAuthorizationCodeGrant {
        code: input.authorization_code.trim().to_owned(),
        redirect_uri: Some(redirect_uri),
        code_verifier: Some(input.code_verifier.trim().to_owned()),
    };
    let validated = match validate_authorization_code(repo, clock, &oauth_code_grant, &oauth_client)
        .await
    {
        Ok(validated) => validated,
        Err(AuthorizationCodeExchangeError::AlreadyExchanged {
            session_id,
            beyond_reuse_window,
            ..
        }) => {
            // Preserve the token endpoint's replay defence: a code replayed
            // beyond the reuse window ends the potentially compromised
            // session. This transaction holds the grant row lock and must
            // stay rollback-clean, so the session termination commits through
            // a separate repository (it only touches the session row, so the
            // lock order cannot cycle).
            if beyond_reuse_window {
                let kill_repo = depot.repo().await.map_err(exchange_internal_error)?;
                end_session_on_code_reuse(kill_repo, clock, session_id)
                    .await
                    .map_err(|error| {
                        OidcExchangeError::new(
                            "internal_error",
                            format!(
                                "failed to end the session bound to a replayed authorization_code: {error}"
                            ),
                        )
                    })?;
            }
            return Err(OidcExchangeError::new(
                "invalid_authorization_code",
                "authorization_code was already exchanged",
            ));
        }
        Err(error) => return Err(map_local_authorization_code_error(error)),
    };
    let ValidatedAuthorizationCode {
        authorization_grant,
        session: oauth_session,
        browser_session,
    } = validated;

    // --- gates previously enforced by the self-introspection / userinfo ---
    // The skipped HTTP handlers rejected an inactive OAuth session, an
    // inactive account, and a session without the `openid` scope; apply the
    // same gates directly to the authoritative rows.
    if !oauth_session.is_valid() {
        return Err(OidcExchangeError::new(
            "invalid_authorization_code",
            "authorization_code is bound to an inactive OAuth session",
        ));
    }
    let user = browser_session.user.clone();
    if !crate::services::account_handoff::recovery_candidate_status_allowed(
        user.status,
        arkret_config.allow_recovery_reactivation,
        arkret_config.allow_restricted_recovery_candidates,
    ) {
        return Err(OidcExchangeError::new(
            if user.status == AccountStatus::Deactivated {
                "account_deactivated"
            } else {
                "invalid_authorization_code"
            },
            "authorization_code is bound to an account disallowed by the handoff policy",
        ));
    }
    if !oauth_session
        .scope
        .contains(&coauth_oauth_types::scope::OPENID)
    {
        return Err(OidcExchangeError::new(
            "invalid_authorization_code",
            "authorization_code OAuth session does not carry the openid scope",
        ));
    }

    // Purely local, fail-closed audience resolution: no network refresh may
    // happen while the caller's transaction is open.
    let grant_target = upstream_oidc
        .session_grant_target_for_configured_audience(
            &url_builder,
            &arkret_config,
            crate::services::station_trust::shared(),
            input.requested_audience.as_deref(),
        )
        .map_err(|message| OidcExchangeError::new("invalid_audience", message))?;

    Ok(LocalHandoffAuthentication {
        user,
        browser_session_id: browser_session.id,
        oauth_session,
        authorization_grant,
        audience: grant_target.audience,
    })
}

/// Map the shared authorization-code validation failures onto the exchange
/// error codes the removed self-call path produced from the token endpoint's
/// HTTP responses, so the client-visible envelope stays unchanged. The
/// mapping is exhaustive over the typed error instead of matching on the
/// token endpoint's error description strings.
fn map_local_authorization_code_error(error: AuthorizationCodeExchangeError) -> OidcExchangeError {
    match error {
        AuthorizationCodeExchangeError::UnauthorizedClient(_)
        | AuthorizationCodeExchangeError::UnexpectedClient { .. } => OidcExchangeError::new(
            "invalid_client",
            format!("local authorization_code validation rejected the client: {error}"),
        ),
        AuthorizationCodeExchangeError::GrantNotFound
        | AuthorizationCodeExchangeError::InvalidGrant(_)
        | AuthorizationCodeExchangeError::AlreadyExchanged { .. } => OidcExchangeError::new(
            "invalid_authorization_code",
            format!("local authorization_code validation rejected the grant: {error}"),
        ),
        AuthorizationCodeExchangeError::PkceVerification(_) => OidcExchangeError::proof_invalid(
            format!("PKCE verifier did not match authorization_code challenge: {error}"),
        ),
        AuthorizationCodeExchangeError::BadRequest => OidcExchangeError::new(
            "invalid_request",
            "local authorization_code validation rejected the request: missing or mismatched PKCE parameters",
        ),
        AuthorizationCodeExchangeError::NoSuchBrowserSession(_)
        | AuthorizationCodeExchangeError::NoSuchOAuthSession(_)
        | AuthorizationCodeExchangeError::Repository(_)
        | AuthorizationCodeExchangeError::Internal(_) => OidcExchangeError::new(
            "internal_error",
            format!("local authorization_code validation failed: {error}"),
        ),
    }
}

/// Wrap a depot-resolution or repository failure as the exchange's
/// `internal_error`.
///
/// Every dependency this endpoint pulls out of the depot is placed there by
/// `server::routers` at boot, so a miss is a wiring bug rather than anything
/// the caller can influence.
fn exchange_internal_error(error: impl std::fmt::Display) -> OidcExchangeError {
    OidcExchangeError::new("internal_error", error.to_string())
}

/// Validate the shared PKCE proof fields and parse both absolute URIs.
fn validate_oidc_code_exchange_input(
    input: &OidcCodeExchangeInput,
) -> Result<(url::Url, url::Url), OidcExchangeError> {
    if input.code_verifier.trim().is_empty() {
        return Err(OidcExchangeError::proof_invalid(
            "code_verifier is required and the authorization_code must have been issued with PKCE",
        ));
    }
    if input.authorization_code.trim().is_empty()
        || input.redirect_uri.trim().is_empty()
        || input.issuer.trim().is_empty()
        || input.client_id.trim().is_empty()
        || input.state.trim().is_empty()
        || input.nonce.trim().is_empty()
    {
        return Err(OidcExchangeError::proof_invalid(
            "authorization_code, redirect_uri, issuer, client_id, state, and nonce are required for oidc_code_exchange",
        ));
    }
    let redirect_uri = url::Url::parse(input.redirect_uri.trim()).map_err(|_| {
        OidcExchangeError::proof_invalid("redirect_uri must be a valid absolute URI")
    })?;
    let issuer = url::Url::parse(input.issuer.trim())
        .map_err(|_| OidcExchangeError::proof_invalid("issuer must be a valid absolute URI"))?;
    Ok((redirect_uri, issuer))
}

/// Authenticate a federated issuer using a pre-linked upstream subject.
pub(crate) async fn exchange_oidc_code_for_account_handoff(
    req: &mut Request,
    depot: &Depot,
    input: OidcCodeExchangeInput,
) -> Result<OidcHandoffExchangeSuccess, OidcExchangeError> {
    let (redirect_uri, issuer) = validate_oidc_code_exchange_input(&input)?;

    let mut rng = make_rng();
    let clock = make_clock();
    let url_builder = depot.url_builder().map_err(exchange_internal_error)?;
    let arkret_config = depot.arkret_config().map_err(exchange_internal_error)?;
    let keyring = depot.keyring().map_err(exchange_internal_error)?;
    let encrypter = depot.encrypter().map_err(exchange_internal_error)?;
    let upstream_oidc = depot
        .upstream_oidc_service()
        .map_err(exchange_internal_error)?;
    let http_client = depot
        .get::<reqwest::Client>("http_client")
        .cloned()
        .map_err(|_| exchange_internal_error("http_client not found in depot"))?;
    let mut repo = depot.repo().await.map_err(exchange_internal_error)?;

    let enabled_upstream_providers = repo
        .upstream_oauth_provider()
        .all_enabled()
        .await
        .map_err(exchange_internal_error)?;
    let provider = upstream_oidc
        .federated_provider_for_issuer(
            &url_builder,
            &enabled_upstream_providers,
            &issuer,
            input.client_id.trim(),
        )
        .map_err(OidcExchangeError::proof_invalid)?;

    // Resolve the issuer's live discovery document and derive the
    // token / userinfo endpoints from it (the client never supplies them).
    let discovery_result = match provider.discovery_mode {
        provider::DiscoveryMode::Oidc => discovery::discover(&http_client, issuer.as_str()).await,
        provider::DiscoveryMode::Insecure => {
            tracing::warn!(
                target: "coauth.oidc_exchange",
                %issuer,
                provider = %provider.human_name.as_deref().unwrap_or(provider.client_id.as_str()),
                "OIDC discovery is running in insecure mode for a federated upstream provider; \
                 this bypasses validation and must only be used in development environments",
            );
            discovery::insecure_discover(&http_client, issuer.as_str()).await
        }
        provider::DiscoveryMode::Disabled => {
            return Err(OidcExchangeError::new(
                "invalid_discovery_binding",
                "federated OIDC exchange requires discovery-enabled upstream provider metadata",
            ));
        }
    };
    let discovered_metadata = discovery_result.map_err(|error| {
        OidcExchangeError::new(
            "invalid_discovery_binding",
            format!(
                "OIDC exchange could not fetch live discovery metadata for issuer={issuer}: {error}"
            ),
        )
    })?;

    let (token_endpoint, userinfo_endpoint) = (
        provider
            .token_endpoint_override
            .clone()
            .unwrap_or_else(|| discovered_metadata.token_endpoint().clone()),
        provider
            .userinfo_endpoint_override
            .clone()
            .unwrap_or_else(|| discovered_metadata.userinfo_endpoint().clone()),
    );
    if let Err(message) = upstream_oidc.validate_exchange_endpoints(
        &provider,
        &discovered_metadata,
        &token_endpoint,
        &userinfo_endpoint,
    ) {
        return Err(OidcExchangeError::new("invalid_discovery_binding", message));
    }

    let jwks_uri = provider
        .jwks_uri_override
        .clone()
        .unwrap_or_else(|| discovered_metadata.jwks_uri().clone());
    let upstream_subject = upstream_oidc
        .exchange_federated_authorization_code(
            &http_client,
            &keyring,
            &encrypter,
            &provider,
            &issuer,
            &token_endpoint,
            &userinfo_endpoint,
            &jwks_uri,
            input.authorization_code.trim(),
            redirect_uri,
            input.code_verifier.trim(),
            // Bind the client-supplied nonce to the upstream id_token. The
            // `state` parameter is intentionally NOT validated here: in the
            // federated flow the client (and, where applicable, the upstream
            // provider) owns the authorization-request <-> callback `state`
            // round-trip, so coauth never recorded an expected state to
            // compare against. coauth's binding obligation is the nonce.
            Some(input.nonce.trim()),
            clock.now(),
            &mut rng,
        )
        .await
        .map_err(|error| {
            OidcExchangeError::new(
                "invalid_authorization_code",
                format!("federated upstream OIDC exchange failed: {error}"),
            )
        })?;

    let upstream_link = repo
        .upstream_oauth_link()
        .find_by_subject(&provider, upstream_subject.as_str())
        .await
        .map_err(exchange_internal_error)?
        .ok_or_else(|| {
            // Do not reflect the upstream subject identifier in the
            // client-facing envelope; it is an internal value.
            tracing::debug!(
                target: "coauth.oidc_exchange",
                upstream_subject = %upstream_subject,
                provider = %provider.human_name.as_deref().unwrap_or(provider.client_id.as_str()),
                "federated upstream subject is not linked to a local account",
            );
            OidcExchangeError::new(
                "upstream_link_required",
                "federated upstream subject is not linked to a local account",
            )
        })?;
    let user_id = upstream_link.user_id.ok_or_else(|| {
            tracing::debug!(
                target: "coauth.oidc_exchange",
                upstream_subject = %upstream_subject,
                "federated upstream link is unassociated with a local account",
            );
            OidcExchangeError::new(
                "upstream_link_required",
                "federated upstream subject has an unassociated upstream link; complete account linking before issuing a grant",
            )
        })?;
    let user = repo
        .user()
        .lookup(user_id)
        .await
        .map_err(exchange_internal_error)?
        .ok_or_else(|| {
            OidcExchangeError::new(
                "internal_error",
                format!(
                    "federated upstream link={} points to missing user={user_id}",
                    upstream_link.id
                ),
            )
        })?;
    if !crate::services::account_handoff::recovery_candidate_status_allowed(
        user.status,
        arkret_config.allow_recovery_reactivation,
        arkret_config.allow_restricted_recovery_candidates,
    ) {
        let code = match user.status {
            arkret_models_kernel::objects::account_status::AccountStatus::Locked => {
                "account_locked"
            }
            arkret_models_kernel::objects::account_status::AccountStatus::Suspended => {
                "account_suspended"
            }
            arkret_models_kernel::objects::account_status::AccountStatus::Deactivated => {
                "account_deactivated"
            }
            arkret_models_kernel::objects::account_status::AccountStatus::ErasurePending => {
                "account_erased"
            }
            arkret_models_kernel::objects::account_status::AccountStatus::SoftLoggedOut => {
                "account_unavailable"
            }
            arkret_models_kernel::objects::account_status::AccountStatus::Active => {
                unreachable!("active accounts are valid")
            }
        };
        return Err(OidcExchangeError::new(
            code,
            format!(
                "linked local account username={} has status {}",
                user.localpart,
                user.status.as_str(),
            ),
        ));
    }

    let user_agent = req
        .headers()
        .get(http::header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let browser_session = repo
        .browser_session()
        .add(&mut rng, &*clock, &user, user_agent)
        .await
        .map_err(exchange_internal_error)?;
    let grant_target = upstream_oidc
        .session_grant_target_for_requested_audience(
            &url_builder,
            &arkret_config,
            crate::services::station_trust::shared(),
            input.requested_audience.as_deref(),
        )
        .map_err(|message| OidcExchangeError::new("invalid_audience", message))?;
    let success = OidcHandoffExchangeSuccess {
        user,
        browser_session_id: Some(browser_session.id),
        audience: grant_target.audience,
    };
    repo.save().await.map_err(exchange_internal_error)?;
    Ok(success)
}

#[endpoint]
pub async fn integration_describe() -> Result<Json<IntegrationManifest>, RouteError> {
    Ok(Json(IntegrationManifest {
        contract: "arkret.rest.integration_manifest.v1".to_owned(),
        service: "coauth".to_owned(),
        service_kind: "account_authority".to_owned(),
        api_base_path: "/_coauth".to_owned(),
        describe_path: "/_coauth/account/integration/describe".to_owned(),
        dependencies: vec![
            IntegrationManifestDependency {
                service: "coland".to_owned(),
                purpose: "station_session_exchange".to_owned(),
                required_contract: "arkret.rest.principal_bridge.v1".to_owned(),
                discovery_path: "/_arkret/describe".to_owned(),
                mode: "remote_service_contract".to_owned(),
            },
            IntegrationManifestDependency {
                service: "public_did_resolver".to_owned(),
                purpose: "principal_id_resolution".to_owned(),
                required_contract: "did_method_resolution".to_owned(),
                discovery_path: "native DID resolution".to_owned(),
                mode: "remote_public_resolver".to_owned(),
            },
        ],
        surfaces: vec![
            IntegrationManifestSurface {
                name: "session_grants".to_owned(),
                method: "POST".to_owned(),
                path: "/_arkret/gate/account/session-grants".to_owned(),
                contract:
                    arkret_wire::ServiceOperationId::GATE_ACCOUNT_SESSION_GRANT_COMMAND_ISSUE_V1
                        .to_owned(),
            },
            IntegrationManifestSurface {
                name: "passkey_auth".to_owned(),
                method: "POST".to_owned(),
                path: "/_coauth/account/auth/passkey/{register,auth}/{start,finish}".to_owned(),
                contract: "arkret.rest.passkey_auth.v1".to_owned(),
            },
            IntegrationManifestSurface {
                name: "admin_bridge".to_owned(),
                method: "GET".to_owned(),
                path: "/_coauth/admin/bridge/describe".to_owned(),
                contract: "arkret.rest.coauth_admin_bridge.v1".to_owned(),
            },
            IntegrationManifestSurface {
                name: "account_claims".to_owned(),
                method: "GET".to_owned(),
                path: "/_coauth/admin/accounts/{account_id}/claims".to_owned(),
                contract: "arkret.rest.coauth_account_claims.v1".to_owned(),
            },
        ],
    }))
}

#[cfg(test)]
mod tests;

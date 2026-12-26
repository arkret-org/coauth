// Copyright 2026 Taidge Ltd.
//
// SPDX-License-Identifier: AGPL-3.0-only

//! Typed client helpers for the Arkret `/_arkret/peer/*` protocol surface.

use std::time::Duration;

use arkret_canonical::canonical_json_bytes;
use arkret_models_collaboration::agent_operations::{AgentGetResponseBody, AgentIssuerView};
use arkret_models_crypto::http_bodies::KeyPackagesClaimServiceBinding;
use arkret_models_identity::{
    DidOperationSubmitRequestBody, DidOperationSubmitResponseBody, IdentityResolveRequestBody,
};
use arkret_models_kernel::account_lifecycle::{
    AccountStatusPublicationRequestBody, AccountStatusPublicationResponseBody,
};
use arkret_signatures::http_signature::{
    ContentDigest, ContentDigestAlgorithm, HttpSignatureScenario, SignedRequestParts,
    sign_http_message_for_scenario,
};
use arkret_wire::{
    Did, HEADER_DESTINATION_TRUST_DOMAIN, HEADER_SOURCE_TRUST_DOMAIN, ServiceOperationId,
};
use coauth_keyring::Keyring;
use serde::Serialize;
use thiserror::Error;
use url::Url;

use crate::outbound_http;

const SIGNATURE_LABEL: &str = "sig1";
/// The fragment the owning Station authorizes this Account Authority under.
/// Every proof coauth issues as the Station names `{station_did}#<this>`;
/// the SDK owns the spelling so Station and Authority cannot drift.
pub(crate) const ACCOUNT_AUTHORITY_VERIFICATION_METHOD_FRAGMENT: &str =
    arkret_models_identity::service_identity::ACCOUNT_AUTHORITY_ASSERTION_METHOD_FRAGMENT;
const SOURCE_SERVICE_ID_HEADER: &str = "Source-Service-ID";
const DESTINATION_SERVICE_ID_HEADER: &str = "Destination-Service-ID";

/// Match and sign the full registered endpoint, including any base path.
pub(super) fn identity_resolve_url(base: &Url) -> Result<Url, PeerProtocolClientError> {
    arkret_models_identity::service_identity::CanonicalServiceUrl::canonicalize(base.as_str())
        .map_err(|error| PeerProtocolClientError::InvalidUrl(error.to_string()))?
        .as_url()
        .join("_arkret/root/identity/resolve")
        .map_err(|error| PeerProtocolClientError::InvalidUrl(error.to_string()))
}

#[derive(Debug, Error)]
pub enum PeerProtocolClientError {
    #[error("invalid peer protocol URL: {0}")]
    InvalidUrl(String),
    #[error("canonical JSON encoding failed: {0}")]
    Canonical(String),
    #[error("service signing key unavailable")]
    NoSigningKey,
    #[error("service signing failed")]
    Sign,
    #[error("HTTP send failed: {0}")]
    Http(String),
    #[error(
        "peer protocol server returned status {status}{problem_suffix}",
        problem_suffix = problem
            .as_ref()
            .map_or_default(|problem| format!(": {}: {}", problem.code(), problem.detail))
    )]
    Status {
        status: u16,
        // Boxed: `Problem` is by far the widest thing this enum carries, and
        // every peer call returns `Result<_, PeerProtocolClientError>`, so an
        // inline copy makes the whole federation path move it on the happy
        // path too.
        problem: Option<Box<arkret_wire::Problem>>,
    },
    #[error("peer protocol response body invalid: {0}")]
    Response(String),
    /// The implementation-private Station-TCB channel is not completely
    /// configured. Never a reason to guess the peer or call anonymously.
    #[error("deployment-internal authenticated channel is not configured: {0}")]
    InternalChannelNotConfigured(String),
}

impl From<reqwest::Error> for PeerProtocolClientError {
    fn from(error: reqwest::Error) -> Self {
        Self::Http(error.to_string())
    }
}

pub struct PeerProtocolClient<'a> {
    base_url: &'a Url,
    http_client: &'a reqwest::Client,
    keyring: &'a Keyring,
    source_did: Did,
    identity: KeyPackagesClaimServiceBinding,
    source_trust_domain: arkret_identifiers::TrustDomainId,
    destination_trust_domain: arkret_identifiers::TrustDomainId,
}

impl<'a> PeerProtocolClient<'a> {
    pub fn new(
        target: &'a coauth_config::StationConfig,
        http_client: &'a reqwest::Client,
        keyring: &'a Keyring,
        source_did: Did,
        identity: KeyPackagesClaimServiceBinding,
        source_trust_domain: arkret_identifiers::TrustDomainId,
    ) -> Result<Self, PeerProtocolClientError> {
        let base_url = &target.endpoint;
        let destination_trust_domain = arkret_identifiers::TrustDomainId::new(
            target.trust_domain.clone().ok_or_else(|| {
                PeerProtocolClientError::InvalidUrl(format!(
                    "Station {} trust_domain is not configured",
                    target.name
                ))
            })?,
        )
        .map_err(|error| PeerProtocolClientError::InvalidUrl(error.to_string()))?;
        let projected = arkret_identifiers::project_did_to_core_id(&source_did)
            .map_err(|error| PeerProtocolClientError::InvalidUrl(error.to_string()))?;
        if projected.as_str() != identity.source_id.as_str() {
            return Err(PeerProtocolClientError::InvalidUrl(
                "source service did does not project to Source-Service-ID".to_owned(),
            ));
        }
        Ok(Self {
            base_url,
            http_client,
            keyring,
            source_did,
            identity,
            source_trust_domain,
            destination_trust_domain,
        })
    }

    /// Build the signed service client for this Account Authority's one
    /// explicitly configured owning Station.
    ///
    /// Resolve the signing authority and original Station independently.
    /// Only a verified endpoint pin supplies the destination service ID.
    pub fn new_for_owning_station(
        arkret_config: &'a coauth_config::ArkretConfig,
        http_client: &'a reqwest::Client,
        keyring: &'a Keyring,
    ) -> Result<Self, PeerProtocolClientError> {
        let target = arkret_config.owning_station().ok_or_else(|| {
            PeerProtocolClientError::InvalidUrl(
                "owning Station peer is not explicitly selected".to_owned(),
            )
        })?;
        Self::new_for_verified_station(arkret_config, target, http_client, keyring)
    }

    pub(super) fn new_for_verified_station(
        arkret_config: &'a coauth_config::ArkretConfig,
        target: &'a coauth_config::StationConfig,
        http_client: &'a reqwest::Client,
        keyring: &'a Keyring,
    ) -> Result<Self, PeerProtocolClientError> {
        let delegated = arkret_config
            .runtime_owning_station_identity
            .get()
            .ok_or_else(|| {
                PeerProtocolClientError::InvalidUrl(
                    "owning Station identity is not verified".to_owned(),
                )
            })?;
        let destination_id = crate::services::station_trust::effective_audience_shared(target)
            .ok_or_else(|| {
                PeerProtocolClientError::InvalidUrl(
                    "destination Station endpoint pin is missing or stale".into(),
                )
            })?;
        let source_trust_domain = arkret_identifiers::TrustDomainId::new(
            arkret_config
                .trust_domain
                .as_deref()
                .ok_or_else(|| {
                    PeerProtocolClientError::InvalidUrl(
                        "Account Authority trust_domain is not configured".to_owned(),
                    )
                })?
                .to_owned(),
        )
        .map_err(|error| PeerProtocolClientError::InvalidUrl(error.to_string()))?;
        Self::new(
            target,
            http_client,
            keyring,
            delegated.did,
            KeyPackagesClaimServiceBinding {
                source_id: delegated.station_id,
                destination_id,
            },
            source_trust_domain,
        )
    }

    /// The resolver owns its DNS-pinned client and bounded response reader.
    pub(super) fn identity_resolve_request(
        &self,
        request: &IdentityResolveRequestBody,
    ) -> Result<reqwest::RequestBuilder, PeerProtocolClientError> {
        let bytes = canonical_json_bytes(request)
            .map_err(|error| PeerProtocolClientError::Canonical(error.to_string()))?;
        self.signed_request_builder(
            &identity_resolve_url(self.base_url)?,
            ServiceOperationId::ROOT_IDENTITY_READ_RESOLVE_V1,
            Some(&bytes),
            None,
        )
    }

    /// Forward the original client-signed operation under the owning
    /// Station's delegated Account Authority HTTP signature.
    pub async fn submit_did_operation(
        &self,
        request: &DidOperationSubmitRequestBody,
    ) -> Result<DidOperationSubmitResponseBody, PeerProtocolClientError> {
        self.post_json(
            "identity_submit_did_operation",
            self.join_absolute("/_arkret/root/identity/did-operations")?,
            ServiceOperationId::ROOT_IDENTITY_DID_OPERATION_COMMAND_SUBMIT_V1,
            request,
            None,
        )
        .await
    }

    /// Deliver one exact account-status publication through its dedicated
    /// peer operation. The idempotency key is a signed header and never part
    /// of the canonical body.
    pub async fn post_account_status_publication(
        &self,
        request: &AccountStatusPublicationRequestBody,
        idempotency_key: &str,
    ) -> Result<AccountStatusPublicationResponseBody, PeerProtocolClientError> {
        let url = self.join_absolute("/_arkret/peer/account-status")?;
        self.post_json(
            "peer_account_status_submit",
            url,
            ServiceOperationId::PEER_ACCOUNT_STATUS_COMMAND_SUBMIT_V1,
            request,
            Some(idempotency_key),
        )
        .await
    }

    /// Read the owning Station's exact Agent projection using the ordinary
    /// RFC 9421 service contract. This is not one of the four deployment
    /// bearer operations in §2.2.3.
    pub async fn get_agent_projection(
        &self,
        agent_id: &arkret_identifiers::DidCoreId,
        authorization: &arkret_identifiers::EventId,
    ) -> Result<AgentIssuerView, PeerProtocolClientError> {
        let mut url = self.join_absolute("/_arkret/self/agents")?;
        url.path_segments_mut()
            .map_err(|_| {
                PeerProtocolClientError::InvalidUrl(
                    "owning Station endpoint cannot carry path segments".to_owned(),
                )
            })?
            .push(agent_id.as_str());
        url.query_pairs_mut()
            .append_pair("authorization_event_id", authorization.as_str());
        let body: AgentGetResponseBody = self
            .get_json(
                "self_agent_resource_get",
                url,
                ServiceOperationId::SELF_AGENT_RESOURCE_GET_V1,
            )
            .await?;
        match body {
            AgentGetResponseBody::Issuer(view) => {
                view.validate_for_request(Some(authorization))
                    .map_err(|error| PeerProtocolClientError::Response(error.to_string()))?;
                if &view.agent_account_id.principal_id != agent_id
                    || view.agent_account_id.station_id != self.identity.destination_id
                    || view.controller_account_id == view.agent_account_id
                    || view.verified_birth.provision_event_ref
                        == view.verified_birth.genesis_event_ref
                    || view.principal_control_realm_id
                        != arkret_wire::RealmId::from_event_id(
                            &view.verified_birth.genesis_event_ref,
                        )
                    || view.controller_account_id.station_id != view.agent_account_id.station_id
                {
                    return Err(PeerProtocolClientError::Response(
                        "issuer account binding mismatch".to_owned(),
                    ));
                }
                Ok(*view)
            }
            _ => Err(PeerProtocolClientError::Response(
                "owning Station returned non-issuer Agent projection".to_owned(),
            )),
        }
    }

    fn join_absolute(&self, path: &str) -> Result<Url, PeerProtocolClientError> {
        self.base_url
            .join(path)
            .map_err(|error| PeerProtocolClientError::InvalidUrl(error.to_string()))
    }

    async fn post_json<T, R>(
        &self,
        policy_name: &'static str,
        url: Url,
        operation_id: &str,
        body: &T,
        idempotency_key: Option<&str>,
    ) -> Result<R, PeerProtocolClientError>
    where
        T: Serialize,
        R: serde::de::DeserializeOwned,
    {
        let bytes = canonical_json_bytes(body)
            .map_err(|error| PeerProtocolClientError::Canonical(error.to_string()))?;
        self.signed_json(policy_name, url, operation_id, Some(bytes), idempotency_key)
            .await
    }

    async fn get_json<R: serde::de::DeserializeOwned>(
        &self,
        policy_name: &'static str,
        url: Url,
        operation_id: &str,
    ) -> Result<R, PeerProtocolClientError> {
        self.signed_json(policy_name, url, operation_id, None, None)
            .await
    }

    async fn signed_json<R: serde::de::DeserializeOwned>(
        &self,
        policy_name: &'static str,
        url: Url,
        operation_id: &str,
        body: Option<Vec<u8>>,
        idempotency_key: Option<&str>,
    ) -> Result<R, PeerProtocolClientError> {
        let method = if body.is_some() { "POST" } else { "GET" };
        let policy = outbound_http::coland_policy(policy_name);
        let policy =
            if operation_id == ServiceOperationId::ROOT_IDENTITY_DID_OPERATION_COMMAND_SUBMIT_V1 {
                // Preserve registration's bounded transport retry and timeout.
                policy.with_timeout(Duration::from_secs(15))
            } else {
                policy
                    .with_timeout(Duration::from_secs(5))
                    .with_max_attempts(1)
            };
        let mut attempts = 0;
        loop {
            // A peer can consume the nonce even if it later returns 503.
            let response = outbound_http::try_send_with_policy(policy, || {
                self.signed_request_builder(&url, operation_id, body.as_deref(), idempotency_key)
            })
            .await?;
            let ambiguous = response
                .extensions()
                .get::<outbound_http::OutboundAttemptHistory>()
                .is_some_and(|history| history.had_prior_ambiguous_result);
            let result = parse_json_response(response).await;
            if let Err(PeerProtocolClientError::Status {
                status: 401,
                problem: Some(problem),
            }) = &result
                && !ambiguous
                && problem.diagnostic_code() == arkret_wire::ReasonCode::SIGNATURE_WINDOW_INVALID
                && let Some(operation) = ServiceOperationId::from_http_request(method, url.path())
                && matches!(
                    arkret_wire::recovery::select(
                        operation,
                        "http_signature",
                        401,
                        problem,
                        &Default::default(),
                        attempts,
                    ),
                    Some(arkret_wire::recovery::Recovery::Once(
                        "refresh_auth_and_retry"
                    ))
                )
            {
                // Re-sample local time and entropy. Never trust a peer-supplied
                // clock, rotate a session or change the canonical command.
                attempts += 1;
                continue;
            }
            return result;
        }
    }

    fn signed_request_builder(
        &self,
        url: &Url,
        operation_id: &str,
        body: Option<&[u8]>,
        idempotency_key: Option<&str>,
    ) -> Result<reqwest::RequestBuilder, PeerProtocolClientError> {
        let method = if body.is_some() { "POST" } else { "GET" };
        let signed = self.signed_request(method, url, operation_id, body, idempotency_key)?;
        let mut request = if let Some(bytes) = body {
            self.http_client
                .post(url.clone())
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(bytes.to_vec())
        } else {
            self.http_client.get(url.clone())
        };
        for (name, value) in &signed.headers {
            request = request.header(name.as_str(), value.as_str());
        }
        Ok(request)
    }

    fn signed_request(
        &self,
        method: &str,
        url: &Url,
        operation_id: &str,
        body: Option<&[u8]>,
        idempotency_key: Option<&str>,
    ) -> Result<SignedPeerRequest, PeerProtocolClientError> {
        let path = url.path();
        let canonical_path = path.find("/_arkret/").map(|index| &path[index..]);
        if canonical_path
            .and_then(|path| ServiceOperationId::from_http_request(method, path))
            .map(ServiceOperationId::as_str)
            != Some(operation_id)
        {
            return Err(PeerProtocolClientError::InvalidUrl(
                "request method and target do not match the registered operation".to_owned(),
            ));
        }
        let mut headers = vec![
            (
                SOURCE_SERVICE_ID_HEADER.to_owned(),
                self.identity.source_id.to_string(),
            ),
            (
                DESTINATION_SERVICE_ID_HEADER.to_owned(),
                self.identity.destination_id.to_string(),
            ),
        ];
        let mut applicable_components = Vec::new();
        if self.source_trust_domain != self.destination_trust_domain {
            headers.extend([
                (
                    HEADER_SOURCE_TRUST_DOMAIN.to_owned(),
                    self.source_trust_domain.to_string(),
                ),
                (
                    HEADER_DESTINATION_TRUST_DOMAIN.to_owned(),
                    self.destination_trust_domain.to_string(),
                ),
            ]);
            applicable_components.extend(["source-trust-domain", "destination-trust-domain"]);
        }
        let body_digest =
            body.map(|bytes| ContentDigest::compute(bytes, ContentDigestAlgorithm::Sha256));
        if let Some(digest) = &body_digest {
            headers.push(("Content-Digest".to_owned(), digest.wire_value.clone()));
            applicable_components.push("content-digest");
        }

        if let Some(key) = idempotency_key.filter(|key| !key.trim().is_empty()) {
            headers.push(("Idempotency-Key".to_owned(), key.to_owned()));
            applicable_components.push("idempotency-key");
        }
        if operation_id == ServiceOperationId::SELF_AGENT_RESOURCE_GET_V1
            && url
                .query_pairs()
                .any(|(key, _)| key == "authorization_event_id")
        {
            applicable_components.push("@query");
        }
        let created = arkret_canonical::Timestamp::now().as_second();
        let request_parts = request_parts(method, url, &headers, body_digest.as_ref());
        let signing_key = crate::arkret_key_bridge::sdk_signing_key_from_seed_bytes(
            &self
                .keyring
                .account_authority_seed()
                .map_err(|_| PeerProtocolClientError::NoSigningKey)?,
        );
        let key_id = format!(
            "{}#{}",
            self.source_did, ACCOUNT_AUTHORITY_VERIFICATION_METHOD_FRAGMENT
        );
        let signed = sign_http_message_for_scenario(
            &request_parts,
            HttpSignatureScenario::ServiceToServiceV1,
            &applicable_components,
            SIGNATURE_LABEL,
            &key_id,
            created,
            &signing_key,
        )
        .map_err(|_| PeerProtocolClientError::Sign)?;
        headers.push(("Signature-Input".to_owned(), signed.signature_input_header));
        headers.push(("Signature".to_owned(), signed.signature_header));

        Ok(SignedPeerRequest { headers })
    }
}

/// Implementation-private authenticated channel inside one Station TCB.
///
/// The configured Station origin and per-edge credential define this
/// deployment relationship. It has no Arkret operation identity and is never
/// advertised through Describe or protocol OpenAPI. Missing configuration
/// fails closed rather than falling back to discovery or an anonymous call.
pub struct InternalAuthorityChannel<'a> {
    base_url: &'a Url,
    http_client: &'a reqwest::Client,
    credential: &'a str,
    destination_service_id: arkret_identifiers::DidCoreId,
}

impl<'a> InternalAuthorityChannel<'a> {
    /// Build the channel from already-resolved configuration values.
    ///
    /// `credential` is the deployment credential configured for this exact
    /// Account Authority / Station edge. An absent or blank credential is a
    /// configuration gap, not a permission to call the peer unauthenticated.
    pub fn new(
        base_url: &'a Url,
        http_client: &'a reqwest::Client,
        credential: Option<&'a str>,
        destination_service_id: arkret_identifiers::DidCoreId,
    ) -> Result<Self, PeerProtocolClientError> {
        let credential = credential
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                PeerProtocolClientError::InternalChannelNotConfigured(format!(
                    "no channel credential is configured for {destination_service_id}"
                ))
            })?;
        Ok(Self {
            base_url,
            http_client,
            credential,
            destination_service_id,
        })
    }

    /// The configured target service identity of this channel.
    ///
    /// Consumers compare an authenticated outcome against this value; they
    /// never learn the peer's identity from the outcome itself.
    #[must_use]
    pub fn destination_service_id(&self) -> &arkret_identifiers::DidCoreId {
        &self.destination_service_id
    }

    /// Read only the immutable completed Recovery through the registered ordinary GET.
    /// The caller still validates full Account, receipt digest and original C signature.
    pub(crate) async fn get_recovery_completion(
        &self,
        transaction_id: &arkret_identifiers::TransactionId,
    ) -> Result<arkret_models_crypto::SecurityTransaction, PeerProtocolClientError> {
        let url = self
            .base_url
            .join(&format!(
                "/_arkret/self/security-transactions/{transaction_id}"
            ))
            .map_err(|error| PeerProtocolClientError::InvalidUrl(error.to_string()))?;
        let response = outbound_http::send_with_policy(
            outbound_http::coland_policy("security_transaction_resource_get")
                .with_timeout(Duration::from_secs(5)),
            || {
                self.http_client
                    .get(url.clone())
                    .bearer_auth(self.credential)
            },
        )
        .await
        .map_err(|error| PeerProtocolClientError::Http(error.to_string()))?;
        parse_json_response(response).await
    }

    /// POST one implementation-private Station-TCB intent. The configured
    /// origin and per-edge credential supply the boundary; no Arkret operation
    /// selector or service-signature scenario is involved.
    pub(crate) async fn post_private_json<T, R>(
        &self,
        policy_name: &'static str,
        path: &str,
        body: &T,
        idempotency_key: Option<&str>,
    ) -> Result<R, PeerProtocolClientError>
    where
        T: Serialize,
        R: serde::de::DeserializeOwned,
    {
        let url = self
            .base_url
            .join(path)
            .map_err(|error| PeerProtocolClientError::InvalidUrl(error.to_string()))?;
        let body_bytes = canonical_json_bytes(body)
            .map_err(|error| PeerProtocolClientError::Canonical(error.to_string()))?;
        let response = outbound_http::send_with_policy(
            outbound_http::coland_policy(policy_name).with_timeout(Duration::from_secs(5)),
            || {
                let mut request = self
                    .http_client
                    .post(url.clone())
                    .bearer_auth(self.credential)
                    .header(reqwest::header::CONTENT_TYPE, "application/json")
                    .body(body_bytes.clone());
                if let Some(key) = idempotency_key {
                    request = request.header("Idempotency-Key", key);
                }
                request
            },
        )
        .await
        .map_err(|error| PeerProtocolClientError::Http(error.to_string()))?;

        parse_json_response(response).await
    }
}

#[derive(Debug, Clone)]
struct SignedPeerRequest {
    headers: Vec<(String, String)>,
}

fn request_parts(
    method: &str,
    url: &Url,
    headers: &[(String, String)],
    body_digest: Option<&ContentDigest>,
) -> SignedRequestParts {
    SignedRequestParts {
        method: method.to_owned(),
        target_uri: url.as_str().to_owned(),
        authority: url.host_str().map_or_default(|host| match url.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_owned(),
        }),
        path: url.path().to_owned(),
        headers: headers
            .iter()
            .map(|(name, value)| (name.to_ascii_lowercase(), value.clone()))
            .collect(),
        body_digest: body_digest.map(|digest| digest.wire_value.clone()),
    }
}

async fn parse_json_response<R>(response: reqwest::Response) -> Result<R, PeerProtocolClientError>
where
    R: serde::de::DeserializeOwned,
{
    let status = response.status();
    if !status.is_success() {
        let problem = response
            .json::<arkret_wire::Problem>()
            .await
            .ok()
            .filter(|problem| problem.status == status.as_u16())
            .map(Box::new);
        return Err(PeerProtocolClientError::Status {
            status: status.as_u16(),
            problem,
        });
    }
    response
        .json()
        .await
        .map_err(|error| PeerProtocolClientError::Response(error.to_string()))
}

#[cfg(test)]
mod tests {
    use coauth_keyring::{ACCOUNT_AUTHORITY_KEY_ID, JsonWebKey, JsonWebKeySet, PrivateKey};
    use rand_chacha::rand_core::SeedableRng;

    use super::*;

    fn test_keyring() -> Keyring {
        let mut rng = rand_chacha::ChaChaRng::seed_from_u64(7);
        let service_key = JsonWebKey::new(PrivateKey::generate_ed25519(&mut rng))
            .with_kid(ACCOUNT_AUTHORITY_KEY_ID);
        let unrelated_device_key = JsonWebKey::new(PrivateKey::generate_ed25519(&mut rng))
            .with_kid("device-enrollment-key");
        Keyring::new(JsonWebKeySet::new(vec![service_key, unrelated_device_key]))
    }

    fn peer_identity() -> KeyPackagesClaimServiceBinding {
        let service_id =
            arkret_identifiers::DidCoreId::new("ak:did_core:web:auth.example".to_owned()).unwrap();
        KeyPackagesClaimServiceBinding {
            source_id: service_id.clone(),
            destination_id: service_id,
        }
    }

    fn source_did() -> arkret_identifiers::Did {
        arkret_identifiers::Did::new("did:web:auth.example".to_owned()).unwrap()
    }

    fn station(endpoint: Url) -> coauth_config::StationConfig {
        coauth_config::StationConfig {
            name: "receiver".to_owned(),
            endpoint,
            internal_authority_shared_secret: None,
            embedded_webvh_registration_bearer: None,
            trust_domain: Some("ak:trust_domain:receiver.example".to_owned()),
        }
    }

    fn trust_domain() -> arkret_identifiers::TrustDomainId {
        arkret_identifiers::TrustDomainId::new("ak:trust_domain:auth.example".to_owned()).unwrap()
    }

    #[tokio::test]
    async fn did_operation_transport_retry_resigns_the_same_client_operation() {
        use arkret_models_identity::{DidMethodName, DidOperationSubmitStatus};
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let client = reqwest::Client::new();
        let keyring = test_keyring();
        let mut target = station(Url::parse(&server.uri()).unwrap());
        target.embedded_webvh_registration_bearer = Some("obsolete".into());
        let peer = PeerProtocolClient::new(
            &target,
            &client,
            &keyring,
            source_did(),
            peer_identity(),
            trust_domain(),
        )
        .unwrap();
        let body = DidOperationSubmitRequestBody {
            did: Did::new("did:webvh:z6mkfixture:local.host").unwrap(),
            did_method: DidMethodName::Webvh,
            sequence: Some(0),
            previous_event_digest: None,
            operation: Default::default(),
        };
        let route = "/_arkret/root/identity/did-operations";
        Mock::given(method("POST"))
            .and(path(route))
            .respond_with(ResponseTemplate::new(503))
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(route))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "status": "accepted",
                "did": body.did,
                "accepted_at": "2026-08-27T00:00:00.000Z",
                "operation_ref": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            })))
            .expect(1)
            .mount(&server)
            .await;
        let accepted = peer.submit_did_operation(&body).await.unwrap();
        assert_eq!(accepted.status, DidOperationSubmitStatus::Accepted);
        let sent = server.received_requests().await.unwrap();
        assert_eq!(sent.len(), 2);
        let canonical = canonical_json_bytes(&body).unwrap();
        let digest = ContentDigest::compute(&canonical, ContentDigestAlgorithm::Sha256);
        for request in &sent {
            assert_eq!(request.body, canonical);
            assert!(!request.headers.contains_key("authorization"));
            assert_eq!(
                request.headers["content-digest"],
                digest.wire_value.as_str()
            );
            let input = request.headers["signature-input"].to_str().unwrap();
            for covered in [
                "source-service-id",
                "destination-service-id",
                "content-digest",
                "did:web:auth.example#account-authority",
            ] {
                assert!(input.contains(covered));
            }
        }
        assert_ne!(
            sent[0].headers["signature-input"],
            sent[1].headers["signature-input"]
        );
        assert_ne!(sent[0].headers["signature"], sent[1].headers["signature"]);
    }

    #[tokio::test]
    async fn window_rejection_renews_only_the_outer_signature_once() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        let client = reqwest::Client::new();
        let keyring = test_keyring();
        let target = station(Url::parse(&server.uri()).unwrap());
        let peer = PeerProtocolClient::new(
            &target,
            &client,
            &keyring,
            source_did(),
            peer_identity(),
            trust_domain(),
        )
        .unwrap();
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(401).set_body_json(
                arkret_wire::Problem::from_code("signature_window_invalid", "expired signature"),
            ))
            .expect(2)
            .mount(&server)
            .await;
        let result: Result<serde_json::Value, _> = peer
            .post_json(
                "peer_account_status_submit",
                peer.join_absolute("/_arkret/peer/account-status").unwrap(),
                ServiceOperationId::PEER_ACCOUNT_STATUS_COMMAND_SUBMIT_V1,
                &serde_json::json!({"record":"frozen"}),
                Some("stable-key"),
            )
            .await;
        assert!(matches!(
            result,
            Err(PeerProtocolClientError::Status { status: 401, .. })
        ));
        let sent = server.received_requests().await.unwrap();
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[0].body, sent[1].body);
        for name in [
            "content-digest",
            "idempotency-key",
            "source-service-id",
            "destination-service-id",
        ] {
            assert_eq!(sent[0].headers[name], sent[1].headers[name]);
        }
        assert_ne!(
            sent[0].headers["signature-input"],
            sent[1].headers["signature-input"]
        );
        assert_ne!(sent[0].headers["signature"], sent[1].headers["signature"]);
    }

    #[tokio::test]
    async fn signed_requests_preserve_revision_unavailable_without_replaying_a_nonce() {
        use wiremock::matchers::{header_exists, method, query_param};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let client = reqwest::Client::new();
        let keyring = test_keyring();
        let target = station(Url::parse(&server.uri()).unwrap());
        let peer = PeerProtocolClient::new(
            &target,
            &client,
            &keyring,
            source_did(),
            peer_identity(),
            trust_domain(),
        )
        .unwrap();
        let agent = arkret_identifiers::DidCoreId::new("ak:did_core:web:agent.example").unwrap();
        let authorization = arkret_identifiers::EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [12; 32],
        );
        let unavailable = || {
            ResponseTemplate::new(503).set_body_json(arkret_wire::Problem::from_code(
                arkret_wire::ReasonCode::REVISION_UNAVAILABLE,
                "revision not readable",
            ))
        };
        Mock::given(method("GET"))
            .and(query_param(
                "authorization_event_id",
                authorization.as_str(),
            ))
            .and(header_exists("signature-input"))
            .respond_with(unavailable())
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(header_exists("signature-input"))
            .respond_with(unavailable())
            .expect(1)
            .mount(&server)
            .await;
        let lookup = peer.get_agent_projection(&agent, &authorization).await;
        let publish: Result<serde_json::Value, _> = peer
            .post_json(
                "peer_account_status_submit",
                peer.join_absolute("/_arkret/peer/account-status").unwrap(),
                ServiceOperationId::PEER_ACCOUNT_STATUS_COMMAND_SUBMIT_V1,
                &serde_json::json!({"record":"frozen"}),
                Some("stable-key"),
            )
            .await;
        for error in [lookup.unwrap_err(), publish.unwrap_err()] {
            assert!(matches!(
                error,
                PeerProtocolClientError::Status { status: 503, problem: Some(problem) }
                    if problem.diagnostic_code() == arkret_wire::ReasonCode::REVISION_UNAVAILABLE
            ));
        }
        server.verify().await;
        let sent = server.received_requests().await.unwrap();
        let components = sent[0].headers["signature-input"].to_str().unwrap();
        assert!(components.contains("\"@target-uri\""));
        assert!(components.contains("\"@query\""));
    }

    #[tokio::test]
    async fn private_erasure_calls_use_only_the_configured_channel() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        let url = Url::parse(&server.uri()).unwrap();
        let client = reqwest::Client::new();
        let station = peer_identity().destination_id;
        assert!(InternalAuthorityChannel::new(&url, &client, None, station.clone()).is_err());
        let channel =
            InternalAuthorityChannel::new(&url, &client, Some("private-test-edge"), station)
                .unwrap();
        for (operation, route, key) in [
            (
                "private_account_status_admit",
                "/_coland/account-authority/account-status/admit",
                Some("stable"),
            ),
            (
                "private_erasure_receipt_read",
                "/_coland/account-authority/erasure-receipts/read",
                None,
            ),
        ] {
            Mock::given(method("POST"))
                .and(path(route))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([])))
                .expect(1)
                .mount(&server)
                .await;
            let _: serde_json::Value = channel
                .post_private_json(operation, route, &serde_json::json!({"probe":true}), key)
                .await
                .unwrap();
        }
        let sent = server.received_requests().await.unwrap();
        assert_eq!(sent.len(), 2);
        for request in &sent {
            assert_eq!(request.headers["authorization"], "Bearer private-test-edge");
            for name in [
                "arkret-operation",
                "signature",
                "signature-input",
                "content-digest",
                "source-service-id",
            ] {
                assert!(!request.headers.contains_key(name));
            }
        }
        assert_eq!(sent[0].headers["idempotency-key"], "stable");
        assert!(!sent[1].headers.contains_key("idempotency-key"));
    }

    #[test]
    fn same_domain_post_omits_both_trust_headers_and_signature_components() {
        let base = Url::parse("https://server.example/").unwrap();
        let client = reqwest::Client::new();
        let keyring = test_keyring();
        let mut target = station(base.clone());
        target.trust_domain = Some(trust_domain().to_string());
        let peer = PeerProtocolClient::new(
            &target,
            &client,
            &keyring,
            source_did(),
            peer_identity(),
            trust_domain(),
        )
        .unwrap();
        let signed = peer
            .signed_request(
                "POST",
                &base.join("/_arkret/peer/account-status").unwrap(),
                ServiceOperationId::PEER_ACCOUNT_STATUS_COMMAND_SUBMIT_V1,
                Some(b"{}"),
                Some("idem-1"),
            )
            .unwrap();
        assert!(!signed.headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case(HEADER_SOURCE_TRUST_DOMAIN)
                || name.eq_ignore_ascii_case(HEADER_DESTINATION_TRUST_DOMAIN)
                || (name.eq_ignore_ascii_case("signature-input") && value.contains("trust-domain"))
        }));
    }

    #[test]
    fn signed_post_covers_peer_service_headers_and_content_digest() {
        let base = Url::parse("https://server.example/").unwrap();
        let client = reqwest::Client::new();
        let keyring = test_keyring();
        let identity = peer_identity();
        let target = station(base.clone());
        let peer = PeerProtocolClient::new(
            &target,
            &client,
            &keyring,
            source_did(),
            identity,
            trust_domain(),
        )
        .unwrap();
        assert_eq!(
            ServiceOperationId::PeerAccountStatusCommandSubmitV1.idempotency_carrier(),
            Some(arkret_wire::IdempotencyCarrier::Header("Idempotency-Key")),
        );
        let body = br#"{"status":"active"}"#;
        let url = base.join("/_arkret/peer/account-status").unwrap();

        let signed = peer
            .signed_request(
                "POST",
                &url,
                ServiceOperationId::PEER_ACCOUNT_STATUS_COMMAND_SUBMIT_V1,
                Some(body),
                Some("idem-1"),
            )
            .unwrap();
        let header = |name: &str| {
            signed
                .headers
                .iter()
                .find(|(candidate, _)| candidate.eq_ignore_ascii_case(name))
                .map(|(_, value)| value.as_str())
        };

        assert_eq!(
            header("Source-Service-ID"),
            Some("ak:did_core:web:auth.example")
        );
        assert_eq!(
            header("Source-Trust-Domain"),
            Some("ak:trust_domain:auth.example")
        );
        assert_eq!(
            header("Destination-Trust-Domain"),
            Some("ak:trust_domain:receiver.example")
        );
        assert!(header("Content-Digest").is_some());
        assert_eq!(header("Idempotency-Key"), Some("idem-1"));
        assert!(
            header("Signature-Input")
                .unwrap()
                .contains("idempotency-key")
        );
        assert!(
            header("Signature-Input")
                .unwrap()
                .contains("content-digest")
        );
        assert!(
            !header("Signature-Input")
                .unwrap()
                .contains("request-canonical-digest")
        );
        assert!(
            header("Signature-Input")
                .unwrap()
                .contains("keyid=\"did:web:auth.example#account-authority\"")
        );
        assert!(header("Signature").unwrap().starts_with("sig1=:"));

        let service_key = crate::arkret_key_bridge::sdk_signing_key_from_seed_bytes(
            &keyring.account_authority_seed().unwrap(),
        );
        let policy = arkret_signatures::http_signature::SignatureVerificationPolicy::for_scenario(
            HttpSignatureScenario::ServiceToServiceV1,
            &[
                "content-digest",
                "idempotency-key",
                "source-trust-domain",
                "destination-trust-domain",
            ],
        )
        .expect("service-to-service signing components are registry-generated");
        arkret_signatures::http_signature::verify_signed_http_message(
            "POST",
            url.as_str(),
            "server.example",
            url.path(),
            signed
                .headers
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str())),
            body,
            &service_key.verifying_key(),
            &policy,
            arkret_canonical::Timestamp::now().as_second(),
        )
        .expect("peer HTTP signature must verify with the Account Authority key");
        assert!(
            arkret_signatures::http_signature::verify_signed_http_message(
                "POST",
                url.as_str(),
                "server.example",
                url.path(),
                signed.headers.iter().map(|(name, value)| {
                    let field = if name.eq_ignore_ascii_case("idempotency-key") {
                        "another-key"
                    } else {
                        value.as_str()
                    };
                    (name.as_str(), field)
                }),
                body,
                &service_key.verifying_key(),
                &policy,
                arkret_canonical::Timestamp::now().as_second(),
            )
            .is_err()
        );

        assert!(
            arkret_signatures::http_signature::verify_signed_http_message(
                "POST",
                url.as_str(),
                "server.example",
                url.path(),
                signed
                    .headers
                    .iter()
                    .map(|(name, value)| (name.as_str(), value.as_str())),
                br#"{"status":"other"}"#,
                &service_key.verifying_key(),
                &policy,
                arkret_canonical::Timestamp::now().as_second(),
            )
            .is_err()
        );
    }

    #[test]
    fn account_status_publication_keeps_its_signed_header_carrier() {
        assert_eq!(
            ServiceOperationId::PeerAccountStatusCommandSubmitV1.idempotency_carrier(),
            Some(arkret_wire::IdempotencyCarrier::Header("Idempotency-Key")),
        );
        let base = Url::parse("https://server.example/").unwrap();
        let client = reqwest::Client::new();
        let keyring = test_keyring();
        let target = station(base.clone());
        let peer = PeerProtocolClient::new(
            &target,
            &client,
            &keyring,
            source_did(),
            peer_identity(),
            trust_domain(),
        )
        .unwrap();
        let signed = peer
            .signed_request(
                "POST",
                &base.join("/_arkret/peer/account-status").unwrap(),
                ServiceOperationId::PEER_ACCOUNT_STATUS_COMMAND_SUBMIT_V1,
                Some(br#"{}"#),
                Some("status-publication-1"),
            )
            .unwrap();
        assert!(
            signed
                .headers
                .iter()
                .any(|(name, value)| name.eq_ignore_ascii_case("Idempotency-Key")
                    && value == "status-publication-1")
        );
        assert!(
            signed
                .headers
                .iter()
                .any(|(name, value)| name.eq_ignore_ascii_case("Signature-Input")
                    && value.contains("idempotency-key"))
        );
    }

    #[test]
    fn signed_post_covers_actual_method_target_and_content_digest() {
        let base = Url::parse("https://server.example/").unwrap();
        let client = reqwest::Client::new();
        let keyring = test_keyring();
        let identity = peer_identity();
        let target = station(base.clone());
        let peer = PeerProtocolClient::new(
            &target,
            &client,
            &keyring,
            source_did(),
            identity,
            trust_domain(),
        )
        .unwrap();
        let url = base.join("/_arkret/peer/streams/scan").unwrap();
        let body = br#"{"realm_id":"ak:realm:Abeq9pC3fxOERl1X0ivHa5cJCBy41KfYu5LKvGfPFq5K"}"#;

        let signed = peer
            .signed_request(
                "POST",
                &url,
                ServiceOperationId::PEER_COMMITTED_EVENT_READ_SCAN_V1,
                Some(body),
                None,
            )
            .unwrap();
        let signature_input = signed
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("Signature-Input"))
            .map(|(_, value)| value.as_str())
            .unwrap();
        assert!(signature_input.contains("\"@method\""));
        assert!(signature_input.contains("\"@target-uri\""));
        assert!(!signature_input.contains("\"arkret-operation\""));
        assert!(signature_input.contains("\"content-digest\""));
        assert!(
            signed
                .headers
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case("Content-Digest"))
        );

        let signed_parts = request_parts(
            "POST",
            &url,
            &signed.headers,
            Some(&ContentDigest::compute(
                body,
                ContentDigestAlgorithm::Sha256,
            )),
        );
        assert_eq!(signed_parts.method, "POST");
        assert_eq!(signed_parts.target_uri, url.as_str());
    }
}

// Copyright 2026 Taidge Ltd.
//
// SPDX-License-Identifier: AGPL-3.0-only

//! COA-ORG-03 — `ak.realm.organization` statement issuance + a repository-backed
//! delegation resolver for the SDK verifier.
//!
//! This module owns the organization-side authorization proof. It builds a
//! [`RealmOrganizationPayload`] (the SDK wire type — no locally-defined wire
//! struct), signs its canonical-JSON bytes with the coauth service signing key,
//! and self-verifies the result
//! with the SDK [`verify_realm_organization_statement`] before returning so a
//! malformed statement never escapes coauth.
//!
//! It deliberately does **not** issue the Realm-side `ak.realm.admin`
//! authorization required to write the event into Realm history — that is
//! coland's job. coauth only produces the organization-side endorsement /
//! revocation proof.
//!
//! ## Boundary
//!
//! Issuing a delegated statement (`issuer_role` ∈ {governance_service,
//! account_authority}) requires a resolvable, live organization delegation. The
//! [`RepositoryDelegationResolver`] resolves `authorization.delegation_ref`
//! against the durable `organization_delegations` table, so a forged or expired
//! delegation fails closed exactly as coland's verifier would reject it.

use arkret_models_kernel::{
    RealmOrganizationAuthorization, RealmOrganizationControlScope, RealmOrganizationIssuerRole,
    RealmOrganizationPayload, RealmOrganizationRelationship, RealmOrganizationStatus,
    SignatureMaterial, realm_organization_statement_signing_bytes,
};
use arkret_policy::{
    NoDelegationResolver, RealmOrganizationDelegation, RealmOrganizationDelegationResolver,
    verify_realm_organization_statement,
};
use arkret_wire::{DidCoreId, DidUrl, NonEmptyString, ObjectRef, RealmId};
use coauth_data::organization_control::OrganizationDelegation;
#[cfg(test)]
use coauth_keyring::Keyring;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum OrganizationStatementError {
    #[error("no usable service signing key in keyring")]
    NoSigningKey,
    #[error("keyring signing key rejected the statement algorithm")]
    KeyAlgMismatch,
    #[error("canonical-JSON encoding of the organization statement failed: {0}")]
    Canonical(String),
    #[error("SDK organization statement signing failed: {0}")]
    Sign(super::authority_signer::AuthoritySigningError),
    #[error("delegated issuer_role requires a delegation_ref")]
    MissingDelegationRef,
    #[error("non-delegated issuer_role must not carry a delegation_ref")]
    UnexpectedDelegationRef,
    #[error("the issued statement failed self-verification: {0}")]
    SelfVerify(String),
}

/// Inputs needed to issue a `ak.realm.organization` statement. The caller has
/// already authorized the action; this struct carries the verified shape to
/// sign.
#[derive(Debug, Clone)]
pub struct OrganizationStatementRequest {
    pub statement_handle: String,
    pub realm_id: RealmId,
    pub organization_id: DidCoreId,
    pub relationship: RealmOrganizationRelationship,
    pub status: RealmOrganizationStatus,
    pub control_scopes: Vec<RealmOrganizationControlScope>,
    pub issued_at: arkret_canonical::Timestamp,
    pub not_before: Option<arkret_canonical::Timestamp>,
    pub expires_at: Option<arkret_canonical::Timestamp>,
    pub supersedes_statement_handle: Option<String>,
    pub revokes_statement_handle: Option<String>,
    pub stream_commit_ref: Option<arkret_identifiers::StreamCommitId>,
    pub organization_policy_ref: Option<String>,
    pub issuer_id: DidCoreId,
    pub issuer_role: RealmOrganizationIssuerRole,
    /// REQUIRED for delegated issuer roles; MUST be absent otherwise. This is
    /// the same ref the [`RepositoryDelegationResolver`] resolves.
    pub delegation_ref: Option<String>,
    /// Exact ActorId of the human admin or service actor that initiated the
    /// decision. Recorded on the proof, never elevated to the organization
    /// principal.
    pub executed_by: Option<arkret_wire::ActorId>,
}

pub(crate) fn statement_handle_or_generate(statement_handle: Option<String>) -> String {
    statement_handle.unwrap_or_else(|| format!("org-stmt-{}", uuid::Uuid::now_v7()))
}

/// Issue a signed `ak.realm.organization` statement.
///
/// `service_did` is the coauth service DID used to construct the
/// `verification_method` DID-URL. `now` and `resolver` feed the SDK
/// self-verification step. The returned payload is structurally + semantically
/// valid per the SDK verifier; the cryptographic signature in
/// `authorization.proof` is a detached base64url signature over the canonical
/// transcript.
pub async fn issue_organization_statement<R>(
    signer: &dyn super::authority_signer::AccountAuthoritySigner,
    service_did: &str,
    request: OrganizationStatementRequest,
    now: arkret_canonical::Timestamp,
    resolver: &R,
) -> Result<RealmOrganizationPayload, OrganizationStatementError>
where
    R: RealmOrganizationDelegationResolver,
{
    // issuer-role / delegation_ref coupling, enforced here too so we never sign
    // an internally-inconsistent statement.
    match (
        request.issuer_role.requires_delegation_ref(),
        request.delegation_ref.is_some(),
    ) {
        (true, false) => return Err(OrganizationStatementError::MissingDelegationRef),
        (false, true) => return Err(OrganizationStatementError::UnexpectedDelegationRef),
        _ => {}
    }

    // Resolve the signing key + verification method up front so the statement can
    // be built before signing.
    // `service_did` is the owning Station, whose DID document authorizes this
    // Account Authority under one fragment holding the designated key. The
    // verifier resolves the method from that document, so an algorithm-chosen
    // key named by its keyring `kid` is unverifiable by construction.
    let verification_method = DidUrl::new(format!(
        "{service_did}#{}",
        crate::services::peer_protocol_client::ACCOUNT_AUTHORITY_VERIFICATION_METHOD_FRAGMENT
    ))
    .map_err(|error| OrganizationStatementError::Canonical(error.to_owned()))?;

    let public_bytes =
        signer
            .ed25519_public_key(&verification_method)
            .map_err(|error| match error {
                super::authority_signer::AuthoritySigningError::Key(
                    coauth_keyring::AccountAuthorityKeyError::WrongKeyType,
                ) => OrganizationStatementError::KeyAlgMismatch,
                super::authority_signer::AuthoritySigningError::Key(_) => {
                    OrganizationStatementError::NoSigningKey
                }
                other => OrganizationStatementError::Sign(other),
            })?;
    // Build the statement with a placeholder proof. The canonical signing bytes
    // are produced by the SDK (shared with coland's verifier) and exclude
    // authorization.proof and authorization.signed_at, so signing over them and
    // writing the real proof back yields a verifiable statement.
    let mut payload = RealmOrganizationPayload {
        statement_handle: request.statement_handle,
        organization_id: request.organization_id,
        relationship: request.relationship,
        status: request.status,
        control_scopes: request.control_scopes,
        issued_at: request.issued_at,
        not_before: request.not_before,
        expires_at: request.expires_at,
        supersedes_statement_handle: request.supersedes_statement_handle,
        revokes_statement_handle: request.revokes_statement_handle,
        stream_commit_ref: request.stream_commit_ref,
        organization_policy_ref: request.organization_policy_ref,
        authorization: RealmOrganizationAuthorization {
            issuer_id: request.issuer_id,
            issuer_role: request.issuer_role,
            verification_method,
            delegation_ref: request.delegation_ref,
            executed_by: request.executed_by,
            signed_at: now,
            proof: SignatureMaterial::NonEmptyString(
                NonEmptyString::new("pending-signature")
                    .map_err(|error| OrganizationStatementError::Canonical(error.to_owned()))?,
            ),
        },
    };

    payload.authorization.proof = signer
        .organization_proof(&request.realm_id, &payload)
        .await
        .map_err(OrganizationStatementError::Sign)?;

    // This is a real cryptographic self-check, not only the policy verifier
    // below: that verifier intentionally validates statement semantics while
    // leaving signature verification to the caller's crypto layer.
    let canonical = realm_organization_statement_signing_bytes(&request.realm_id, &payload)
        .map_err(|error| OrganizationStatementError::Canonical(error.to_string()))?;
    let SignatureMaterial::NonEmptyString(signature) = &payload.authorization.proof else {
        return Err(OrganizationStatementError::SelfVerify(
            "SDK signer returned non-string signature material".to_owned(),
        ));
    };
    let public_key = arkret_signatures::PublicKeyMaterial::Ed25519Raw {
        bytes: public_bytes.to_vec(),
    };
    if !arkret_signatures::verify_detached_ed25519_signature(
        &public_key,
        &canonical,
        signature.as_str(),
    ) {
        return Err(OrganizationStatementError::SelfVerify(
            "SDK-issued organization statement signature did not verify".to_owned(),
        ));
    }

    // COA-ORG-03 acceptance: the statement we sign is exactly the statement
    // coland's SDK verifier accepts. Self-verify before returning.
    let expected_realm_id = request.realm_id;
    verify_realm_organization_statement(&payload, &expected_realm_id, now, resolver)
        .map_err(|e| OrganizationStatementError::SelfVerify(e.to_string()))?;

    Ok(payload)
}

/// Resolver that maps a durable [`OrganizationDelegation`] (loaded by the
/// caller from `organization_delegations`) to the SDK
/// [`RealmOrganizationDelegation`] the verifier expects. Holds at most one
/// delegation — the one whose `delegation_ref` was requested — and returns it
/// only when the requested ref + organization match.
pub struct RepositoryDelegationResolver {
    delegation: Option<OrganizationDelegation>,
    now: arkret_canonical::Timestamp,
}

impl RepositoryDelegationResolver {
    /// Build from a (possibly absent) delegation row and the evaluation time.
    #[must_use]
    pub fn new(
        delegation: Option<OrganizationDelegation>,
        now: arkret_canonical::Timestamp,
    ) -> Self {
        Self { delegation, now }
    }
}

impl RealmOrganizationDelegationResolver for RepositoryDelegationResolver {
    type Error = std::convert::Infallible;

    fn resolve_delegation(
        &self,
        delegation_ref: &ObjectRef,
        organization_id: &DidCoreId,
    ) -> Result<Option<RealmOrganizationDelegation>, Self::Error> {
        let Some(delegation) = self.delegation.as_ref() else {
            return Ok(None);
        };
        // Fail closed when the loaded row does not match the requested ref or
        // is anchored to a different organization.
        if &delegation.delegation_ref != delegation_ref
            || &delegation.organization_id != organization_id
        {
            return Ok(None);
        }
        Ok(Some(RealmOrganizationDelegation {
            organization_id: organization_id.clone(),
            is_live: delegation.is_live(self.now),
            covered_relationships: delegation.covered_relationships.clone(),
            covered_control_scopes: delegation.covered_control_scopes.clone(),
        }))
    }
}

/// Convenience: a resolver that never resolves, for non-delegated statements.
#[must_use]
pub fn offline_resolver() -> NoDelegationResolver {
    NoDelegationResolver
}

#[cfg(test)]
mod tests {

    use coauth_data::organization_control::OrganizationDelegationStatus;

    use super::*;

    fn realm_id() -> RealmId {
        RealmId::new("ak:realm:AXXwKm5bWs7Plj3J5iRyqGeeNU99_oZCMnjtWom6sFeR").unwrap()
    }

    fn organization_id() -> DidCoreId {
        DidCoreId::new("ak:did_core:webvh:example.test".to_owned()).unwrap()
    }

    fn now() -> arkret_canonical::Timestamp {
        arkret_canonical::Timestamp::from_utc_calendar(2026, 6, 25, 12, 0, 0).unwrap()
    }

    fn keyring() -> Keyring {
        use coauth_keyring::{JsonWebKey, JsonWebKeySet, PrivateKey};
        use rand_chacha::ChaChaRng;
        use rand_core::SeedableRng;

        let mut rng = ChaChaRng::seed_from_u64(42);
        // The statement is signed as the Station, so the designated Account
        // Authority key must be present; an unrelated Ed25519 key sits first
        // to show it is never the one picked.
        let stray =
            JsonWebKey::new(PrivateKey::generate_ed25519(&mut rng)).with_kid("service-signing");
        let account_authority = JsonWebKey::new(PrivateKey::generate_ed25519(&mut rng))
            .with_kid(coauth_keyring::ACCOUNT_AUTHORITY_KEY_ID);
        Keyring::new(JsonWebKeySet::new(vec![stray, account_authority]))
    }

    fn base_request() -> OrganizationStatementRequest {
        OrganizationStatementRequest {
            statement_handle: "org-stmt-1".to_owned(),
            realm_id: realm_id(),
            organization_id: organization_id(),
            relationship: RealmOrganizationRelationship::Owner,
            status: RealmOrganizationStatus::Active,
            control_scopes: vec![RealmOrganizationControlScope::RealmAdmin],
            issued_at: now(),
            not_before: None,
            expires_at: None,
            supersedes_statement_handle: None,
            revokes_statement_handle: None,
            stream_commit_ref: None,
            organization_policy_ref: None,
            issuer_id: organization_id(),
            issuer_role: RealmOrganizationIssuerRole::Organization,
            delegation_ref: None,
            executed_by: None,
        }
    }

    fn live_delegation(reference: &str) -> OrganizationDelegation {
        OrganizationDelegation {
            id: "01J0".to_owned(),
            delegation_ref: reference.to_owned(),
            organization_id: organization_id(),
            delegate_id: DidCoreId::new("ak:did_core:web:server.acme.example".to_owned()).unwrap(),
            issuer_role: RealmOrganizationIssuerRole::GovernanceService,
            purposes: vec!["principal_control_realm_bootstrap".to_owned()],
            covered_relationships: vec![RealmOrganizationRelationship::Owner],
            covered_control_scopes: vec![RealmOrganizationControlScope::RealmAdmin],
            status: OrganizationDelegationStatus::Active,
            valid_from: arkret_canonical::Timestamp::from_utc_calendar(2026, 1, 1, 0, 0, 0)
                .unwrap(),
            valid_until: None,
            created_by: DidCoreId::new("ak:did_core:web:admin.example".to_owned()).unwrap(),
            created_at: now(),
            updated_at: now(),
            revoked_at: None,
        }
    }

    #[tokio::test]
    async fn direct_organization_statement_self_verifies() {
        let keyring = keyring();
        let payload = issue_organization_statement(
            &keyring,
            "did:web:coauth.example",
            base_request(),
            now(),
            &offline_resolver(),
        )
        .await
        .unwrap();
        assert!(matches!(
            payload.authorization.proof,
            SignatureMaterial::NonEmptyString(ref s) if !s.is_empty()
        ));
        assert!(
            payload
                .authorization
                .verification_method
                .ends_with(&format!(
                    "#{}",
                    crate::services::peer_protocol_client::ACCOUNT_AUTHORITY_VERIFICATION_METHOD_FRAGMENT
                )),
            "the statement must name the Station-authorized Account Authority method, got {}",
            payload.authorization.verification_method
        );

        let SignatureMaterial::NonEmptyString(signature) = &payload.authorization.proof else {
            panic!("SDK signer must return string signature material");
        };
        let signing_key = crate::arkret_key_bridge::sdk_signing_key_from_seed_bytes(
            &keyring.account_authority_seed().unwrap(),
        );
        let material = arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: signing_key.verifying_key().to_bytes().to_vec(),
        };
        let mut tampered = payload.clone();
        tampered.relationship = RealmOrganizationRelationship::Sponsor;
        let tampered_bytes =
            realm_organization_statement_signing_bytes(&base_request().realm_id, &tampered)
                .unwrap();
        assert!(!arkret_signatures::verify_detached_ed25519_signature(
            &material,
            &tampered_bytes,
            signature.as_str(),
        ));
    }

    #[tokio::test]
    async fn generated_and_supplied_statement_handles_reach_the_real_signer_unchanged() {
        let generated = statement_handle_or_generate(None);
        let uuid = generated.strip_prefix("org-stmt-").unwrap();
        assert_eq!(uuid::Uuid::parse_str(uuid).unwrap().get_version_num(), 7);
        for literal in [
            generated,
            " ".to_owned(),
            " 界 ".to_owned(),
            "界".repeat(256),
        ] {
            let mut request = base_request();
            request.statement_handle = statement_handle_or_generate(Some(literal.clone()));
            let payload = issue_organization_statement(
                &keyring(),
                "did:web:coauth.example",
                request,
                now(),
                &offline_resolver(),
            )
            .await
            .unwrap();
            assert_eq!(payload.statement_handle, literal);
            let transcript: serde_json::Value = serde_json::from_slice(
                &realm_organization_statement_signing_bytes(&base_request().realm_id, &payload)
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(transcript["statement_handle"], literal);
        }
        for literal in [String::new(), "ak:orgstmt:old".into(), "界".repeat(257)] {
            let mut request = base_request();
            request.statement_handle = statement_handle_or_generate(Some(literal));
            assert!(
                issue_organization_statement(
                    &keyring(),
                    "did:web:coauth.example",
                    request,
                    now(),
                    &offline_resolver(),
                )
                .await
                .is_err()
            );
        }
    }

    #[tokio::test]
    async fn delegated_statement_without_ref_is_rejected() {
        let mut request = base_request();
        request.issuer_role = RealmOrganizationIssuerRole::GovernanceService;
        let err = issue_organization_statement(
            &keyring(),
            "did:web:coauth.example",
            request,
            now(),
            &offline_resolver(),
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            OrganizationStatementError::MissingDelegationRef
        ));
    }

    #[tokio::test]
    async fn delegated_statement_with_live_delegation_self_verifies() {
        let reference = "ak:grant:AbrgMKK4KXMpRsGsFrsEQEsjo207metUd4zt8yjzB-UH";
        let mut request = base_request();
        request.issuer_role = RealmOrganizationIssuerRole::GovernanceService;
        request.delegation_ref = Some(reference.to_owned());
        let resolver = RepositoryDelegationResolver::new(Some(live_delegation(reference)), now());
        let payload = issue_organization_statement(
            &keyring(),
            "did:web:coauth.example",
            request,
            now(),
            &resolver,
        )
        .await
        .unwrap();
        assert_eq!(
            payload.authorization.issuer_role,
            RealmOrganizationIssuerRole::GovernanceService
        );
    }

    #[tokio::test]
    async fn delegated_statement_with_expired_delegation_fails_self_verify() {
        let reference = "ak:grant:Ae5vV8Lwlft2Dp8x2y6Dv4NysvsHJwrADG-6PXdUz1Sl";
        let mut request = base_request();
        request.issuer_role = RealmOrganizationIssuerRole::AccountAuthority;
        request.delegation_ref = Some(reference.to_owned());
        let mut delegation = live_delegation(reference);
        delegation.valid_until =
            Some(arkret_canonical::Timestamp::from_utc_calendar(2026, 6, 1, 0, 0, 0).unwrap());
        let resolver = RepositoryDelegationResolver::new(Some(delegation), now());
        let err = issue_organization_statement(
            &keyring(),
            "did:web:coauth.example",
            request,
            now(),
            &resolver,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, OrganizationStatementError::SelfVerify(_)));
    }

    #[tokio::test]
    async fn delegated_statement_with_wrong_org_fails_self_verify() {
        let reference = "ak:grant:ASJkvorx6tEzdxoAC5naL70uFcivCk9bMINhB1IWdS80";
        let mut request = base_request();
        request.issuer_role = RealmOrganizationIssuerRole::GovernanceService;
        request.delegation_ref = Some(reference.to_owned());
        let mut delegation = live_delegation(reference);
        delegation.organization_id =
            DidCoreId::new("ak:did_core:web:other.example".to_owned()).unwrap();
        let resolver = RepositoryDelegationResolver::new(Some(delegation), now());
        let err = issue_organization_statement(
            &keyring(),
            "did:web:coauth.example",
            request,
            now(),
            &resolver,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, OrganizationStatementError::SelfVerify(_)));
    }
}

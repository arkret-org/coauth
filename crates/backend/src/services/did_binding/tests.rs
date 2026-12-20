// Copyright 2026 Taidge Ltd.
//
// SPDX-License-Identifier: AGPL-3.0-only

//! Negative and mapping coverage for purpose-aware DID bindings
//! (`did-usage-and-verification.md` §4–§5, task DID-P2-A).

// The source-scanning cases below walk `std::fs::read_dir`, whose entries are
// `std::path::PathBuf`; routing them through camino would convert every entry
// back and forth for no gain in a test that never leaves this crate.
#![allow(clippy::disallowed_types)]

use arkret_identity::BindingFreshness;

/// A protocol instant is millisecond-precision. `VerifiedDidBinding::new`
/// floors the freshness window to it, so a raw `arkret_canonical::Timestamp::now()` here would
/// leave the fixture holding sub-millisecond digits the binding cannot round-trip.
fn protocol_now() -> arkret_canonical::Timestamp {
    arkret_canonical::canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now())
}

use super::*;

fn did() -> Did {
    Did::new("did:webvh:ztest:alice.example").unwrap()
}

fn other_did() -> Did {
    Did::new("did:webvh:ztest:mallory.example").unwrap()
}

fn trust_domain(scope: &str) -> TrustDomainId {
    TrustDomainId::new(format!("ak:trust_domain:{scope}")).unwrap()
}

/// What a §5.4 `low` accepted-only read path demands: any binding that is not
/// hard-expired, `Stale` included. Written out here rather than taken from a
/// registered profile because coauth has no `low` authority call site — the §3
/// ordinary read path uses `is_usable_for_ordinary_verification` and never
/// builds a requirement at all.
fn accepted_only_requirement() -> FreshnessRequirement {
    FreshnessRequirement {
        max_age: None,
        require_fresh: false,
    }
}

/// `VerifiedDidBinding::new` floors every freshness instant to the canonical
/// millisecond precision, so a `arkret_canonical::Timestamp::now()`-derived expectation has to be
/// floored the same way before it can be compared.
fn canonical_instant(at: Timestamp) -> Timestamp {
    arkret_canonical::canonical::normalize_timestamp_canonical(at)
}

fn digest(byte: char) -> Hash {
    Hash::new(format!("sha256:{}", String::from(byte).repeat(64))).unwrap()
}

fn document_for(did: &str) -> W3cDidDocument {
    serde_json::from_value(serde_json::json!({
        "id": did,
        "verificationMethod": [{
            "id": format!("{did}#key-1"),
            "type": "Multikey",
            "controller": did,
            "publicKeyMultibase": "z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH",
        }]
    }))
    .expect("valid test DID document")
}

fn healthy_resolution(did: &str) -> DidResolution {
    DidResolution {
        document: document_for(did),
        source: DidResolutionSource::DelegatedResolver,
        verified_local_binding: false,
        key_log_head: Some(digest('a')),
        method_evidence: serde_json::json!({
            "method": "did:webvh",
            "history_evidence_kind": "webvh_key_log",
            "controller_proof_verified": true,
        }),
        closed_method_evidence: did.starts_with("did:webvh:").then(|| {
            arkret_models_identity::IdentityMethodEvidence::DidWebvh {
                version_id: arkret_wire::NonEmptyString::new("2-QmHead").unwrap(),
                control_key_digest: digest('c'),
            }
        }),
        identity_fact_rejection: None,
    }
}

fn resolution_with_ed25519_key(
    did: &str,
    key_id: &str,
    key: &ed25519_dalek::VerifyingKey,
    use_multibase: bool,
) -> DidResolution {
    let method = if use_multibase {
        serde_json::json!({
            "id": key_id,
            "type": "Multikey",
            "controller": did,
            "publicKeyMultibase": arkret_canonical::ed25519_pubkey_to_did_key_multibase(
                key.as_bytes(),
            ),
        })
    } else {
        serde_json::json!({
            "id": key_id,
            "type": "JsonWebKey2020",
            "controller": did,
            // Deliberately not canonical member order: admission must
            // fingerprint the decoded RFC 8032 bytes.
            "publicKeyJwk": {
                "x": arkret_canonical::base64url_encode(key.as_bytes()),
                "crv": "Ed25519",
                "kty": "OKP"
            }
        })
    };
    let mut resolution = healthy_resolution(did);
    resolution.document = serde_json::from_value(serde_json::json!({
        "id": did,
        "verificationMethod": [method],
    }))
    .unwrap();
    resolution
}

fn accept(
    store: &dyn VerifiedDidBindingStore,
    resolution: &DidResolution,
    purpose: DidBindingPurpose,
    domain: &TrustDomainId,
    policy: &Hash,
    now: Timestamp,
) -> AcceptedDidBinding {
    let accepted = binding_from_resolution(
        resolution,
        domain.clone(),
        purpose,
        policy.clone(),
        None,
        &high_risk_freshness(),
        now,
    )
    .expect("healthy resolution should build a binding");
    store.accept(accepted.clone()).expect("store accepts");
    accepted
}

#[test]
fn formal_admission_rejects_published_key_before_any_binding_state() {
    let seed: [u8; 32] = std::array::from_fn(|index| index as u8);
    let published = ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key();
    let domain = trust_domain("auth.production");
    let policy = digest('b');
    let now = protocol_now();
    let store = arkret_identity::InMemoryVerifiedDidBindingStore::new(8);

    for (did, key_id, multibase) in [
        (
            "did:web:live-one.example",
            "did:web:live-one.example#runtime-1",
            false,
        ),
        (
            "did:web:live-two.example",
            "did:web:live-two.example#unrelated-key",
            true,
        ),
    ] {
        let resolution = resolution_with_ed25519_key(did, key_id, &published, multibase);
        let error = binding_from_resolution(
            &resolution,
            domain.clone(),
            DidBindingPurpose::AccountBinding,
            policy.clone(),
            None,
            &high_risk_freshness(),
            now,
        )
        .expect_err("published material must not produce an accepted binding");
        assert!(matches!(error, DidBindingError::TestSigningMaterialDenied));

        let key = VerifiedDidBindingKey {
            did: Did::new(did.to_owned()).unwrap(),
            trust_domain: domain.clone(),
            purpose: DidBindingPurpose::AccountBinding,
            policy_digest: policy.clone(),
            verification_method: None,
        };
        assert_eq!(
            store.get(&key, now),
            None,
            "refusal must leave no cache state"
        );
    }
}

#[test]
fn formal_admission_keeps_unlisted_key_on_the_ordinary_path() {
    let unlisted = ed25519_dalek::SigningKey::from_bytes(&[91; 32]).verifying_key();
    let did = "did:web:live.example";
    let resolution =
        resolution_with_ed25519_key(did, "did:web:live.example#runtime-1", &unlisted, false);
    let domain = trust_domain("auth.production");
    let policy = digest('b');
    let now = protocol_now();
    let store = arkret_identity::InMemoryVerifiedDidBindingStore::new(8);
    let accepted = binding_from_resolution(
        &resolution,
        domain.clone(),
        DidBindingPurpose::AccountBinding,
        policy.clone(),
        None,
        &high_risk_freshness(),
        now,
    )
    .expect("unlisted material remains governed by ordinary identity rules");
    store.accept(accepted).unwrap();
    let key = VerifiedDidBindingKey {
        did: Did::new(did.to_owned()).unwrap(),
        trust_domain: domain,
        purpose: DidBindingPurpose::AccountBinding,
        policy_digest: policy,
        verification_method: None,
    };
    assert!(store.get(&key, now).is_some());
}

// ------------------------------------------------------------------
// Field mapping
// ------------------------------------------------------------------

#[test]
fn resolution_fields_map_onto_the_shared_binding() {
    let now = protocol_now();
    let resolution = healthy_resolution("did:web:alice.example");
    let accepted = binding_from_resolution(
        &resolution,
        trust_domain("auth.production"),
        DidBindingPurpose::AccountBinding,
        digest('b'),
        None,
        &high_risk_freshness(),
        now,
    )
    .expect("binding builds");
    let binding = accepted.binding();

    assert_eq!(binding.did(), &Did::new("did:web:alice.example").unwrap());
    assert_eq!(binding.method(), "web");
    assert_eq!(binding.purpose(), DidBindingPurpose::AccountBinding);
    assert_eq!(binding.trust_domain(), &trust_domain("auth.production"));
    assert_eq!(binding.policy_digest(), &digest('b'));
    // key_log_head -> history_head
    assert_eq!(binding.history_head(), Some(digest('a').as_str()));
    // A bare did:web document supplies no method version.
    assert_eq!(binding.version_id(), None);
    // `did:web` publishes no history / version of its own, so the absent pin is
    // the terminal `method_unsupported`, not a resolver failure.
    assert_eq!(
        binding.limited_trust(),
        Some(arkret_identity::LimitedTrust {
            history_head_status: arkret_identity::PinState::Pinned,
            version_id_status: arkret_identity::PinState::MethodUnsupported,
        })
    );
    assert_eq!(binding.status(), DidBindingStatus::Active);
    // The profile is the single source of both instants, and the binding floors
    // them to canonical millisecond precision so the stored form and the value
    // in memory agree.
    let profile = high_risk_freshness();
    assert_eq!(
        binding.refresh_at(),
        profile.refresh_at(now).map(canonical_instant)
    );
    assert_eq!(
        binding.expires_at(),
        profile.expires_at(now).map(canonical_instant)
    );
    assert_eq!(
        binding.refresh_at(),
        Some(canonical_instant(now + HIGH_RISK_MAX_AGE))
    );
    assert_eq!(
        binding.expires_at(),
        Some(canonical_instant(now + HARD_EXPIRY))
    );
    // document_digest is recomputed from the pinned document by
    // `AcceptedDidBinding::new`, so this equality is not tautological.
    assert_eq!(
        binding.document_digest(),
        &arkret_identity::document_canonical_digest(accepted.document()).unwrap()
    );
}

#[test]
fn missing_history_head_records_the_wider_limited_trust_reason() {
    let now = protocol_now();
    let mut resolution = healthy_resolution("did:web:alice.example");
    resolution.key_log_head = None;
    let accepted = binding_from_resolution(
        &resolution,
        trust_domain("auth.production"),
        DidBindingPurpose::Service,
        digest('b'),
        None,
        &high_risk_freshness(),
        now,
    )
    .expect("binding builds");
    assert_eq!(
        accepted.binding().limited_trust(),
        Some(arkret_identity::LimitedTrust {
            history_head_status: arkret_identity::PinState::MethodUnsupported,
            version_id_status: arkret_identity::PinState::MethodUnsupported,
        })
    );
}

#[test]
fn every_identity_fact_rejection_maps_to_a_closed_status() {
    use DidResolutionIdentityFactRejection as R;
    for (rejection, expected) in [
        (None, DidBindingStatus::Active),
        (Some(R::CacheOnlyDegraded), DidBindingStatus::Stale),
        (Some(R::DegradedResolverState), DidBindingStatus::Stale),
        (Some(R::WebvhCacheTooStale), DidBindingStatus::Stale),
        (Some(R::WeakResolverEvidence), DidBindingStatus::Stale),
        (Some(R::DidWebFallback), DidBindingStatus::Quarantined),
        (
            Some(R::MissingWebvhHistoryEvidence),
            DidBindingStatus::Quarantined,
        ),
        (
            Some(R::ControllerProofUnverified),
            DidBindingStatus::Quarantined,
        ),
    ] {
        assert_eq!(status_for(rejection), expected, "rejection {rejection:?}");
    }
}

/// The §5.2 receipt digest for a resolution, so a test varies exactly one
/// input at a time.
fn evidence_digest_of(resolution: &DidResolution) -> Hash {
    evidence_receipt(resolution, &resolution.document)
        .expect("evidence receipt")
        .digest()
        .expect("receipt digests")
}

/// §5.2 fixes what the receipt commits to: the DID method and the digest of the
/// resolver's verified normalized document, plus the registered method-proof
/// rows. The two degenerate shapes other repositories shipped —
/// `evidence_digest == document_digest`, and `H(did ‖ constant)` — are not
/// reachable through this code path.
#[test]
fn the_evidence_digest_binds_the_method_and_the_pinned_document() {
    let resolution = healthy_resolution("did:web:alice.example");
    let document_digest = arkret_identity::document_canonical_digest(&resolution.document).unwrap();
    let base = evidence_digest_of(&resolution);

    assert_ne!(
        base, document_digest,
        "the evidence digest must never be the bare document digest"
    );
    assert_eq!(
        base,
        evidence_digest_of(&healthy_resolution("did:web:alice.example")),
        "the receipt digest is deterministic"
    );

    let mut other_document = healthy_resolution("did:web:alice.example");
    other_document.document.also_known_as = vec!["at://alice.example".to_owned()];
    assert_ne!(
        base,
        evidence_digest_of(&other_document),
        "a different pinned document must move the evidence digest"
    );

    let mut other_method = healthy_resolution("did:webvh:ztest:alice.example");
    other_method.document = document_for("did:webvh:ztest:alice.example");
    assert_ne!(
        base,
        evidence_digest_of(&other_method),
        "a different DID method must move the evidence digest"
    );
}

/// The transport that produced a resolution is **not** an evidence dimension.
///
/// Before the §5.2 canonical receipt, coauth mixed `source`,
/// `verified_local_binding` and `identity_fact_rejection` into its own digest
/// input. §5.2 rejects that: a receipt is what the resolver *verified*, and a
/// caller-chosen extension map is exactly how one document ended up with two
/// incompatible evidence digests. Degradation is carried by `status` (see
/// [`status_for`]) instead, which is a first-class acceptance field rather than
/// an opaque digest input — so this asserts the values now coincide.
#[test]
fn coauth_transport_dimensions_are_not_evidence_digest_inputs() {
    let base = healthy_resolution("did:web:alice.example");
    let mut different_source = healthy_resolution("did:web:alice.example");
    different_source.source = DidResolutionSource::DidWeb;
    let mut different_report = healthy_resolution("did:web:alice.example");
    different_report.method_evidence = serde_json::json!({"method": "did:web"});
    let mut degraded = healthy_resolution("did:web:alice.example");
    degraded.identity_fact_rejection = Some(DidResolutionIdentityFactRejection::CacheOnlyDegraded);

    let base_digest = evidence_digest_of(&base);
    assert_eq!(base_digest, evidence_digest_of(&different_source));
    assert_eq!(base_digest, evidence_digest_of(&different_report));
    assert_eq!(base_digest, evidence_digest_of(&degraded));

    // ...and the degradation is still recorded, on the acceptance itself.
    assert_eq!(
        status_for(degraded.identity_fact_rejection),
        DidBindingStatus::Stale
    );
}

/// §5.2 keeps `policy_digest` **out** of the evidence receipt: a binding carries
/// both digests side by side, and nesting one inside the other would couple
/// evidence invalidation to policy rotation. A policy revision still retires the
/// acceptance — through the store key, not through the evidence digest.
#[test]
fn the_policy_digest_is_not_nested_inside_the_evidence_receipt() {
    let now = arkret_canonical::Timestamp::now();
    let resolution = healthy_resolution("did:webvh:ztest:alice.example");
    let under_one_policy = binding_from_resolution(
        &resolution,
        trust_domain("auth.production"),
        DidBindingPurpose::Principal,
        digest('b'),
        None,
        &high_risk_freshness(),
        now,
    )
    .expect("binding builds");
    let under_another_policy = binding_from_resolution(
        &resolution,
        trust_domain("auth.production"),
        DidBindingPurpose::Principal,
        digest('c'),
        None,
        &high_risk_freshness(),
        now,
    )
    .expect("binding builds");

    assert_eq!(
        under_one_policy.binding().evidence_digest(),
        under_another_policy.binding().evidence_digest()
    );
    assert_ne!(
        under_one_policy.binding().key(),
        under_another_policy.binding().key(),
        "a policy revision must still retire the acceptance"
    );
}

/// The receipt is retained, not discarded after digesting: §5.2 makes
/// "auditable" mean "recomputable".
#[test]
fn the_retained_receipt_recomputes_the_evidence_digest() {
    let now = arkret_canonical::Timestamp::now();
    let accepted = stored_acceptance(now);
    assert_eq!(
        &accepted.evidence_receipt().digest().unwrap(),
        accepted.binding().evidence_digest()
    );
}

#[test]
fn did_key_local_resolution_is_never_stored_as_a_binding() {
    let now = protocol_now();
    let resolution = test_resolution(
        "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH",
        DidResolutionSource::DidKey,
        None,
        None,
        serde_json::json!({"resolver": "did_key", "verified_local_binding": false}),
    );
    let error = binding_from_resolution(
        &resolution,
        trust_domain("auth.production"),
        DidBindingPurpose::Controller,
        digest('b'),
        None,
        &high_risk_freshness(),
        now,
    )
    .expect_err("did:key echo must not become an authority-grade binding");
    assert!(matches!(error, DidBindingError::NotAuthorityGrade { .. }));
}

// ------------------------------------------------------------------
// Purpose / trust-domain isolation
// ------------------------------------------------------------------

#[test]
fn a_binding_accepted_for_one_purpose_does_not_serve_another() {
    let now = protocol_now();
    let store = DurableVerifiedDidBindingStore::new(16);
    let domain = trust_domain("auth.production");
    let policy = digest('b');
    let accepted = accept(
        &store,
        &healthy_resolution("did:web:alice.example"),
        DidBindingPurpose::AccountBinding,
        &domain,
        &policy,
        now,
    );

    let mut key = accepted.binding().key();
    assert!(accepted_binding(&store, &key, now).is_some());

    key.purpose = DidBindingPurpose::AdminAction;
    assert!(
        accepted_binding(&store, &key, now).is_none(),
        "an account-binding acceptance must not authorize an admin action"
    );
    key.purpose = DidBindingPurpose::Recovery;
    assert!(accepted_binding(&store, &key, now).is_none());
    key.purpose = DidBindingPurpose::OrganizationRegistry;
    assert!(accepted_binding(&store, &key, now).is_none());
}

#[test]
fn a_binding_accepted_in_one_trust_domain_does_not_serve_another() {
    let now = protocol_now();
    let store = DurableVerifiedDidBindingStore::new(16);
    let accepted = accept(
        &store,
        &healthy_resolution("did:webvh:ztest:alice.example"),
        DidBindingPurpose::Principal,
        &trust_domain("auth.production"),
        &digest('b'),
        now,
    );

    let mut key = accepted.binding().key();
    key.trust_domain = trust_domain("other.production");
    assert!(
        accepted_binding(&store, &key, now).is_none(),
        "a cross-trust-domain lookup must miss"
    );
}

#[test]
fn a_policy_change_retires_every_existing_binding() {
    let now = protocol_now();
    let store = DurableVerifiedDidBindingStore::new(16);
    let accepted = accept(
        &store,
        &healthy_resolution("did:webvh:ztest:alice.example"),
        DidBindingPurpose::Principal,
        &trust_domain("auth.production"),
        &digest('b'),
        now,
    );

    let mut key = accepted.binding().key();
    key.policy_digest = digest('c');
    assert!(accepted_binding(&store, &key, now).is_none());
}

// ------------------------------------------------------------------
// Rotation / deactivation / stale
// ------------------------------------------------------------------

#[test]
fn rotation_invalidation_clears_only_the_rotated_did() {
    let now = protocol_now();
    let store = DurableVerifiedDidBindingStore::new(16);
    let domain = trust_domain("auth.production");
    let policy = digest('b');
    let alice = accept(
        &store,
        &healthy_resolution("did:webvh:ztest:alice.example"),
        DidBindingPurpose::Principal,
        &domain,
        &policy,
        now,
    );
    let mallory = accept(
        &store,
        &healthy_resolution("did:webvh:ztest:mallory.example"),
        DidBindingPurpose::Principal,
        &domain,
        &policy,
        now,
    );

    assert_eq!(store.invalidate(&BindingInvalidation::for_did(did())), 1);
    assert!(accepted_binding(&store, &alice.binding().key(), now).is_none());
    assert!(
        accepted_binding(&store, &mallory.binding().key(), now).is_some(),
        "invalidating one DID must not clear another"
    );
    assert_eq!(mallory.binding().did(), &other_did());
}

#[test]
fn a_deactivated_binding_is_never_usable_even_for_ordinary_reads() {
    let now = protocol_now();
    let store = DurableVerifiedDidBindingStore::new(16);
    let accepted = accept(
        &store,
        &healthy_resolution("did:webvh:ztest:alice.example"),
        DidBindingPurpose::Principal,
        &trust_domain("auth.production"),
        &digest('b'),
        now,
    );
    let key = accepted.binding().key();
    store
        .accept(accepted.with_binding_status(DidBindingStatus::Deactivated))
        .expect("status update stores");

    assert!(
        accepted_binding(&store, &key, now).is_none(),
        "a deactivated binding must not back an ordinary read"
    );
}

#[test]
fn a_quarantined_resolution_is_stored_but_never_served() {
    let now = protocol_now();
    let store = DurableVerifiedDidBindingStore::new(16);
    let mut resolution = healthy_resolution("did:webvh:ztest:alice.example");
    resolution.identity_fact_rejection =
        Some(DidResolutionIdentityFactRejection::ControllerProofUnverified);
    let accepted = binding_from_resolution(
        &resolution,
        trust_domain("auth.production"),
        DidBindingPurpose::Principal,
        digest('b'),
        None,
        &high_risk_freshness(),
        now,
    )
    .expect("quarantined resolutions are still representable");
    assert_eq!(accepted.binding().status(), DidBindingStatus::Quarantined);
    store.accept(accepted.clone()).unwrap();

    assert!(accepted_binding(&store, &accepted.binding().key(), now).is_none());
    assert!(
        !accepted
            .binding()
            .is_usable_for_authority(&accepted_only_requirement(), now)
    );
    // Terminal, not merely unusable: `resolve_and_accept_binding` refuses
    // before reaching the resolver, so quarantine cannot be re-litigated (and
    // cannot be turned into an outbound-fetch amplifier) until `expires_at`.
    assert!(
        !is_refreshable(&store, &accepted.binding().key(), now),
        "a quarantined binding must not trigger another resolve"
    );
    assert!(
        is_refreshable(
            &store,
            &accepted.binding().key(),
            now + HARD_EXPIRY + jiff::SignedDuration::from_secs(1)
        ),
        "quarantine lifts at hard expiry so a fresh evaluation can happen"
    );
}

/// Mirrors the terminal-status gate inside `resolve_and_accept_binding`:
/// whether a miss would be followed by an actual resolver call.
fn is_refreshable(
    store: &dyn VerifiedDidBindingStore,
    key: &VerifiedDidBindingKey,
    now: Timestamp,
) -> bool {
    !store.get(key, now).is_some_and(|held| {
        matches!(
            held.binding().status(),
            DidBindingStatus::Deactivated | DidBindingStatus::Quarantined
        )
    })
}

#[test]
fn stale_is_readable_for_low_risk_but_rejected_by_high_risk_freshness() {
    let now = protocol_now();
    let store = DurableVerifiedDidBindingStore::new(16);
    let accepted = accept(
        &store,
        &healthy_resolution("did:webvh:ztest:alice.example"),
        DidBindingPurpose::Principal,
        &trust_domain("auth.production"),
        &digest('b'),
        now,
    );
    let key = accepted.binding().key();

    // Past `refresh_at`, before `expires_at`.
    let later = now + HIGH_RISK_MAX_AGE + jiff::SignedDuration::from_secs(1);
    let (hit, freshness) = store.get_with_freshness(&key, later);
    let hit = hit.expect("stale entries stay readable");
    assert!(matches!(freshness, BindingFreshness::Stale { .. }));
    assert_eq!(hit.binding().status(), DidBindingStatus::Stale);
    assert!(
        hit.binding()
            .is_usable_for_authority(&accepted_only_requirement(), later),
        "an ordinary read must not be blocked by TTL expiry (spec §5)"
    );
    assert!(
        !hit.binding()
            .is_usable_for_authority(&high_risk_freshness().requirement(), later),
        "a high-risk write must refresh or fail closed"
    );
}

#[test]
fn hard_expiry_makes_the_entry_disappear_for_readers() {
    let now = protocol_now();
    let store = DurableVerifiedDidBindingStore::new(16);
    let accepted = accept(
        &store,
        &healthy_resolution("did:webvh:ztest:alice.example"),
        DidBindingPurpose::Principal,
        &trust_domain("auth.production"),
        &digest('b'),
        now,
    );
    let key = accepted.binding().key();
    let later = now + HARD_EXPIRY + jiff::SignedDuration::from_secs(1);
    assert!(accepted_binding(&store, &key, later).is_none());
}

// ------------------------------------------------------------------
// "no repeated network fetch" contract
// ------------------------------------------------------------------

/// The authority path returns from the store — i.e. never reaches
/// `resolve_did_document` — while the acceptance is fresh, for every DID
/// method coauth resolves over the network (`did:web`, `did:plc` and the
/// delegated resolver).
#[test]
fn a_fresh_binding_hit_short_circuits_before_the_resolver() {
    let now = protocol_now();
    for (did, source) in [
        ("did:web:alice.example", DidResolutionSource::DidWeb),
        (
            "did:plc:z72i7hdynmk6r22z27h6tvur",
            DidResolutionSource::DidPlc,
        ),
        (
            "did:webvh:ztest:resolver.example:users:alice",
            DidResolutionSource::DelegatedResolver,
        ),
    ] {
        let store = DurableVerifiedDidBindingStore::new(16);
        let mut resolution = healthy_resolution(did);
        resolution.source = source;
        let accepted = accept(
            &store,
            &resolution,
            DidBindingPurpose::AccountBinding,
            &trust_domain("auth.production"),
            &digest('b'),
            now,
        );
        let key = accepted.binding().key();
        let freshness = high_risk_freshness().requirement();

        // Inside the window: reused, so `resolve_and_accept_binding` returns
        // at step 2 and performs no fetch.
        assert!(
            reusable_binding(&store, &key, &freshness, now).is_some(),
            "{did} should be reused without a resolver call"
        );
        assert!(
            reusable_binding(
                &store,
                &key,
                &freshness,
                now + HIGH_RISK_MAX_AGE - jiff::SignedDuration::from_secs(1)
            )
            .is_some()
        );

        // Past the refresh point: not reusable, so exactly one refresh follows.
        assert!(
            reusable_binding(
                &store,
                &key,
                &freshness,
                now + HIGH_RISK_MAX_AGE + jiff::SignedDuration::from_secs(1)
            )
            .is_none()
        );

        // An invalidation (rotation / deactivation / revocation) reads as a
        // miss immediately, again causing exactly one refresh.
        store.invalidate(&BindingInvalidation::for_did(
            accepted.binding().did().clone(),
        ));
        assert!(reusable_binding(&store, &key, &freshness, now).is_none());
    }
}

// Count calls structurally so test-only resolver transports are not treated as
// production network entry points, and fully qualified calls cannot bypass the guard.
fn production_resolution_calls(source: &str) -> usize {
    use syn::visit::Visit as _;

    struct Calls {
        count: usize,
    }

    fn test_only(attrs: &[syn::Attribute]) -> bool {
        attrs.iter().any(|attr| {
            attr.path().segments.last().is_some_and(|segment| segment.ident == "test")
                || (attr.path().is_ident("cfg")
                    && matches!(&attr.meta, syn::Meta::List(list) if list.tokens.to_string() == "test"))
        })
    }

    impl<'ast> syn::visit::Visit<'ast> for Calls {
        fn visit_file(&mut self, node: &'ast syn::File) {
            if !test_only(&node.attrs) {
                syn::visit::visit_file(self, node);
            }
        }

        fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
            if !test_only(&node.attrs) {
                syn::visit::visit_item_mod(self, node);
            }
        }

        fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
            if !test_only(&node.attrs) {
                syn::visit::visit_item_fn(self, node);
            }
        }

        fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
            if !test_only(&node.attrs) {
                syn::visit::visit_item_impl(self, node);
            }
        }

        fn visit_macro(&mut self, node: &'ast syn::Macro) {
            // Macro bodies remain part of the boundary scan even when their
            // DSL cannot be parsed as ordinary Rust expressions.
            let tokens: String = node
                .tokens
                .to_string()
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            self.count += tokens.matches(".resolve_did_document(").count()
                + tokens.matches("::resolve_did_document(").count();
            syn::visit::visit_macro(self, node);
        }

        fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
            if node.method == "resolve_did_document" {
                self.count += 1;
            }
            syn::visit::visit_expr_method_call(self, node);
        }

        fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
            if let syn::Expr::Path(path) = &*node.func
                && path
                    .path
                    .segments
                    .last()
                    .is_some_and(|segment| segment.ident == "resolve_did_document")
            {
                self.count += 1;
            }
            syn::visit::visit_expr_call(self, node);
        }
    }

    let parsed = syn::parse_file(source).expect("source must parse as Rust");
    let mut calls = Calls { count: 0 };
    calls.visit_file(&parsed);
    calls.count
}

/// The whole crate must funnel every network resolution through
/// [`resolve_and_accept_binding`]. If a handler ever calls
/// `resolve_did_document` directly again, this fails.
#[test]
fn resolve_did_document_is_called_in_exactly_one_place() {
    // The scanner still rejects method and fully qualified production calls,
    // while ignoring transports that can only be compiled for tests.
    assert_eq!(
        production_resolution_calls("fn f() { resolver.resolve_did_document(); }"),
        1
    );
    assert_eq!(
        production_resolution_calls("fn f() { Resolver::resolve_did_document(); }"),
        1
    );
    assert_eq!(
        production_resolution_calls("fn f() { transport!(resolver.resolve_did_document()); }"),
        1
    );
    assert_eq!(
        production_resolution_calls(
            "#[cfg(test)] mod fixtures { fn f() { resolver.resolve_did_document(); } }"
        ),
        0
    );
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut hits: Vec<String> = Vec::new();
    let mut stack = vec![root];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("backend src is readable") {
            let path = entry.expect("readable dir entry").path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            if path.extension().and_then(|ext| ext.to_str()) != Some("rs") {
                continue;
            }
            let text = std::fs::read_to_string(&path).expect("source file is UTF-8");
            for _ in 0..production_resolution_calls(&text) {
                hits.push(path.display().to_string());
            }
        }
    }
    assert_eq!(
        hits.len(),
        1,
        "resolve_did_document must only be invoked by \
         services::did_binding::resolve_and_accept_binding, found {hits:?}"
    );
    assert!(
        hits[0]
            .replace('\\', "/")
            .ends_with("services/did_binding.rs"),
        "unexpected call site: {}",
        hits[0]
    );
}

/// `primary_did_for_user` — the lookup behind every ordinary session /
/// account read — must keep serving only the persisted, verified principal
/// binding. It takes no `reqwest::Client` and performs no resolution, and this
/// pins that: an ordinary account read can never become an authority path.
#[test]
fn primary_did_for_user_never_resolves() {
    let source = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/services/did_resolver.rs"),
    )
    .expect("did_resolver.rs is readable");

    // The default implementation's body, from its signature to the closing
    // brace of the function (the next `    }` at method indentation).
    // `rfind`: the trait declaration comes first, the `impl` block after it.
    let start = source
        .rfind("    async fn primary_did_for_user(")
        .expect("default primary_did_for_user implementation exists");
    let body = &source[start..];
    let end = body
        .find("\n    fn delegated_resolver(")
        .expect("the implementation is followed by delegated_resolver");
    let body = &body[..end];

    for forbidden in [
        "resolve_did_document",
        "reqwest",
        "http_client",
        "did_binding::",
        "authority_document",
    ] {
        assert!(
            !body.contains(forbidden),
            "primary_did_for_user must not reference `{forbidden}`: an ordinary \
             account read must consume the persisted accepted binding only"
        );
    }
    assert!(
        body.contains("principal_did()"),
        "primary_did_for_user must read the persisted principal binding"
    );
}

#[test]
fn mirroring_a_purpose_copies_the_evidence_but_not_the_authority() {
    let now = protocol_now();
    let store = DurableVerifiedDidBindingStore::new(16);
    let source = accept(
        &store,
        &healthy_resolution("did:webvh:ztest:alice.example"),
        DidBindingPurpose::AccountBinding,
        &trust_domain("auth.production"),
        &digest('b'),
        now,
    );

    let mirrored = mirrored_acceptance(&source, DidBindingPurpose::Principal)
        .expect("mirroring succeeds")
        .expect("a different purpose yields a new acceptance");
    store.accept(mirrored).expect("store accepts");

    let mut principal_key = source.binding().key();
    principal_key.purpose = DidBindingPurpose::Principal;
    let mirrored = accepted_binding(&store, &principal_key, now).expect("principal read hits");

    // Same evidence, verbatim.
    assert_eq!(
        mirrored.binding().document_digest(),
        source.binding().document_digest()
    );
    assert_eq!(
        mirrored.binding().evidence_digest(),
        source.binding().evidence_digest()
    );
    assert_eq!(
        mirrored.binding().history_head(),
        source.binding().history_head()
    );
    assert_eq!(mirrored.binding().status(), source.binding().status());
    assert_eq!(
        mirrored.binding().expires_at(),
        source.binding().expires_at()
    );

    // Still no cross-purpose authority: a third purpose remains a miss.
    let mut admin_key = source.binding().key();
    admin_key.purpose = DidBindingPurpose::AdminAction;
    assert!(accepted_binding(&store, &admin_key, now).is_none());
}

#[test]
fn mirroring_never_upgrades_a_quarantined_acceptance() {
    let now = protocol_now();
    let store = DurableVerifiedDidBindingStore::new(16);
    let mut resolution = healthy_resolution("did:webvh:ztest:alice.example");
    resolution.identity_fact_rejection = Some(DidResolutionIdentityFactRejection::DidWebFallback);
    let source = binding_from_resolution(
        &resolution,
        trust_domain("auth.production"),
        DidBindingPurpose::AccountBinding,
        digest('b'),
        None,
        &high_risk_freshness(),
        now,
    )
    .expect("quarantined resolutions are representable");

    let mirrored = mirrored_acceptance(&source, DidBindingPurpose::Principal)
        .expect("mirroring succeeds")
        .expect("a different purpose yields a new acceptance");
    store.accept(mirrored).expect("store accepts");

    let mut principal_key = source.binding().key();
    principal_key.purpose = DidBindingPurpose::Principal;
    assert!(
        accepted_binding(&store, &principal_key, now).is_none(),
        "a quarantined acceptance must not become a readable principal binding"
    );
}

// ------------------------------------------------------------------
// Document round-trip
// ------------------------------------------------------------------

#[test]
fn did_document_round_trip_is_loss_free() {
    let original = document_for("did:web:alice.example");
    let serialized = serde_json::to_value(&original).expect("document serializes");
    let restored: W3cDidDocument =
        serde_json::from_value(serialized.clone()).expect("document deserializes");

    assert_eq!(
        serialized,
        serde_json::to_value(&restored).unwrap(),
        "pinning a document must not lose JWK / Multikey / service detail"
    );
    assert_eq!(
        arkret_identity::document_canonical_digest(&original).unwrap(),
        arkret_identity::document_canonical_digest(&restored).unwrap()
    );
}

// ------------------------------------------------------------------
// Policy digest
// ------------------------------------------------------------------

#[test]
fn policy_digest_is_deterministic_and_moves_with_the_policy() {
    let mut config = ArkretConfig::default();
    let base = policy_digest(&config).unwrap();
    assert_eq!(base, policy_digest(&config).unwrap());

    config.identity_registry = Some(coauth_config::IdentityRegistryConfig {
        resolver: "https://resolver.example/_arkret/root/identity/resolve"
            .parse()
            .unwrap(),
        proof_required_for_pairwise: false,
    });
    let with_resolver = policy_digest(&config).unwrap();
    assert_ne!(
        base, with_resolver,
        "a delegated resolver is both a new trust root and a wider method set"
    );

    // `proof_required_for_pairwise` is deliberately *not* a digest input: §5.3
    // fixes the base profile's three security-core members and gives unlisted
    // deployment switches nowhere to go but a registered profile of their own.
    // It used to ride in coauth's local extension map, which is exactly the
    // per-repo digest divergence the canonical snapshot exists to end.
    let mut flipped = config.clone();
    if let Some(registry) = flipped.identity_registry.as_mut() {
        registry.proof_required_for_pairwise = !registry.proof_required_for_pairwise;
    }
    assert_eq!(with_resolver, policy_digest(&flipped).unwrap());
}

/// The digest is the SDK's §5.3 snapshot, not a coauth-local recipe: the three
/// required security-core members under the one registered `base` profile, with
/// registered wire tokens rather than `Debug` spellings.
#[test]
fn the_policy_digest_is_the_shared_sdk_snapshot() {
    let config = ArkretConfig::default();
    let snapshot = policy_snapshot(&config).expect("policy is declarable");
    let value = snapshot.canonical_value();

    assert_eq!(
        value["kind"],
        serde_json::json!(arkret_identity::RESOLVER_POLICY_SNAPSHOT_KIND)
    );
    assert_eq!(
        value["policy_profile"],
        serde_json::json!(arkret_identity::BASE_RESOLVER_POLICY_PROFILE)
    );
    assert_eq!(value["fail_mode"], serde_json::json!("fail_closed"));
    assert_eq!(value["profile_policy"], serde_json::json!({}));
    // Native resolution capability is not principal-binding authority. The
    // base profile admits only active v1 web/key adapters; PLC remains an
    // external-claim resolver until an explicit interop profile widens this
    // snapshot. CAU-SPEC-02 keeps `did:webvh` out without delegation.
    assert_eq!(
        value["accepted_did_methods"],
        serde_json::json!(["did:key:", "did:web:"])
    );
    assert_eq!(snapshot.digest().unwrap(), policy_digest(&config).unwrap());
}

/// §5.3 refuses to declare an unrestricted method list: "any method" is a
/// fail-open policy a snapshot cannot honestly carry. A delegated resolver
/// therefore widens the declared set by exactly the method delegation exists
/// for, and that widening moves the digest.
#[test]
fn a_delegated_resolver_declares_webvh_rather_than_any_method() {
    let config = ArkretConfig {
        identity_registry: Some(coauth_config::IdentityRegistryConfig {
            resolver: "https://resolver.example/_arkret/root/identity/resolve"
                .parse()
                .unwrap(),
            proof_required_for_pairwise: false,
        }),
        ..ArkretConfig::default()
    };
    let snapshot = policy_snapshot(&config).expect("policy is declarable");
    assert_eq!(
        snapshot.accepted_did_methods(),
        ["did:key:", "did:web:", "did:webvh:"]
    );
    assert_eq!(
        snapshot.trust_roots(),
        ["https://resolver.example/_arkret/root/identity/resolve"]
    );
}

/// Switching the digest algorithm makes every previously stored acceptance
/// unreachable rather than unreadable: the lookup simply misses, no code path
/// panics, and the next authority call rebuilds the acceptance. This is the
/// expected upgrade behaviour, not a fault.
#[test]
fn an_acceptance_stored_under_an_older_policy_digest_misses_without_panicking() {
    let now = protocol_now();
    let store = DurableVerifiedDidBindingStore::new(16);
    let accepted = accept(
        &store,
        &healthy_resolution("did:webvh:ztest:alice.example"),
        DidBindingPurpose::Principal,
        &trust_domain("auth.production"),
        &digest('b'),
        now,
    );

    let mut under_new_algorithm = accepted.binding().key();
    under_new_algorithm.policy_digest = digest('c');
    assert!(accepted_binding(&store, &under_new_algorithm, now).is_none());
    // The stale entry is still addressable under its own (old) key, which is
    // what makes an explicit sweep possible.
    assert_eq!(
        store.invalidate(&BindingInvalidation::for_policy_digest(digest('b'))),
        1
    );
}

// ------------------------------------------------------------------
// Durable rows: key projection and tamper rejection
// ------------------------------------------------------------------

fn stored_acceptance(now: Timestamp) -> AcceptedDidBinding {
    binding_from_resolution(
        &healthy_resolution("did:webvh:ztest:alice.example"),
        trust_domain("auth.production"),
        DidBindingPurpose::Principal,
        digest('b'),
        None,
        &high_risk_freshness(),
        now,
    )
    .expect("binding builds")
}

/// Every one of the five `VerifiedDidBindingKey` dimensions reaches its own
/// column, and changing any one of them produces a different row key. §5
/// requires exact invalidation along each dimension, which is impossible if two
/// distinct keys collapse onto one row.
///
/// `version_id` is not among them: §5.2 makes it a product of the resolution, so
/// a caller cannot know it before the lookup, and keying on it made every lookup
/// miss and filed every rotation as a parallel row nobody could reach.
#[test]
fn all_five_key_dimensions_project_onto_distinct_columns() {
    let base = VerifiedDidBindingKey {
        did: did(),
        trust_domain: trust_domain("auth.production"),
        purpose: DidBindingPurpose::Principal,
        policy_digest: digest('b'),
        verification_method: None,
    };
    let columns = key_columns(&base);
    assert_eq!(columns.did, "did:webvh:ztest:alice.example");
    assert_eq!(columns.trust_domain, "ak:trust_domain:auth.production");
    assert_eq!(columns.purpose, "principal");
    assert_eq!(columns.policy_digest, digest('b').as_str());
    assert_eq!(columns.verification_method, None);

    let method =
        arkret_wire::DidUrl::new("did:webvh:ztest:alice.example#key-1".to_owned()).unwrap();
    /// A named single-dimension mutation of the binding key.
    type NamedKeyMutation = (&'static str, Box<dyn Fn(&mut VerifiedDidBindingKey)>);

    let variants: [NamedKeyMutation; 5] = [
        ("did", Box::new(|key| key.did = other_did())),
        (
            "trust_domain",
            Box::new(|key| key.trust_domain = trust_domain("other.production")),
        ),
        (
            "purpose",
            Box::new(|key| key.purpose = DidBindingPurpose::AdminAction),
        ),
        (
            "policy_digest",
            Box::new(|key| key.policy_digest = digest('c')),
        ),
        (
            "verification_method",
            Box::new(move |key| key.verification_method = Some(method.clone())),
        ),
    ];
    for (dimension, mutate) in variants {
        let mut variant = base.clone();
        mutate(&mut variant);
        assert_ne!(
            key_columns(&variant),
            columns,
            "changing `{dimension}` must produce a different row key"
        );
    }
}

#[test]
fn webvh_requires_both_verified_pins_and_never_uses_an_opaque_version() {
    let now = protocol_now();
    let accepted = stored_acceptance(now);
    assert_eq!(accepted.binding().version_id(), Some("2-QmHead"));
    assert_eq!(accepted.binding().limited_trust(), None);
    for missing_head in [true, false] {
        let mut resolution = healthy_resolution("did:webvh:ztest:alice.example");
        if missing_head {
            resolution.key_log_head = None;
        } else {
            resolution.closed_method_evidence = None;
            resolution.method_evidence["version_id"] = serde_json::json!("2-QmHead");
        }
        assert!(matches!(
            binding_from_resolution(
                &resolution,
                trust_domain("auth.production"),
                DidBindingPurpose::Principal,
                digest('b'),
                None,
                &high_risk_freshness(),
                now
            ),
            Err(DidBindingError::NotAuthorityGrade { .. })
        ));
    }
}

/// An untouched row decodes back into the same acceptance. Round-tripping is
/// not `==` on the document (`W3cDidDocument` rebuilds `raw_properties`), so the
/// invariant asserted here is the one that matters: the canonical digest and
/// the store key survive.
#[test]
fn an_untouched_row_decodes_back_into_the_same_acceptance() {
    let now = protocol_now();
    let accepted = stored_acceptance(now);
    let key = accepted.binding().key();
    let row = encode_row(&accepted).expect("row encodes");

    assert_eq!(row.key, key_columns(&key));
    assert_eq!(row.expires_at, accepted.binding().expires_at());
    assert_eq!(
        row.history_head.as_deref(),
        accepted.binding().history_head()
    );

    let decoded = decode_row(&key, row).expect("an untouched row decodes");
    assert_eq!(decoded.binding().key(), key);
    assert_eq!(
        decoded.binding().document_digest(),
        accepted.binding().document_digest()
    );
}

/// Tampering with a stored row must make the acceptance *disappear*, never
/// come back as trusted. Each case below edits exactly one thing.
#[test]
fn a_tampered_row_is_discarded_rather_than_trusted() {
    let now = protocol_now();
    let accepted = stored_acceptance(now);
    let key = accepted.binding().key();
    let pristine = encode_row(&accepted).expect("row encodes");

    // 1. The pinned document was edited: its canonical digest no longer equals the digest the
    //    binding recorded.
    let mut edited_document = pristine.clone();
    edited_document.accepted["document"]["verificationMethod"][0]["publicKeyMultibase"] =
        serde_json::json!("z6MkfXVRWQNbmDmzZTQ5JuBLTzHtGSCXhhYm8pLTfNfPnYzM");
    assert!(
        decode_row(&key, edited_document).is_none(),
        "an edited pinned document must be discarded"
    );

    // 2. The document was swapped for one belonging to another DID.
    let mut swapped_subject = pristine.clone();
    swapped_subject.accepted["document"]["id"] =
        serde_json::json!("did:webvh:ztest:mallory.example");
    assert!(
        decode_row(&key, swapped_subject).is_none(),
        "a document belonging to another DID must be discarded"
    );

    // 3. The acceptance was relocated by editing a key column — here, promoting a principal
    //    acceptance into an admin-action one.
    let mut relocated = pristine.clone();
    relocated.key.purpose = "admin_action".to_owned();
    assert!(
        decode_row(&key, relocated).is_none(),
        "a row whose key columns disagree with its payload must be discarded"
    );

    // 4. Same, along the trust-domain dimension.
    let mut cross_domain = pristine.clone();
    cross_domain.key.trust_domain = "ak:trust_domain:other.production".to_owned();
    assert!(
        decode_row(&key, cross_domain).is_none(),
        "a row moved into another trust domain must be discarded"
    );

    // 5. A structurally valid row that simply does not answer the key that was asked for.
    let mut other_key = key.clone();
    other_key.purpose = DidBindingPurpose::AdminAction;
    assert!(
        decode_row(&other_key, pristine.clone()).is_none(),
        "a row must not answer a key it was not filed under"
    );

    // 6. Unparseable payload.
    let mut garbage = pristine.clone();
    garbage.accepted = serde_json::json!({"binding": "not a binding"});
    assert!(decode_row(&key, garbage).is_none());

    // Control: the pristine row still decodes, so the cases above failed for
    // the reason under test and not because the fixture was already broken.
    assert!(decode_row(&key, pristine).is_some());
}

/// The conjunctive / never-catch-all semantics of `BindingInvalidation` survive
/// the projection onto columns. A selector that matched nothing in memory must
/// not become a table wipe in SQL.
#[test]
fn the_invalidation_selector_keeps_its_semantics_in_columns() {
    assert!(invalidation_columns(&BindingInvalidation::default()).is_empty());

    let selector = BindingInvalidation::for_did(did())
        .with_trust_domain(trust_domain("auth.production"))
        .with_purpose(DidBindingPurpose::Principal)
        .with_policy_digest(digest('b'))
        .with_history_head(digest('a').as_str().to_owned())
        .with_verification_method(
            arkret_wire::DidUrl::new("did:webvh:ztest:alice.example#key-1".to_owned()).unwrap(),
        );
    let columns = invalidation_columns(&selector);
    assert!(!columns.is_empty());
    assert_eq!(
        columns.did.as_deref(),
        Some("did:webvh:ztest:alice.example")
    );
    assert_eq!(
        columns.trust_domain.as_deref(),
        Some("ak:trust_domain:auth.production")
    );
    assert_eq!(columns.purpose.as_deref(), Some("principal"));
    assert_eq!(columns.policy_digest.as_deref(), Some(digest('b').as_str()));
    assert_eq!(columns.history_head.as_deref(), Some(digest('a').as_str()));
    assert_eq!(
        columns.verification_method.as_deref(),
        Some("did:webvh:ztest:alice.example#key-1")
    );
}

#[test]
fn principal_and_admin_action_purposes_reject_did_web() {
    let now = protocol_now();
    let web_resolution = healthy_resolution("did:web:alice.example");
    for purpose in [DidBindingPurpose::Principal, DidBindingPurpose::AdminAction] {
        let error = binding_from_resolution(
            &web_resolution,
            trust_domain("auth.production"),
            purpose,
            digest('b'),
            None,
            &high_risk_freshness(),
            now,
        )
        .unwrap_err();
        assert!(matches!(
            error,
            DidBindingError::UnsupportedMethodForPurpose { .. }
        ));
    }

    let account_binding = binding_from_resolution(
        &web_resolution,
        trust_domain("auth.production"),
        DidBindingPurpose::AccountBinding,
        digest('b'),
        None,
        &high_risk_freshness(),
        now,
    )
    .expect("AccountBinding remains constructible for did:web");
    let mirror_error =
        mirrored_acceptance(&account_binding, DidBindingPurpose::Principal).unwrap_err();
    assert!(matches!(
        mirror_error,
        DidBindingError::UnsupportedMethodForPurpose { .. }
    ));
}

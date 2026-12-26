use rand_chacha_10::ChaCha20Rng;
use rand_core_10::SeedableRng as _;

use super::*;

fn addr(value: &str) -> SocketAddr {
    value.parse().expect("test socket address must parse")
}

fn default_policy() -> ResolverEgressPolicy {
    ResolverEgressPolicy::from_config(&ArkretConfig::default())
}

#[test]
fn resolver_url_policy_rejects_internal_names_and_ip_literals() {
    let policy = default_policy();
    for raw in [
        "http://example.com/.well-known/did.json",
        "https://localhost/.well-known/did.json",
        "https://auth.internal/.well-known/did.json",
        "https://metadata.google.internal/.well-known/did.json",
        "https://127.0.0.1/.well-known/did.json",
        "https://10.0.0.1/.well-known/did.json",
        "https://[::1]/.well-known/did.json",
    ] {
        let url = Url::parse(raw).unwrap();
        assert!(
            matches!(
                policy.enforce_url_policy(&url),
                Err(DidResolveError::ForbiddenResolverUrl(_))
            ),
            "{raw} should be rejected"
        );
    }
}

#[test]
fn explicit_development_resolver_keeps_https_and_exact_loopback_targets() {
    let host = "coland-server1.localhost".to_owned();
    let policy = ResolverEgressPolicy {
        guard: crate::outbound_http::egress_guard(true, &[host]),
        require_pq_hybrid_tls: false,
    };
    let url = Url::parse("https://coland-server1.localhost/.well-known/did.jsonl").unwrap();
    policy.enforce_url_policy(&url).unwrap();
    policy
        .guard
        .lock_url_with(&url, "DID resolver test", |_host, _port| {
            Ok(vec![addr("127.0.0.1:443"), addr("[::1]:443")])
        })
        .unwrap();
    for addresses in [
        vec![addr("127.0.0.1:443"), addr("8.8.8.8:443")],
        vec![addr("10.0.0.1:443")],
        vec![addr("169.254.169.254:443")],
    ] {
        assert!(
            policy
                .guard
                .lock_url_with(&url, "DID resolver test", |_host, _port| Ok(addresses))
                .is_err()
        );
    }
    for raw in [
        "http://coland-server1.localhost/resolve",
        "https://unregistered.localhost/resolve",
        "https://resolver.example/resolve",
    ] {
        assert!(
            policy
                .enforce_url_policy(&Url::parse(raw).unwrap())
                .is_err()
        );
    }
    assert!(default_policy().enforce_url_policy(&url).is_err());
}

#[test]
fn shared_resolver_guard_rejects_private_and_rebinding_targets() {
    let url = Url::parse("https://resolver.example/resolve").unwrap();
    for addrs in [
        vec![addr("10.0.0.1:443")],
        vec![addr("169.254.169.254:443")],
        vec![addr("100.64.0.1:443")],
        vec![addr("[fc00::1]:443")],
        vec![addr("8.8.8.8:443"), addr("192.168.1.10:443")],
    ] {
        assert!(
            default_policy()
                .guard
                .lock_url_with(&url, "DID resolver test", |_host, _port| Ok(addrs))
                .is_err()
        );
    }
}

#[test]
fn shared_resolver_guard_accepts_public_addresses() {
    let url = Url::parse("https://resolver.example/resolve").unwrap();
    default_policy()
        .guard
        .lock_url_with(&url, "DID resolver test", |_host, _port| {
            Ok(vec![
                addr("8.8.8.8:443"),
                addr("[2001:4860:4860::8888]:443"),
            ])
        })
        .expect("public resolver addresses should be accepted");
}

#[test]
fn configured_trusted_hosts_are_the_only_loopback_widening() {
    let config = ArkretConfig {
        stations: vec![coauth_config::StationConfig {
            name: "coland-alpha".to_owned(),
            endpoint: "https://coland-alpha.local.host/".parse().unwrap(),
            internal_authority_shared_secret: None,
            trust_domain: None,
        }],
        ..ArkretConfig::default()
    };
    let policy = ResolverEgressPolicy::from_config(&config);
    let trusted = Url::parse("https://coland-alpha.local.host/webvh/service/did.jsonl").unwrap();

    policy
        .enforce_url_policy(&trusted)
        .expect("a configured trusted host passes the URL policy");
    policy
        .guard
        .lock_url_with(&trusted, "DID resolver test", |_host, _port| {
            Ok(vec![addr("127.0.0.1:443")])
        })
        .expect("a configured trusted host may resolve wholly to loopback");

    assert!(
        policy
            .enforce_url_policy(&Url::parse("http://coland-alpha.local.host/resolve").unwrap())
            .is_err(),
        "HTTPS stays mandatory even for configured trusted hosts"
    );
    assert!(
        policy
            .guard
            .lock_url_with(&trusted, "DID resolver test", |_host, _port| {
                Ok(vec![addr("8.8.8.8:443"), addr("127.0.0.1:443")])
            })
            .is_err(),
        "mixed public+loopback answers stay rejected"
    );
    let unregistered = Url::parse("https://coland-beta.local.host/resolve").unwrap();
    assert!(
        policy
            .guard
            .lock_url_with(&unregistered, "DID resolver test", |_host, _port| {
                Ok(vec![addr("127.0.0.1:443")])
            })
            .is_err(),
        "an unregistered loopback-resolving host stays rejected"
    );
    assert!(
        policy
            .enforce_url_policy(&Url::parse("https://127.0.0.1/resolve").unwrap())
            .is_err(),
        "IP literals are never widened"
    );
}

#[test]
fn degraded_and_weak_webvh_evidence_is_not_an_authority_grade_did_fact() {
    let did = "did:webvh:ztest:resolver.example:users:alice";
    for (evidence, expected) in [
        (
            serde_json::json!({"degraded": true}),
            DidResolutionIdentityFactRejection::CacheOnlyDegraded,
        ),
        (
            serde_json::json!({"fallback_to_did_web": true}),
            DidResolutionIdentityFactRejection::DidWebFallback,
        ),
        (
            serde_json::json!({"method": "did:web", "history_evidence_kind": "none"}),
            DidResolutionIdentityFactRejection::DidWebFallback,
        ),
        (
            serde_json::json!({"method": "did:webvh", "history_evidence_kind": "none"}),
            DidResolutionIdentityFactRejection::MissingWebvhHistoryEvidence,
        ),
        (
            serde_json::json!({"controller_proof": {"verified": false}}),
            DidResolutionIdentityFactRejection::ControllerProofUnverified,
        ),
        (
            serde_json::json!({"cached_evidence_age_ms": 7 * 24 * 60 * 60 * 1000_u64 + 1}),
            DidResolutionIdentityFactRejection::WebvhCacheTooStale,
        ),
        (
            serde_json::json!({"resolver_assurance": "read_only_cache"}),
            DidResolutionIdentityFactRejection::WeakResolverEvidence,
        ),
    ] {
        assert_eq!(identity_fact_rejection_for(did, &evidence), Some(expected));
    }
}

#[test]
fn healthy_webvh_evidence_can_back_identity_facts() {
    let did = "did:webvh:ztest:resolver.example:users:alice";
    let evidence = serde_json::json!({
        "method": "did:webvh",
        "history_evidence_kind": "webvh_key_log",
        "controller_proof_verified": true,
        "cached_evidence_age_ms": 60_000
    });

    assert_eq!(identity_fact_rejection_for(did, &evidence), None);
}

#[test]
fn resolver_history_head_is_typed_and_invalid_values_fail_closed() {
    let digest = format!("sha256:{}", "a".repeat(64));
    let parsed = parse_key_log_head(&serde_json::json!({"key_log_head": digest}))
        .expect("canonical history head should parse")
        .expect("history head should be present");
    assert_eq!(parsed.to_string(), format!("sha256:{}", "a".repeat(64)));

    for body in [
        serde_json::json!({"key_log_head": ""}),
        serde_json::json!({"key_log_head": 1}),
    ] {
        assert!(matches!(
            parse_key_log_head(&body),
            Err(DidResolveError::BadResolverResponse(_))
        ));
    }
}

#[test]
fn verified_webvh_history_resolves_the_key_document_as_of_receipt_time() {
    let did =
        arkret_identifiers::Did::new("did:webvh:z6mkfixture:principal.example".to_owned()).unwrap();
    let old_time = arkret_canonical::Timestamp::from_utc_calendar(2026, 8, 8, 10, 0, 0).unwrap();
    let rotated_time =
        arkret_canonical::Timestamp::from_utc_calendar(2026, 8, 8, 11, 0, 0).unwrap();
    let document = |key: &str| {
        serde_json::json!({
            "id": did,
            "verificationMethod": [{
                "id": format!("{}#{key}", did),
                "type": "JsonWebKey2020",
                "controller": did,
                "publicKeyJwk": {"kty":"OKP","crv":"Ed25519","x":"11qYAYdk9JtJ7w"}
            }],
            "assertionMethod": [format!("{}#{key}", did)]
        })
    };
    let verified = arkret_identity::VerifiedDidWebvhLog {
        raw_entries: Vec::new(),
        entries: vec![
            arkret_identity::DidWebvhLogEntry {
                version_id: "1-old".to_owned(),
                version_created_at: old_time,
                parameters: serde_json::json!({}),
                state: document("old"),
                proof: Vec::new(),
            },
            arkret_identity::DidWebvhLogEntry {
                version_id: "2-new".to_owned(),
                version_created_at: rotated_time,
                parameters: serde_json::json!({}),
                state: document("new"),
                proof: Vec::new(),
            },
        ],
        head_version_id: "2-new".to_owned(),
        head_state: document("new"),
        active_update_keys: Vec::new(),
    };

    let old = verified_webvh_document_at(
        &did,
        &verified,
        old_time + jiff::SignedDuration::from_mins(30),
    )
    .unwrap();
    assert!(crate::handlers::arkret::has_assertion_method(
        &old,
        &format!("{did}#old"),
    ));
    let current = verified_webvh_document_at(&did, &verified, rotated_time).unwrap();
    assert!(crate::handlers::arkret::has_assertion_method(
        &current,
        &format!("{did}#new"),
    ));
    assert!(
        verified_webvh_document_at(
            &did,
            &verified,
            old_time - jiff::SignedDuration::from_millis(1)
        )
        .is_err()
    );

    let mut retired = verified;
    retired.entries.last_mut().unwrap().parameters = serde_json::json!({"deactivated": true});
    assert!(verified_webvh_document_at(&did, &retired, old_time).is_ok());
    assert!(verified_webvh_document_at(&did, &retired, rotated_time).is_err());
}

#[test]
fn historical_service_history_accepts_service_authority_keys() {
    let endpoint = Url::parse("https://principal.example/").unwrap();
    let mut rng = ChaCha20Rng::from_seed([7; 32]);
    let prepared = arkret_signatures::webvh::prepare_service_inception(
        &mut rng,
        &arkret_signatures::webvh::ServiceInceptionInput {
            principal_endpoint: &endpoint,
            local_id: "service",
            also_known_as: &[],
            version_created_at: arkret_canonical::Timestamp::from_utc_calendar(
                2026, 8, 18, 0, 0, 0,
            )
            .unwrap(),
            did_key_fragment: Some("account-authority"),
        },
    )
    .unwrap();
    let did = arkret_identifiers::Did::new(prepared.did.clone()).unwrap();
    let history = serde_json::to_vec(&prepared.log_entry).unwrap();

    assert!(
        arkret_identity::verify_did_webvh_v1_log_bytes(&did, &history).is_err(),
        "the human-principal profile must reject service authority keys"
    );
    let candidate = serde_json::json!({"versionId": "2-unpublished", "proof":[{}]});
    let entries = [serde_json::to_value(&prepared.log_entry).unwrap()];
    let records = [candidate];
    let observed =
        arkret_identity::verify_did_webvh_v1_online_witness_records(&did, &entries, &records)
            .unwrap();
    assert!(observed.matched_witness_records.is_empty());
    assert!(
        arkret_identity::verify_did_webvh_v1_chain_and_witness_records(&did, &entries, &records)
            .is_err()
    );
    let verified = arkret_identity::verify_did_webvh_v1_online_history_bytes(&did, &history, None)
        .unwrap()
        .log;
    let document = verified_webvh_document_at(
        &did,
        &verified,
        arkret_canonical::Timestamp::from_utc_calendar(2026, 8, 18, 0, 0, 1).unwrap(),
    )
    .unwrap();

    assert_eq!(document.id.as_str(), did.as_str());
    assert!(
        crate::handlers::arkret::find_verification_method(
            &document,
            &format!("{}#account-authority", did.as_str()),
        )
        .is_some()
    );
    assert!(crate::handlers::arkret::has_assertion_method(
        &document,
        &format!("{}#account-authority", did.as_str()),
    ));

    let resolution = native_webvh_resolution(&did, &verified).unwrap();
    assert_eq!(resolution.source, DidResolutionSource::DidWebvh);
    let pins = resolution.closed_method_evidence.unwrap();
    assert_eq!(pins.version_id.as_str(), verified.head_version_id);
    assert_eq!(
        resolution.key_log_head.unwrap().as_str(),
        arkret_canonical::canonical_sha256(&prepared.log_entry).unwrap(),
    );
    let mut damaged = verified;
    damaged.raw_entries[0]["versionId"] = serde_json::json!("1-other");
    assert!(native_webvh_resolution(&did, &damaged).is_err());
    damaged.raw_entries.clear();
    assert!(native_webvh_resolution(&did, &damaged).is_err());
}

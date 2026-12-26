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
    let url = Url::parse("https://coland-server1.localhost/_arkret/root/identity/resolve").unwrap();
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
            embedded_webvh_registration_bearer: None,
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
fn sdk_identity_resolve_response_preserves_method_evidence() {
    let did = "did:webvh:ztest:resolver.example:users:alice";
    let url = Url::parse("https://resolver.example/_arkret/root/identity/resolve").unwrap();
    let body = serde_json::json!({
        "did_document": {
            "did": did,
            "document": {
                "id": did,
                "verificationMethod": []
            }
        },
        "method_evidence": {
            "method": "did:webvh",
            "resolver_state": "webvh_cache_only_degraded",
            "cached_evidence_age_ms": 1200
        }
    });

    let (document, evidence, closed_evidence) =
        parse_resolution_response(did, &url, DidResolutionSource::DelegatedResolver, body)
            .expect("SDK response should parse");

    assert_eq!(document.id.as_str(), did);
    assert!(closed_evidence.is_none());
    assert_eq!(
        evidence["resolver_state"],
        serde_json::json!("webvh_cache_only_degraded")
    );
    assert_eq!(
        identity_fact_rejection_for(did, &evidence),
        Some(DidResolutionIdentityFactRejection::DegradedResolverState)
    );
}

fn resolver_config(host: &str) -> ArkretConfig {
    let station = |name: &str, host: &str| coauth_config::StationConfig {
        name: name.to_owned(),
        endpoint: format!("https://{host}/").parse().unwrap(),
        internal_authority_shared_secret: None,
        embedded_webvh_registration_bearer: None,
        trust_domain: Some(format!("ak:trust_domain:{host}")),
    };
    ArkretConfig {
        owning_station: Some("home".into()),
        stations: vec![
            station("home", "home-resolver.example"),
            station("registry", host),
        ],
        runtime_owning_station_identity: coauth_config::RuntimeOwningStationIdentity::fixture(
            "did:web:home-resolver.example",
        ),
        trust_domain: Some("ak:trust_domain:home-resolver.example".into()),
        identity_registry: Some(coauth_config::IdentityRegistryConfig {
            resolver: format!("https://{host}/_arkret/root/identity/resolve")
                .parse()
                .unwrap(),
            proof_required_for_pairwise: false,
        }),
        ..ArkretConfig::default()
    }
}

#[test]
fn delegated_resolver_rejects_mismatched_or_ambiguous_endpoints() {
    let mut config = resolver_config("route-resolver.example");
    let policy = ResolverEgressPolicy::from_config(&config);
    for url in [
        "https://unregistered.example/_arkret/root/identity/resolve",
        "https://route-resolver.example:9443/_arkret/root/identity/resolve",
        "https://route-resolver.example/unregistered/_arkret/root/identity/resolve",
        "https://route-resolver.example/_arkret/root/identity/resolve?extra=1",
        "https://route-resolver.example/_arkret/root/identity/resolve#other",
        "https://route-resolver.example/_arkret/root/identity/did-operations",
    ] {
        config.identity_registry.as_mut().unwrap().resolver = url.parse().unwrap();
        assert!(
            matches!(
                delegated_resolver_target(&config, &policy),
                Err(DidResolveError::ForbiddenResolverUrl(_))
            ),
            "{url}"
        );
    }
    let mut config = resolver_config("route-resolver.example");
    config.stations[1].endpoint.set_path("/registry/");
    assert!(delegated_resolver_target(&config, &policy).is_err());
    config
        .identity_registry
        .as_mut()
        .unwrap()
        .resolver
        .set_path("/registry/_arkret/root/identity/resolve");
    assert!(delegated_resolver_target(&config, &policy).is_ok());
    config.stations.push(config.stations[1].clone());
    assert!(delegated_resolver_target(&config, &policy).is_err());
}

#[test]
fn delegated_resolver_requires_destination_pin_and_signer() {
    let config = resolver_config("unverified-resolver.example");
    let (_, target) = delegated_resolver_target(&config, &default_policy()).unwrap();
    let client = reqwest::Client::new();
    let empty = Keyring::new(coauth_keyring::JsonWebKeySet::new(Vec::new()));
    let build = || {
        delegated_resolver_request(
            &client,
            &config,
            target,
            &empty,
            "did:webvh:ztest:resolver.example:users:alice",
            Vec::new(),
        )
    };
    assert!(matches!(
        build(),
        Err(DidResolveError::ForbiddenResolverUrl(_))
    ));
    crate::services::station_trust::shared().insert_for_test(
        &target.endpoint,
        "ak:did_core:web:unverified-resolver.example",
    );
    assert!(matches!(
        build(),
        Err(DidResolveError::BadResolverResponse(_))
    ));
}

#[test]
fn delegated_resolver_signs_the_exact_canonical_post_for_each_evidence_mode() {
    use arkret_signatures::http_signature::{
        HttpSignatureScenario, SignatureVerificationPolicy, verify_signed_http_message,
    };
    use coauth_keyring::{ACCOUNT_AUTHORITY_KEY_ID, JsonWebKey, JsonWebKeySet, PrivateKey};
    use rand_chacha::rand_core::SeedableRng;

    let did = "did:webvh:ztest:resolver.example:users:alice";
    let config = resolver_config("signed-resolver.example");
    let (url, target) = delegated_resolver_target(&config, &default_policy()).unwrap();
    let destination = "ak:did_core:web:signed-resolver.example";
    crate::services::station_trust::shared().insert_for_test(&target.endpoint, destination);
    let mut rng = rand_chacha::ChaChaRng::seed_from_u64(7);
    let key =
        JsonWebKey::new(PrivateKey::generate_ed25519(&mut rng)).with_kid(ACCOUNT_AUTHORITY_KEY_ID);
    let keyring = Keyring::new(JsonWebKeySet::new(vec![key]));
    let signer = crate::arkret_key_bridge::sdk_signing_key_from_seed_bytes(
        &keyring.account_authority_seed().unwrap(),
    );
    let policy = SignatureVerificationPolicy::for_scenario(
        HttpSignatureScenario::ServiceToServiceV1,
        &[
            "content-digest",
            "source-trust-domain",
            "destination-trust-domain",
        ],
    )
    .unwrap();
    let client = reqwest::Client::new();
    for (requested, expected) in [
        (Vec::new(), serde_json::json!({"did": did})),
        (
            vec![arkret_models_identity::IdentityMethodEvidenceKind::DidWebvh],
            serde_json::json!({"did": did, "requested_evidence_kinds": ["did_webvh"]}),
        ),
    ] {
        let request =
            delegated_resolver_request(&client, &config, target, &keyring, did, requested)
                .unwrap()
                .build()
                .unwrap();
        assert_eq!(request.method(), reqwest::Method::POST);
        assert_eq!(request.url(), url);
        let headers = request.headers();
        assert!(!headers.contains_key("arkret-operation"));
        assert!(!headers.contains_key("authorization"));
        assert_eq!(
            headers["source-service-id"],
            "ak:did_core:web:home-resolver.example"
        );
        assert_eq!(headers["destination-service-id"], destination);
        assert_eq!(
            headers["source-trust-domain"],
            "ak:trust_domain:home-resolver.example"
        );
        assert_eq!(
            headers["destination-trust-domain"],
            "ak:trust_domain:signed-resolver.example"
        );
        assert!(
            headers["signature-input"]
                .to_str()
                .unwrap()
                .contains("did:web:home-resolver.example#account-authority")
        );
        let bytes = request.body().and_then(reqwest::Body::as_bytes).unwrap();
        assert_eq!(
            bytes,
            arkret_canonical::canonical_json_bytes(&expected).unwrap()
        );
        verify_signed_http_message(
            "POST",
            url.as_str(),
            "signed-resolver.example",
            url.path(),
            headers
                .iter()
                .map(|(k, v)| (k.as_str(), v.to_str().unwrap())),
            bytes,
            &signer.verifying_key(),
            &policy,
            arkret_canonical::Timestamp::now().as_second(),
        )
        .expect("the AA signature must bind the target, domains and exact request body");
    }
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
fn external_registration_requires_the_entire_trusted_non_self_threshold() {
    let set = arkret_identity::VerifiedDidWebvhWitnessSet {
        version_id: "2-published".into(),
        threshold: 2,
        verified_witnesses: vec!["did:key:A".into(), "did:key:B".into()],
    };
    let mut config = ArkretConfig {
        deployment_profile: coauth_config::DeploymentProfileConfig::SmallTeam,
        registration_trusted_witnesses: set.verified_witnesses.clone(),
        ..Default::default()
    };
    let sets = std::slice::from_ref(&set);
    let check = |config: &ArkretConfig, external, key: &str| {
        require_registration_witnesses(sets, "2-published", config, external, &[key.to_string()])
    };
    assert!(check(&config, true, "C").is_ok());
    assert!(check(&config, true, "B").is_err());
    config.registration_trusted_witnesses.pop();
    assert!(check(&config, true, "C").is_err());
    assert!(check(&config, false, "B").is_ok());
}

#[test]
fn published_registration_checks_organization_coverage_and_terminal_policy() {
    let mut set = arkret_identity::VerifiedDidWebvhWitnessSet {
        version_id: "2-head".into(),
        threshold: 1,
        verified_witnesses: vec!["did:key:A".into(), "did:key:B".into()],
    };
    let mut config = ArkretConfig {
        registration_trusted_witnesses: set.verified_witnesses.clone(),
        ..Default::default()
    };
    let check =
        |sets: &[arkret_identity::VerifiedDidWebvhWitnessSet], config: &ArkretConfig, external| {
            require_registration_witnesses(sets, "2-head", config, external, &["C".into()])
        };
    let sets = std::slice::from_ref(&set);
    for external in [true, false] {
        let err = check(sets, &config, external).unwrap_err();
        assert!(
            err.to_string()
                .contains("webvh_witness_controlling_organization_unverified")
        );
    }
    config
        .registration_witness_organizations
        .insert("did:key:A".into(), "did:webvh:zFirst:old.example".into());
    config
        .registration_witness_organizations
        .insert("did:key:B".into(), "did:webvh:zFirst:new.example".into());
    assert!(check(sets, &config, true).is_err());
    config
        .registration_witness_organizations
        .insert("did:key:B".into(), "did:webvh:zSecond:new.example".into());
    check(sets, &config, true).unwrap();
    check(sets, &config, false).unwrap();
    let mut initial = set.clone();
    initial.version_id = "1-old".into();
    initial.verified_witnesses.pop();
    assert!(
        check(&[initial, set.clone()], &config, true)
            .unwrap_err()
            .to_string()
            .contains("webvh_witness_threshold_not_met")
    );
    set.version_id = "1-old".into();
    assert!(
        check(&[set], &config, false)
            .unwrap_err()
            .to_string()
            .contains("webvh_witness_proofs_unavailable")
    );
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
}

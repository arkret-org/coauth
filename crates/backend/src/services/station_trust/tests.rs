use super::*;

fn server(endpoint: &str) -> StationConfig {
    StationConfig {
        name: "coland".to_owned(),
        endpoint: Url::parse(endpoint).unwrap(),
        internal_authority_shared_secret: None,
        embedded_webvh_registration_bearer: None,
        trust_domain: None,
    }
}

#[test]
fn verified_cached_enrollment_is_the_only_audience_source() {
    let resolver = StationTrustResolver::new();
    let endpoint = "https://local.host/";
    resolver.insert_for_test(
        &Url::parse(endpoint).unwrap(),
        "ak:did_core:webvh:persisted",
    );
    let server = server(endpoint);
    assert_eq!(
        effective_audience(&server, &resolver)
            .as_ref()
            .map(DidCoreId::as_str),
        Some("ak:did_core:webvh:persisted"),
    );
}

#[test]
fn missing_pin_in_both_layers_fails_closed() {
    let resolver = StationTrustResolver::new();
    let server = server("https://local.host/");
    assert_eq!(effective_audience(&server, &resolver), None);
}

#[test]
fn canonical_endpoint_key_ignores_trailing_slash() {
    assert_eq!(
        canonical_endpoint_key(&Url::parse("https://local.host/").unwrap()),
        canonical_endpoint_key(&Url::parse("https://local.host").unwrap()),
    );
}

#[test]
fn cached_pin_expires_at_maximum_trusted_age() {
    let resolver = StationTrustResolver::new();
    let endpoint = Url::parse("https://local.host/").unwrap();
    let verified_at = Instant::now();
    resolver.write_pin(
        &endpoint,
        DidCoreId::new("ak:did_core:webvh:persisted".to_owned()).unwrap(),
        verified_at,
        PinWrite::Verified,
    );

    let before_expiry = (verified_at + MAX_TRUSTED_AUDIENCE_AGE)
        .checked_sub(Duration::from_nanos(1))
        .unwrap();
    assert!(resolver.resolve_at(&endpoint, before_expiry).is_some());
    assert_eq!(
        resolver.resolve_at(&endpoint, verified_at + MAX_TRUSTED_AUDIENCE_AGE),
        None
    );
}

/// A target change MUST go through an explicit rebinding; an endpoint that
/// starts presenting a different identity never silently takes over the
/// pin an ordinary verification refreshes.
#[test]
fn changed_station_identity_keeps_the_pin_until_an_explicit_rebinding() {
    let resolver = StationTrustResolver::new();
    let endpoint = Url::parse("https://local.host/").unwrap();
    let pinned = DidCoreId::new("ak:did_core:webvh:pinned".to_owned()).unwrap();
    let replacement = DidCoreId::new("ak:did_core:webvh:replacement".to_owned()).unwrap();
    let at = Instant::now();

    resolver.write_pin(&endpoint, pinned.clone(), at, PinWrite::Verified);
    resolver.write_pin(&endpoint, replacement.clone(), at, PinWrite::Verified);
    assert_eq!(resolver.resolve_at(&endpoint, at), Some(pinned));

    resolver.write_pin(&endpoint, replacement.clone(), at, PinWrite::Rebound);
    assert_eq!(resolver.resolve_at(&endpoint, at), Some(replacement));
}

#[test]
fn anti_rollback_accepts_monotone_history() {
    check_anti_rollback("sha256:aa", "1-aa", "sha256:bb", "2-bb").unwrap();
    check_anti_rollback("sha256:aa", "1-aa", "sha256:aa", "1-aa").unwrap();
}

#[test]
fn anti_rollback_rejects_regression() {
    assert!(check_anti_rollback("sha256:bb", "2-bb", "sha256:aa", "1-aa").is_err());
    // Same sequence with a different head is a fork, not progress.
    assert!(check_anti_rollback("sha256:aa", "1-aa", "sha256:cc", "1-cc").is_err());
}

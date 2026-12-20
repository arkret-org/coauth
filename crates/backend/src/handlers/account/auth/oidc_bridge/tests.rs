use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request as WiremockRequest, ResponseTemplate};

use super::*;

const TEST_PRINCIPAL_ID: &str = "ak:did_core:webvh:scid:local.host";
const TEST_PRINCIPAL_DID: &str = "did:webvh:scid:local.host:webvh:01k";
const TEST_DEVICE_ID: &str = "ak:device:01964137-0000-7000-8000-000000000001";
const TEST_OPERATION_BEARER: &str = "account-operation-secret";
const ACCOUNT_REGISTER_PATH: &str = arkret_deployment_contracts::ACCOUNT_PROJECTION_PATH;

fn test_principal() -> VerifiedPrincipalIdentity {
    let principal_id = DidCoreId::new(TEST_PRINCIPAL_ID).unwrap();
    VerifiedPrincipalIdentity {
        principal_id,
        did: Did::new(TEST_PRINCIPAL_DID).unwrap(),
    }
}

fn wire_error(code: &str, message: &str) -> arkret_wire::problem_details::Problem {
    arkret_wire::problem_details::Problem::new(code, 409, message)
}

fn request_json(request: &WiremockRequest) -> serde_json::Value {
    serde_json::from_slice(&request.body).unwrap_or(serde_json::Value::Null)
}

fn request_has_bearer(expected: &'static str) -> impl Fn(&WiremockRequest) -> bool {
    move |request| {
        request
            .headers
            .get("authorization")
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value == format!("Bearer {expected}"))
    }
}

#[test]
fn returned_nonce_validation_is_exact() {
    assert!(validate_returned_nonce(Some("nonce"), "nonce").is_ok());
    // Mismatch and missing both reject with a generic message; the recorded
    // nonce value is an internal binding secret (COA-SEC-04) and MUST NOT be
    // echoed into the client-facing error (it is only logged at debug).
    let error = validate_returned_nonce(Some("other"), "nonce").unwrap_err();
    assert!(error.contains("nonce mismatch"));
    assert!(!error.contains("other"));
    let error = validate_returned_nonce(None, "nonce").unwrap_err();
    assert!(error.contains("nonce mismatch"));
}

#[test]
fn account_handoff_auth_allows_only_explicit_recovery_policy() {
    use crate::services::account_handoff::recovery_candidate_status_allowed as allows;
    for reactivation in [false, true] {
        for restricted in [false, true] {
            assert!(allows(AccountStatus::Active, reactivation, restricted));
            assert!(!allows(
                AccountStatus::ErasurePending,
                reactivation,
                restricted
            ));
            assert_eq!(
                allows(AccountStatus::Deactivated, reactivation, restricted),
                reactivation || restricted
            );
            for status in [
                AccountStatus::Locked,
                AccountStatus::Suspended,
                AccountStatus::SoftLoggedOut,
            ] {
                assert_eq!(allows(status, reactivation, restricted), restricted);
            }
        }
    }
    assert!(!coauth_config::ArkretConfig::default().allow_recovery_reactivation);
    assert!(!coauth_config::ArkretConfig::default().allow_restricted_recovery_candidates);
}

#[test]
fn coland_account_register_endpoint_uses_private_projection_path() {
    let endpoint = coland_account_register_endpoint("https://local.host/base/path").unwrap();

    // The standard account-register route lives at the service root;
    // the join must also discard any base path on the endpoint URL.
    assert_eq!(
        endpoint.as_str(),
        "https://local.host/_coland/gate/account/project"
    );
}

#[tokio::test]
async fn coland_account_projection_registers_account_with_primary_localpart() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(ACCOUNT_REGISTER_PATH))
        .and(request_has_bearer(TEST_OPERATION_BEARER))
        .and(|request: &WiremockRequest| request_json(request)["primary_localpart"] == "alice")
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "principal_id": TEST_PRINCIPAL_ID,
            "state": "active",
            "devices": [],
            "handle_claim_digests": []
        })))
        .expect(1)
        .mount(&server)
        .await;
    ensure_coland_account_registered(
        &reqwest::Client::new(),
        Some(&server.uri()),
        &test_principal(),
        Some(TEST_OPERATION_BEARER),
        Some("Alice"),
        Some(TEST_DEVICE_ID),
        "alice",
    )
    .await
    .expect("canonical account projection should succeed");
}

#[tokio::test]
async fn coland_account_register_failed_precondition_is_not_swallowed() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(ACCOUNT_REGISTER_PATH))
        .respond_with(
            ResponseTemplate::new(409)
                .set_body_json(wire_error(
                    arkret_wire::ErrorCode::FAILED_PRECONDITION,
                    "account registration is closed",
                ))
                .insert_header("content-type", "application/problem+json"),
        )
        .expect(1)
        .mount(&server)
        .await;

    let error = ensure_coland_account_registered(
        &reqwest::Client::new(),
        Some(&server.uri()),
        &test_principal(),
        Some(TEST_OPERATION_BEARER),
        Some("Alice"),
        Some(TEST_DEVICE_ID),
        "alice",
    )
    .await
    .expect_err("registration policy failures must block grant issuance");

    assert!(error.contains("account registration is closed"));
}

#[tokio::test]
async fn coland_primary_localpart_conflict_blocks_grant_issuance() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(ACCOUNT_REGISTER_PATH))
        .respond_with(
            ResponseTemplate::new(409)
                .set_body_json(wire_error(
                    arkret_wire::ErrorCode::DUPLICATE_CONFLICT,
                    "localpart is already assigned",
                ))
                .insert_header("content-type", "application/problem+json"),
        )
        .expect(1)
        .mount(&server)
        .await;

    let error = ensure_coland_account_registered(
        &reqwest::Client::new(),
        Some(&server.uri()),
        &test_principal(),
        Some(TEST_OPERATION_BEARER),
        Some("Alice"),
        Some(TEST_DEVICE_ID),
        "alice",
    )
    .await
    .expect_err("primary localpart conflicts must block grant issuance");

    assert!(error.contains("account register returned"));
    assert!(error.contains("localpart is already assigned"));
}

#[tokio::test]
async fn coland_account_projection_rejects_empty_primary_localpart_before_registration() {
    let server = MockServer::start().await;

    let error = ensure_coland_account_registered(
        &reqwest::Client::new(),
        Some(&server.uri()),
        &test_principal(),
        Some(TEST_OPERATION_BEARER),
        Some("Alice"),
        Some(TEST_DEVICE_ID),
        " ",
    )
    .await
    .expect_err("an empty primary localpart must fail before any projection request");

    assert_eq!(error, "principal account primary localpart is required");
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn coland_account_register_requires_channel_credential() {
    let server = MockServer::start().await;
    let error = ensure_coland_account_registered(
        &reqwest::Client::new(),
        Some(&server.uri()),
        &test_principal(),
        None,
        Some("Alice"),
        Some(TEST_DEVICE_ID),
        "alice",
    )
    .await
    .expect_err("missing deployment bearer must fail closed");

    assert!(error.contains("internal_authority_shared_secret"));
}

/// The typed mapping of shared validation-core failures must reproduce
/// the exchange error codes the removed self-call derived from the token
/// endpoint's HTTP status + error-description strings.
#[test]
fn local_code_error_mapping_matches_self_call_baseline() {
    let pkce_failure = coauth_data::Pkce {
        challenge_method: coauth_iana::oauth::PkceCodeChallengeMethod::S256,
        challenge: "A".repeat(43),
    }
    .verify(&"B".repeat(43))
    .expect_err("a mismatched verifier must fail PKCE verification");

    let cases: [(AuthorizationCodeExchangeError, &str); 10] = [
        (
            AuthorizationCodeExchangeError::GrantNotFound,
            "invalid_authorization_code",
        ),
        (
            AuthorizationCodeExchangeError::InvalidGrant(Ulid::generate()),
            "invalid_authorization_code",
        ),
        (
            AuthorizationCodeExchangeError::AlreadyExchanged {
                grant_id: Ulid::generate(),
                session_id: Ulid::generate(),
                beyond_reuse_window: false,
            },
            "invalid_authorization_code",
        ),
        (
            AuthorizationCodeExchangeError::PkceVerification(pkce_failure),
            arkret_wire::ReasonCode::PROOF_INVALID,
        ),
        (
            AuthorizationCodeExchangeError::BadRequest,
            "invalid_request",
        ),
        (
            AuthorizationCodeExchangeError::UnauthorizedClient(Ulid::generate()),
            "invalid_client",
        ),
        (
            AuthorizationCodeExchangeError::UnexpectedClient {
                was: Ulid::generate(),
                expected: Ulid::generate(),
            },
            "invalid_client",
        ),
        (
            AuthorizationCodeExchangeError::NoSuchOAuthSession(Ulid::generate()),
            "internal_error",
        ),
        (
            AuthorizationCodeExchangeError::NoSuchBrowserSession(Ulid::generate()),
            "internal_error",
        ),
        (
            AuthorizationCodeExchangeError::Internal("boom".into()),
            "internal_error",
        ),
    ];
    for (error, expected_code) in cases {
        let mapped = map_local_authorization_code_error(error);
        assert_eq!(mapped.code, expected_code);
    }
}

use super::*;
use crate::handlers::account::auth::DpopSessionBinding;
use crate::handlers::account::auth::oidc_bridge::OidcExchangeError;

#[test]
fn recovery_handoff_expiry_is_frozen_at_signed_precision() {
    let now = "2026-09-08T01:00:00.123Z"
        .parse::<arkret_canonical::Timestamp>()
        .unwrap();
    let cap = "2026-09-08T01:05:00.456789Z"
        .parse::<arkret_canonical::Timestamp>()
        .unwrap();
    let reserved = bounded_issue_expiry(now, jiff::SignedDuration::from_mins(15), Some(cap));
    assert!(reserved <= cap);
    assert_eq!(reserved.subsec_nanosecond(), 456_000_000);
    let seed = SessionGrantIssuanceSeed::new(
        arkret_identifiers::SessionGrantId::new_v7_at(1_794_657_600_000),
        arkret_identifiers::SessionGrantSecret::from_bytes([0x23; 32]),
        "expiry-regression-session",
        now,
        reserved,
    )
    .unwrap();
    assert_eq!(
        seed.expires_at, reserved,
        "reservation and metadata expiry must be identical"
    );
}

fn assert_coded(error: ArkretRouteError, expected_status: StatusCode, expected_code: &str) {
    match error {
        ArkretRouteError::Coded { status, code, .. }
        | ArkretRouteError::CodedDetailed { status, code, .. } => {
            assert_eq!(status, expected_status);
            assert_eq!(code, expected_code);
        }
        other => panic!("expected coded error, got {other:?}"),
    }
}

fn unwrap_binding_error(result: Result<DpopSessionBinding, ArkretRouteError>) -> ArkretRouteError {
    match result {
        Ok(_) => panic!("expected DPoP binding rejection"),
        Err(error) => error,
    }
}

#[test]
fn oidc_exchange_binding_errors_surface_as_proof_invalid() {
    let err = map_oidc_exchange_error(OidcExchangeError {
        code: "invalid_authorization_code",
        message: "authorization code was already exchanged".to_owned(),
    });

    match err {
        ArkretRouteError::CodedDetailed {
            status,
            code,
            details,
            ..
        } => {
            assert_eq!(status, StatusCode::UNAUTHORIZED);
            assert_eq!(code, arkret_wire::ErrorCode::SIGNATURE_INVALID);
            assert_eq!(
                details,
                vec![(
                    "reason_code",
                    serde_json::json!(arkret_wire::ReasonCode::PROOF_INVALID)
                )]
            );
        }
        other => panic!("expected coded error, got {other:?}"),
    }
}

#[test]
fn oidc_internal_errors_use_the_environment_aware_internal_renderer() {
    let error = map_oidc_exchange_error(OidcExchangeError {
        code: arkret_wire::ErrorCode::INTERNAL_ERROR,
        message: "upstream database detail".to_owned(),
    });

    match error {
        ArkretRouteError::Internal(source) => {
            assert_eq!(source.to_string(), "upstream database detail");
        }
        other => panic!("expected internal error, got {other:?}"),
    }
}

#[test]
fn missing_principal_binding_is_exact_principal_unknown_not_found() {
    for error in [
        require_principal_id(&serde_json::json!({})).expect_err("missing principal_id must fail"),
        map_session_grant_material_error(SessionGrantError::PrincipalUnknown),
        map_oidc_exchange_error(OidcExchangeError {
            code: "principal_unknown",
            message: "principal_unknown".to_owned(),
        }),
    ] {
        match error {
            ArkretRouteError::Coded {
                status,
                code,
                message,
            } => {
                assert_eq!(status, StatusCode::NOT_FOUND);
                assert_eq!(code, arkret_wire::ReasonCode::PRINCIPAL_UNKNOWN);
                assert_eq!(message, "principal_unknown");
            }
            other => panic!("expected coded principal_unknown error, got {other:?}"),
        }
    }
}

#[test]
fn issuance_lifecycle_errors_use_context_specific_statuses() {
    for (code, expected_status, expected_wire_code) in [
        (
            "account_locked",
            StatusCode::FORBIDDEN,
            arkret_wire::ReasonCode::ACCOUNT_LOCKED,
        ),
        (
            "account_suspended",
            StatusCode::FORBIDDEN,
            arkret_wire::ReasonCode::ACCOUNT_SUSPENDED,
        ),
        (
            "account_deactivated",
            StatusCode::FORBIDDEN,
            arkret_wire::ReasonCode::ACCOUNT_DEACTIVATED,
        ),
        (
            "account_erased",
            StatusCode::UNAUTHORIZED,
            arkret_wire::ReasonCode::ACCOUNT_ERASED,
        ),
    ] {
        let error = map_oidc_exchange_error(OidcExchangeError {
            code,
            message: code.to_owned(),
        });
        assert_coded(error, expected_status, expected_wire_code);
    }
}

#[test]
fn agent_key_proof_session_grant_requires_dpop_header_binding() {
    let err = unwrap_binding_error(require_agent_key_proof_dpop_binding(None));

    assert_coded(
        err,
        StatusCode::UNAUTHORIZED,
        arkret_wire::ReasonCode::DID_PROOF_REQUIRED,
    );
}

#[test]
fn agent_runtime_proof_binds_the_verified_header_issuer_and_mount() {
    let issuer = arkret_wire::DidCoreId::new("ak:did_core:web:issuer.example").unwrap();
    let foreign = arkret_wire::DidCoreId::new("ak:did_core:web:foreign.example").unwrap();
    let target = "https://gate.example/a/_arkret/gate/account/session-grants";
    let check = |holder, authority, uri| {
        require_agent_request_binding("holder", &issuer, target, holder, authority, uri)
    };
    assert!(check("holder", &issuer, target).is_ok());
    for result in [
        check("other", &issuer, target),
        check("holder", &foreign, target),
        check(
            "holder",
            &issuer,
            "https://gate.example/b/_arkret/gate/account/session-grants",
        ),
    ] {
        assert_coded(
            result.unwrap_err(),
            StatusCode::UNAUTHORIZED,
            arkret_wire::ErrorCode::SIGNATURE_INVALID,
        );
    }
}

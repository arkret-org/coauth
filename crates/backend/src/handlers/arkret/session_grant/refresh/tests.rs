use super::*;

const DEVICE_ID: &str = "ak:device:0196419b-0000-7000-8000-000000000001";
const OTHER_DEVICE_ID: &str = "ak:device:0196419b-0000-7000-8000-000000000002";

fn assert_coded(error: ArkretRouteError, expected_code: &'static str) -> String {
    match error {
        ArkretRouteError::Coded { code, message, .. } => {
            assert_eq!(code, expected_code);
            message
        }
        other => panic!("expected coded error, got {other:?}"),
    }
}

fn assert_invalid_proof(error: ArkretRouteError) {
    let ArkretRouteError::CodedDetailed {
        status,
        code,
        details,
        ..
    } = error
    else {
        panic!("expected a structured invalid-proof refusal");
    };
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

#[tokio::test]
async fn refresh_router_rejects_ambiguous_transport_before_repository_access() {
    use salvo::test::TestClient;
    let path = "_arkret/gate/account/session-grants/refresh";
    let service = salvo::Service::new(salvo::Router::with_path(path).post(refresh_session_grant));
    let auth = format!(
        "DPoP {}",
        arkret_identifiers::SessionGrantSecret::from_bytes([9; 32]).as_str()
    );
    let proof = "test.header.proof";
    // No repository or issuer configuration is installed. Selection of
    // one value from a repeated credential would reach the wrong error.
    for (name, value) in [("authorization", auth.as_str()), ("dpop", proof)] {
        for alternate in [value, "other"] {
            for folded in [false, true] {
                let mut request = TestClient::post(format!("https://issuer.example/{path}"))
                    .add_header("authorization", auth.as_str(), true)
                    .add_header("dpop", proof, true);
                request = if folded {
                    request.add_header(name, format!("{value}, {alternate}"), true)
                } else {
                    request.add_header(name, alternate, false)
                };
                let response = request.json(&serde_json::json!({})).send(&service).await;
                assert_eq!(
                    response.status_code,
                    Some(StatusCode::UNAUTHORIZED),
                    "{name} {folded}"
                );
            }
        }
    }
    let response = TestClient::post(format!("https://issuer.example/{path}"))
        .add_header("authorization", auth.as_str(), true)
        .add_header("dpop", proof, true)
        .json(&serde_json::json!({"session_grant": "legacy"}))
        .send(&service)
        .await;
    assert_eq!(response.status_code, Some(StatusCode::BAD_REQUEST));
}

#[test]
fn human_refresh_requires_presented_device_id() {
    let err = require_bound_device_id(None, Some(DEVICE_ID))
        .expect_err("missing presented device_id must fail accepted-device proof validation");

    assert_invalid_proof(err);
}

#[test]
fn human_refresh_requires_persisted_session_grant_device() {
    let err = require_bound_device_id(Some(DEVICE_ID), None)
        .expect_err("a grant with no persisted device binding must not be recoverable");

    assert_invalid_proof(err);
}

#[test]
fn human_refresh_rejects_device_binding_mismatch() {
    let err = require_bound_device_id(Some(OTHER_DEVICE_ID), Some(DEVICE_ID))
        .expect_err("presented device_id must match the grant binding");

    assert_invalid_proof(err);
}

#[test]
fn human_refresh_accepts_persisted_device_binding_match() {
    let device_id = require_bound_device_id(Some(DEVICE_ID), Some(DEVICE_ID))
        .expect("matching device bindings should pass");

    assert_eq!(device_id, DEVICE_ID);
}

#[test]
fn recovery_session_grant_is_never_refreshable() {
    let error = ensure_refreshable_credential_class(SessionGrantCredentialClass::RecoverySession)
        .expect_err("recovery completion must issue a distinct Standard grant");
    let message = assert_coded(error, arkret_wire::ErrorCode::FAILED_PRECONDITION);
    assert!(message.contains("non-refreshable"));
    ensure_refreshable_credential_class(SessionGrantCredentialClass::Standard).unwrap();
}

#[tokio::test]
async fn inactive_predecessors_and_exact_replays_have_distinct_problems() {
    use coauth_data::SessionGrantLifecycleState::{Active, Revoked, Superseded};
    use salvo::test::ResponseExt as _;

    let id = arkret_identifiers::SessionGrantId::new_v7_at(1_794_657_600_000);
    for (error, status, code, reason, recovery, state) in [
        (
            inactive_predecessor(Active, false),
            401,
            "auth_expired",
            None,
            "reauthenticate_or_recover",
            None,
        ),
        (
            inactive_predecessor(Revoked, false),
            401,
            "unauthenticated",
            None,
            "reauthenticate_or_recover",
            None,
        ),
        (
            inactive_predecessor(Superseded, false),
            400,
            "duplicate_conflict",
            Some("grant_already_consumed"),
            "fail_terminal_no_retry",
            None,
        ),
        (
            ArkretRouteError::session_grant_replay_expired(id.clone()),
            410,
            "duplicate_conflict",
            Some("session_grant_replay_expired"),
            "fail_terminal_no_retry",
            Some("expired"),
        ),
        (
            ArkretRouteError::session_grant_replay_terminal(
                id.clone(),
                arkret_wire::SessionGrantReplayTerminalState::Revoked,
            ),
            409,
            "duplicate_conflict",
            Some("session_grant_replay_terminal"),
            "fail_terminal_no_retry",
            Some("revoked"),
        ),
        (
            ArkretRouteError::session_grant_replay_terminal(
                id.clone(),
                arkret_wire::SessionGrantReplayTerminalState::Superseded,
            ),
            409,
            "duplicate_conflict",
            Some("session_grant_replay_terminal"),
            "fail_terminal_no_retry",
            Some("superseded"),
        ),
    ] {
        let mut response = Response::new();
        error.render(&mut response);
        let problem: serde_json::Value =
            serde_json::from_str(&response.take_string().await.unwrap()).unwrap();
        assert_eq!(response.status_code.unwrap().as_u16(), status);
        assert_eq!(problem["status"], status);
        assert_eq!(
            problem["type"],
            format!("https://arkret.org/problems/{code}")
        );
        assert_eq!(problem["reason_code"].as_str(), reason);
        assert_eq!(problem["recovery_class"], recovery);
        assert_eq!(problem["state"].as_str(), state);
        assert_eq!(
            problem["session_grant_id"].as_str(),
            state.map(|_| id.as_str())
        );
    }
}

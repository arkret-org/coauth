use coauth_data::UserPatch;
use hyper::{Request, StatusCode};

use super::*;
use crate::handlers::test_utils::{TestState, setup, unique_test_nonce};

#[tokio::test]
async fn internal_gate_initial_binding_succeeds_strict_successor_refuses_and_original_replays() {
    setup();
    // For Root acceptance DATABASE_URL must be explicitly configured and
    // COAUTH_SKIP_POSTGRES_TESTS must be absent. This fixture must fail if
    // the existing opt-out is enabled instead of silently returning early.
    let pool = coauth_storage_postgres::test_utils::setup_test_pool()
        .await
        .expect("actual PostgreSQL is required for this HTTP regression");
    let mut state = TestState::from_pool_with_station(pool.clone())
        .await
        .unwrap();
    let authority = state.configure_status_issuer_webvh();
    const TOKEN: &str = "public-controller-gate-http-fixture-token";
    state.arkret_config.stations[0].internal_authority_shared_secret =
        Some(TOKEN.to_owned().into());
    assert_eq!(
        crate::handlers::arkret::station_internal_channel_caller(&state.arkret_config, TOKEN)
            .map(|(_, id)| id.to_string())
            .as_deref(),
        Some(authority.as_str())
    );
    assert_eq!(
        crate::services::station_trust::owning_station_id_for(&state.arkret_config).as_str(),
        authority.as_str()
    );
    let mut rng = state.rng();
    let mut setup_repo = state.repository().await.unwrap();
    let user = setup_repo
        .user()
        .add(
            &mut rng,
            state.clock.as_ref(),
            format!("controller-gate-{}", unique_test_nonce()),
        )
        .await
        .unwrap();
    setup_repo.save().await.unwrap();
    let principal = state
        .seed_principal_binding(&user, &format!("gate-{}", unique_test_nonce()))
        .await;
    let original_request = ControllerAccountGateIssuanceInput {
        request_id: arkret_wire::RequestId::new_v7_at(
            arkret_canonical::Timestamp::now().as_millisecond() as u64,
        ),
        principal_id: arkret_wire::DidCoreId::new(principal.clone()).unwrap(),
        agent_authority_id: authority.clone(),
    };
    let request = |body: &ControllerAccountGateIssuanceInput, credential: &str| {
        Request::post("/_coauth/internal/controller-gate-attestations")
            .header("Authorization", format!("Bearer {credential}"))
            .header("Content-Type", "application/json")
            .body(serde_json::to_string(body).unwrap())
            .unwrap()
    };
    let unauthenticated = state
        .request(request(&original_request, "wrong-public-fixture-token"))
        .await;
    assert_eq!(unauthenticated.status(), StatusCode::NOT_FOUND);
    let first = state.request(request(&original_request, TOKEN)).await;
    assert_eq!(first.status(), StatusCode::OK);
    let original_bytes = first.body().clone();
    let accepted: ControllerAccountGateAttestationIssueResponseBody =
        serde_json::from_str(&original_bytes).unwrap();
    assert_eq!(accepted.request_id, original_request.request_id);
    assert!(matches!(
        &accepted.controller_account_gate_attestation.basis,
        ControllerAccountGateBasis::AccountBindingDefault { .. }
    ));
    let aa_signer =
        sdk_signing_key_from_seed_bytes(&state.keyring.account_authority_seed().unwrap());
    arkret_signatures::agent_evidence::verify_controller_account_gate_attestation(
        &accepted.controller_account_gate_attestation,
        &original_request.principal_id,
        &original_request.agent_authority_id,
        &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: aa_signer.verifying_key().to_bytes().to_vec(),
        },
        accepted.controller_account_gate_attestation.issued_at,
    )
    .unwrap();
    // Produce a real immutable signed issuer successor with the existing
    // lifecycle API, atomically mutate user status, then issue a new ID.
    let mut transition = state.repository().await.unwrap();
    let current_user = transition.user().lookup(user.id).await.unwrap().unwrap();
    let binding = transition
        .principal_did()
        .get_by_principal_id_and_audience(&principal, authority.as_str())
        .await
        .unwrap()
        .unwrap();
    crate::services::account_status_publication::author_and_enqueue_transition(
        &mut transition,
        &mut rng,
        state.clock.as_ref(),
        state.station_admin.as_ref(),
        &state.keyring,
        authority.as_str(),
        &current_user,
        &binding,
        AccountStatus::Suspended,
        None,
        arkret_canonical::Timestamp::now(),
        &state.account_status_issuer_context(),
    )
    .await
    .unwrap();
    transition
        .user()
        .patch(
            state.clock.as_ref(),
            current_user,
            UserPatch {
                status: Some(AccountStatus::Suspended),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    transition.save().await.unwrap();
    let fresh_request = ControllerAccountGateIssuanceInput {
        request_id: arkret_wire::RequestId::new_v7_at(
            arkret_canonical::Timestamp::now().as_millisecond() as u64,
        ),
        ..original_request.clone()
    };
    let accepted_successor_request = fresh_request.clone();
    let successor = state.request(request(&fresh_request, TOKEN)).await;
    assert_eq!(successor.status(), StatusCode::OK);
    let accepted_successor_bytes = successor.body().clone();
    let successor: ControllerAccountGateAttestationIssueResponseBody =
        serde_json::from_str(successor.body()).unwrap();
    assert!(matches!(
        &successor.controller_account_gate_attestation.basis,
        ControllerAccountGateBasis::AccountStatusRecord { .. }
    ));
    assert_eq!(
        successor.controller_account_gate_attestation.eligibility,
        ControllerAccountEligibility::Inactive
    );
    // A legacy record without its immutable original source is never
    // upgraded by today's resolver or by possession of the signing key.
    use diesel_async::RunQueryDsl as _;
    let mut missing_source_conn = pool.get().await.unwrap();
    diesel::sql_query("UPDATE account_status_records SET issuer_source=NULL WHERE account_authority_id=$1 AND local_account_id=$2 AND status_sequence=2")
            .bind::<diesel::sql_types::Text,_>(authority.as_str())
            .bind::<diesel::sql_types::Text,_>(user.id.to_string())
            .execute(&mut missing_source_conn).await.unwrap();
    drop(missing_source_conn);
    let fresh_request = ControllerAccountGateIssuanceInput {
        request_id: arkret_wire::RequestId::new_v7_at(
            arkret_canonical::Timestamp::now().as_millisecond() as u64,
        ),
        ..fresh_request
    };
    let denied = state.request(request(&fresh_request, TOKEN)).await;
    assert_eq!(denied.status(), StatusCode::SERVICE_UNAVAILABLE);
    let problem: arkret_wire::problem_details::Problem =
        serde_json::from_str(denied.body()).unwrap();
    assert_eq!(problem.code(), arkret_wire::ErrorCode::FAILED_PRECONDITION);
    #[derive(diesel::QueryableByName)]
    struct Rows {
        #[diesel(sql_type=diesel::sql_types::BigInt)]
        count: i64,
    }
    let mut conn = pool.get().await.unwrap();
    let count = diesel::sql_query(
        "SELECT count(*) AS count FROM controller_gate_attestation_issuances WHERE request_id=$1",
    )
    .bind::<diesel::sql_types::Uuid, _>(fresh_request.request_id.uuid())
    .get_result::<Rows>(&mut conn)
    .await
    .unwrap()
    .count;
    assert_eq!(
        count, 0,
        "rejected new issuance cannot persist a reservation or outcome"
    );
    drop(conn);
    let replay = state.request(request(&original_request, TOKEN)).await;
    assert_eq!(replay.status(), StatusCode::OK);
    assert_eq!(replay.body(), &original_bytes);
    let replay = state
        .request(request(&accepted_successor_request, TOKEN))
        .await;
    assert_eq!(replay.status(), StatusCode::OK);
    assert_eq!(replay.body(), &accepted_successor_bytes);
    let changed_intent = ControllerAccountGateIssuanceInput {
        principal_id: authority.clone(),
        ..accepted_successor_request
    };
    let conflict = state.request(request(&changed_intent, TOKEN)).await;
    assert_eq!(conflict.status(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn retained_original_successors_cover_six_statuses_and_resume_replays_exact_bytes() {
    setup();
    let pool = coauth_storage_postgres::test_utils::setup_test_pool()
        .await
        .expect("actual PostgreSQL is required");
    let mut state = TestState::from_pool_with_station(pool.clone())
        .await
        .unwrap();
    let authority = state.configure_status_issuer_webvh();
    const TOKEN: &str = "public-successor-gate-fixture-token";
    state.arkret_config.stations[0].internal_authority_shared_secret =
        Some(TOKEN.to_owned().into());
    let mut rng = state.rng();
    let mut repo = state.repository().await.unwrap();
    let mut user = repo
        .user()
        .add(
            &mut rng,
            state.clock.as_ref(),
            format!("successor-statuses-{}", unique_test_nonce()),
        )
        .await
        .unwrap();
    repo.save().await.unwrap();
    let principal = state
        .seed_principal_binding(&user, &format!("successor-six-{}", unique_test_nonce()))
        .await;
    let request = |body: &ControllerAccountGateIssuanceInput| {
        Request::post("/_coauth/internal/controller-gate-attestations")
            .header("Authorization", format!("Bearer {TOKEN}"))
            .header("Content-Type", "application/json")
            .body(serde_json::to_string(body).unwrap())
            .unwrap()
    };
    let mut original_outcomes = Vec::new();
    for (index, status) in [
        AccountStatus::Active,
        AccountStatus::SoftLoggedOut,
        AccountStatus::Locked,
        AccountStatus::Suspended,
        AccountStatus::Deactivated,
        AccountStatus::Active,
        AccountStatus::ErasurePending,
    ]
    .into_iter()
    .enumerate()
    {
        if index > 0 {
            let mut transaction = state.repository().await.unwrap();
            let binding = transaction
                .principal_did()
                .get_by_principal_id_and_audience(&principal, authority.as_str())
                .await
                .unwrap()
                .unwrap();
            let publication =
                crate::services::account_status_publication::author_and_enqueue_transition(
                    &mut transaction,
                    &mut rng,
                    state.clock.as_ref(),
                    state.station_admin.as_ref(),
                    &state.keyring,
                    authority.as_str(),
                    &user,
                    &binding,
                    status,
                    None,
                    state.clock.now(),
                    &state.account_status_issuer_context(),
                )
                .await
                .unwrap();
            let record = publication.body.record();
            let source = transaction
                .account_status_ledger()
                .issuer_source(
                    authority.as_str(),
                    &user.id.to_string(),
                    record.account_status_record_id.as_str(),
                )
                .await
                .unwrap()
                .unwrap();
            let full_digest =
                crate::services::account_status_publication::verify_retained_account_status_source(
                    source.clone(),
                    record,
                    &binding,
                )
                .unwrap();
            assert_eq!(
                full_digest,
                arkret_wire::Hash::new(arkret_canonical::canonical_sha256(record).unwrap())
                    .unwrap()
            );
            // Mutating even the receipt preimage cannot become valid by
            // retaining its former digest or by knowing the Record key.
            let mut wrong_source = source;
            wrong_source["binding_receipt_digest"] = serde_json::json!(
                arkret_wire::Hash::new(arkret_canonical::canonical_sha256(&false).unwrap())
                    .unwrap()
            );
            assert!(
                crate::services::account_status_publication::verify_retained_account_status_source(
                    wrong_source,
                    record,
                    &binding
                )
                .is_err()
            );
            user = transaction
                .user()
                .patch(
                    state.clock.as_ref(),
                    user,
                    UserPatch {
                        status: Some(status),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            transaction.save().await.unwrap();
        }
        let input = ControllerAccountGateIssuanceInput {
            request_id: arkret_wire::RequestId::new_v7_at(
                arkret_canonical::Timestamp::now().as_millisecond() as u64,
            ),
            principal_id: arkret_wire::DidCoreId::new(principal.clone()).unwrap(),
            agent_authority_id: authority.clone(),
        };
        let response = state.request(request(&input)).await;
        assert_eq!(response.status(), StatusCode::OK);
        let outcome: ControllerAccountGateAttestationIssueResponseBody =
            serde_json::from_str(response.body()).unwrap();
        assert_eq!(
            serde_json::to_value(outcome.controller_account_gate_attestation.status).unwrap(),
            serde_json::to_value(status).unwrap()
        );
        assert_eq!(
            outcome.controller_account_gate_attestation.eligibility,
            if status == AccountStatus::Active {
                ControllerAccountEligibility::Active
            } else {
                ControllerAccountEligibility::Inactive
            }
        );
        assert_eq!(
            matches!(
                outcome.controller_account_gate_attestation.basis,
                ControllerAccountGateBasis::AccountBindingDefault { .. }
            ),
            index == 0
        );
        let signer =
            sdk_signing_key_from_seed_bytes(&state.keyring.account_authority_seed().unwrap());
        arkret_signatures::agent_evidence::verify_controller_account_gate_attestation(
            &outcome.controller_account_gate_attestation,
            &input.principal_id,
            &authority,
            &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
                bytes: signer.verifying_key().to_bytes().to_vec(),
            },
            outcome.controller_account_gate_attestation.issued_at,
        )
        .unwrap();
        original_outcomes.push((input, response.body().clone()));
    }
    // Reopen a real repository and request every original ID after the
    // mutable head is terminal: no original assertion is re-signed.
    let mut reopened = state.repository().await.unwrap();
    let last = reopened
        .account_status_ledger()
        .current_for_gate(authority.as_str(), &user.id.to_string())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(last.status, AccountStatus::ErasurePending);
    reopened.cancel().await.unwrap();
    for (input, bytes) in original_outcomes {
        let replay = state.request(request(&input)).await;
        assert_eq!(replay.status(), StatusCode::OK);
        assert_eq!(replay.body(), &bytes);
    }
}

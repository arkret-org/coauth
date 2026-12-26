use coauth_data::SystemClock;
use hyper::Request;
use rand_chacha::ChaChaRng;
use rand_core::SeedableRng;
use ulid::Ulid;

use super::*;
use crate::handlers::test_utils::{
    CookieHelper, RequestBuilderExt, ResponseExt, TEST_STATION_AUDIENCE, TestState, setup,
    unique_test_nonce,
};
use crate::salvo_utils::SessionInfoExt as _;

#[test]
fn recovery_is_bound_to_target_holder_and_half_open_window() {
    use ed25519_dalek::{Signer, SigningKey};
    let key = SigningKey::from_bytes(&[11; 32]);
    let issuer = arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap();
    let account = arkret_wire::AccountId::new(
        arkret_wire::DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
        arkret_wire::DidCoreId::new("ak:did_core:web:home.example").unwrap(),
    );
    let at = |ms: i64| Timestamp::from_millisecond(1_775_000_000_000 + ms).unwrap();
    let mut body = AccountErasureRecoverRequestBody {
        purpose: arkret_models_identity::ErasureRecoveryPurpose::Recover,
        target_service_id: issuer.clone(),
        account_id: account.clone(),
        request_id: request_body().request_id,
        issued_at: at(0),
        holder_public_key: B64::encode_string(key.verifying_key().as_bytes()),
        signature: String::new(),
    };
    body.signature = B64::encode_string(&key.sign(&body.signing_bytes().unwrap()).to_bytes());
    let jkt = verify_recovery(&body, &issuer, at(-30_000)).unwrap();
    assert!(verify_recovery(&body, &issuer, at(-30_001)).is_err());
    assert!(verify_recovery(&body, &issuer, at(59_999)).is_ok());
    assert!(verify_recovery(&body, &issuer, at(60_000)).is_err());
    assert!(verify_recovery(&body, &account.principal_id, at(0)).is_err());
    let record = StoredApplication {
        issuer_id: issuer.clone(),
        holder_jkt: jkt.clone(),
        ticket_key: [17; 32],
        application: ErasureApplication {
            account_id: account,
            request_id: body.request_id.clone(),
            recorded_at: at(0),
            retention_expires_at: at(600_000),
            withdrawal_window_ends_at: None,
        },
    };
    body.request_id = request_body().request_id;
    assert!(verify_recovery(&body, &issuer, at(0)).is_err());
    let stored = arkret_canonical::canonical_json_bytes(&record).unwrap();
    assert!(StoredApplication::load(&stored, "wrong", at(0)).is_err());
    assert!(StoredApplication::load(&stored, &jkt, at(600_000)).is_err());
    let mut rng = ChaChaRng::seed_from_u64(123);
    let issue = |now, rng: &mut ChaChaRng| {
        StoredApplication::load(&stored, &jkt, now)
            .unwrap()
            .issue(now, rng)
            .unwrap()
    };
    let first = issue(at(0), &mut rng);
    let second = issue(at(500_000), &mut rng);
    assert_eq!(first.application, second.application);
    assert_eq!(second.read_grant.expires_at, at(600_000));
    assert_ne!(
        first.read_grant.erasure_status_token,
        second.read_grant.erasure_status_token
    );
    assert!(
        record
            .check(&first.read_grant.erasure_status_token, at(299_999))
            .is_ok()
    );
    assert!(
        record
            .check(&first.read_grant.erasure_status_token, at(300_000))
            .is_err()
    );
    let mut bad = B64::decode_vec(&first.read_grant.erasure_status_token).unwrap();
    bad[0] ^= 1;
    assert!(record.check(&B64::encode_string(&bad), at(1)).is_err());
    let wire = serde_json::to_string(&first).unwrap();
    assert!(!wire.contains("ticket_key") && !wire.contains("holder_jkt"));
}

fn assert_acceptance_outcome(outcome: &serde_json::Value) {
    let stored: StoredApplication = serde_json::from_value(outcome.clone()).unwrap();
    stored.application.validate().unwrap();
    assert_eq!(stored.holder_jkt, "test-holder");
}

fn fresh_config(state: &TestState) -> ArkretConfig {
    let mut config = state.arkret_config.clone();
    config.erasure_request_max_auth_age = jiff::SignedDuration::from_secs(10).checked_mul(60);
    config
}

fn request_body() -> AccountRequestErasureRequestBody {
    AccountRequestErasureRequestBody {
        request_id: arkret_identifiers::RequestId::new(format!(
            "ak:request:{}",
            uuid::Uuid::now_v7()
        ))
        .unwrap(),
    }
}

async fn seed_account(state: &TestState) -> User {
    let mut repo = state.repository().await.unwrap();
    let clock = SystemClock::default();
    let mut rng = ChaChaRng::seed_from_u64(unique_test_nonce());
    let user = repo
        .user()
        .add(
            &mut rng,
            &clock,
            format!("erase{}", Ulid::generate().to_string().to_lowercase()),
        )
        .await
        .unwrap();
    repo.save().await.unwrap();
    state
        .seed_principal_binding(&user, &format!("erasure-{}", unique_test_nonce()))
        .await;
    user
}

/// Move the account (local status truth + issuer ledger head, kept in
/// sync) to `status` the way an admin transition would.
async fn force_status(state: &TestState, user: &User, status: AccountStatus) -> User {
    let mut repo = state.repository().await.unwrap();
    let clock = SystemClock::default();
    let mut rng = ChaChaRng::seed_from_u64(unique_test_nonce());
    let binding = repo
        .principal_did()
        .get_for_user_and_audience(user, TEST_STATION_AUDIENCE)
        .await
        .unwrap()
        .expect("seeded principal binding");
    author_and_enqueue_transition(
        &mut repo,
        &mut rng,
        &clock,
        state.station_admin.as_ref(),
        &state.keyring,
        owning_station_id_for(&state.arkret_config).as_str(),
        user,
        &binding,
        status,
        None,
        arkret_canonical::Timestamp::now(),
        &state.account_status_issuer_context(),
    )
    .await
    .unwrap();
    let updated = repo
        .user()
        .patch(
            &clock,
            user.clone(),
            UserPatch {
                status: Some(status),
                ..UserPatch::default()
            },
        )
        .await
        .unwrap();
    repo.save().await.unwrap();
    updated
}

async fn call(
    state: &TestState,
    config: &ArkretConfig,
    user: &User,
    last_authenticated_at: Option<arkret_canonical::Timestamp>,
    body: &AccountRequestErasureRequestBody,
) -> Result<Vec<u8>, ArkretRouteError> {
    let mut repo = state.repository().await.unwrap();
    let clock = SystemClock::default();
    let mut rng = ChaChaRng::seed_from_u64(unique_test_nonce());
    let result = accept_erasure_request(
        &mut repo,
        &mut rng,
        &clock,
        config,
        &state.keyring,
        state.station_admin.as_ref(),
        user,
        last_authenticated_at,
        body,
        "test-holder",
        false,
        &state.account_status_issuer_context(),
    )
    .await;
    match &result {
        Ok(_) => repo.save().await.unwrap(),
        Err(_) => {
            repo.cancel().await.ok();
        }
    }
    result
}

fn assert_coded(error: &ArkretRouteError, expected_code: &str) {
    match error {
        ArkretRouteError::Coded { code, .. } => assert_eq!(*code, expected_code),
        other => panic!("expected coded {expected_code}, got {other:?}"),
    }
}

async fn assert_zero_writes(state: &TestState, user: &User, request_id: &str) {
    let mut repo = state.repository().await.unwrap();
    assert!(
        repo.user_erasure_request()
            .lookup(request_id)
            .await
            .unwrap()
            .is_none(),
        "refused request must not record an intent"
    );
    let reloaded = repo.user().lookup(user.id).await.unwrap().unwrap();
    assert_eq!(
        reloaded.status, user.status,
        "refused request must not change account status"
    );
    repo.cancel().await.ok();
}

#[tokio::test]
async fn without_deployment_policy_every_request_is_reauthentication_required() {
    setup();
    let pool = coauth_storage_postgres::test_utils::setup_test_pool()
        .await
        .expect("actual PostgreSQL is required for Account erasure authentication");
    let state = TestState::from_pool_with_station(pool.clone())
        .await
        .unwrap();
    let user = seed_account(&state).await;

    // No `erasure_request_max_auth_age` configured: even a
    // just-authenticated session fails closed (§8.1: zero writes).
    let body = request_body();
    let error = call(
        &state,
        &state.arkret_config,
        &user,
        Some(arkret_canonical::Timestamp::now()),
        &body,
    )
    .await
    .unwrap_err();
    assert_coded(&error, arkret_wire::ReasonCode::REAUTHENTICATION_REQUIRED);
    assert_zero_writes(&state, &user, body.request_id.as_str()).await;
}

#[tokio::test]
async fn stale_or_absent_authentication_is_reauthentication_required() {
    setup();
    let pool = coauth_storage_postgres::test_utils::setup_test_pool()
        .await
        .expect("actual PostgreSQL is required for Account erasure authentication");
    let state = TestState::from_pool_with_station(pool.clone())
        .await
        .unwrap();
    let user = seed_account(&state).await;
    let config = fresh_config(&state);

    let body = request_body();
    let stale = Some(
        arkret_canonical::Timestamp::now()
            - jiff::SignedDuration::from_secs(2)
                .checked_mul(3600)
                .unwrap(),
    );
    let error = call(&state, &config, &user, stale, &body)
        .await
        .unwrap_err();
    assert_coded(&error, arkret_wire::ReasonCode::REAUTHENTICATION_REQUIRED);
    assert_zero_writes(&state, &user, body.request_id.as_str()).await;

    let error = call(&state, &config, &user, None, &body).await.unwrap_err();
    assert_coded(&error, arkret_wire::ReasonCode::REAUTHENTICATION_REQUIRED);
    assert_zero_writes(&state, &user, body.request_id.as_str()).await;
}

#[tokio::test]
async fn acceptance_retains_original_bytes_and_terminal_record_fences_exact_replay() {
    setup();
    let pool = coauth_storage_postgres::test_utils::setup_test_pool()
        .await
        .expect("actual PostgreSQL is required for Account erasure authentication");
    let state = TestState::from_pool_with_station(pool.clone())
        .await
        .unwrap();
    let user = seed_account(&state).await;
    let config = fresh_config(&state);

    let body = request_body();
    let first = call(
        &state,
        &config,
        &user,
        Some(arkret_canonical::Timestamp::now()),
        &body,
    )
    .await
    .unwrap();
    let outcome: serde_json::Value = serde_json::from_slice(&first).unwrap();
    assert_acceptance_outcome(&outcome);
    assert_eq!(
        outcome["application"]["request_id"],
        body.request_id.as_str()
    );
    assert!(
        outcome.get("withdrawal_window_ends_at").is_none(),
        "no withdrawal window is configured, so the field MUST be omitted"
    );

    // Durable effects: local status truth, issuer-ledger record with the
    // trigger-source reason_code, and the intent marked issued.
    let mut repo = state.repository().await.unwrap();
    let reloaded = repo.user().lookup(user.id).await.unwrap().unwrap();
    assert_eq!(reloaded.status, AccountStatus::ErasurePending);
    let head = repo
        .account_status_ledger()
        .current(
            owning_station_id_for(&state.arkret_config).as_str(),
            &user.id.to_string(),
        )
        .await
        .unwrap()
        .expect("erasure_pending record is signed and appended");
    assert_eq!(head.status, AccountStatus::ErasurePending);
    assert_eq!(head.reason_code.as_deref(), Some(SELF_ERASURE_REASON_CODE));
    let intent = repo
        .user_erasure_request()
        .lookup(body.request_id.as_str())
        .await
        .unwrap()
        .expect("intent row recorded");
    assert!(
        intent.record_issued_at.is_some(),
        "zero withdrawal window: the record is signed in the accepting transaction"
    );
    assert_eq!(
        intent.account_status_record_id.as_deref(),
        Some(head.account_status_record_id.to_string().as_str())
    );
    repo.cancel().await.ok();

    assert_eq!(intent.canonical_outcome, first);
    let error = call(
        &state,
        &config,
        &reloaded,
        Some(arkret_canonical::Timestamp::now()),
        &body,
    )
    .await
    .unwrap_err();
    assert_coded(&error, arkret_wire::ReasonCode::ACCOUNT_ERASED);
    // A stale captured Active user cannot bypass the current issuer gate.
    let error = call(
        &state,
        &config,
        &user,
        Some(arkret_canonical::Timestamp::now()),
        &body,
    )
    .await
    .unwrap_err();
    assert_coded(&error, arkret_wire::ReasonCode::ACCOUNT_ERASED);
    let mut repo = state.repository().await.unwrap();
    let retained = repo
        .user_erasure_request()
        .lookup(body.request_id.as_str())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(retained.canonical_outcome, first);
    assert_eq!(
        retained.account_status_record_id,
        intent.account_status_record_id
    );
    let retained_head = repo
        .account_status_ledger()
        .current(
            owning_station_id_for(&state.arkret_config).as_str(),
            &user.id.to_string(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(retained_head, head);
    repo.cancel().await.ok();

    // A NEW request_id on the erasure_pending account fails at the
    // authentication layer with account_erased.
    let error = call(
        &state,
        &config,
        &reloaded,
        Some(arkret_canonical::Timestamp::now()),
        &request_body(),
    )
    .await
    .unwrap_err();
    assert_coded(&error, arkret_wire::ReasonCode::ACCOUNT_ERASED);
}

#[tokio::test]
async fn same_request_id_with_different_canonical_bytes_is_duplicate_conflict() {
    setup();
    let pool = coauth_storage_postgres::test_utils::setup_test_pool()
        .await
        .expect("actual PostgreSQL is required for Account erasure authentication");
    let state = TestState::from_pool_with_station(pool.clone())
        .await
        .unwrap();
    let user = seed_account(&state).await;
    let config = fresh_config(&state);

    // Seed an intent whose recorded canonical digest differs from what
    // the typed body would produce (same request_id, different bytes).
    let body = request_body();
    let mut repo = state.repository().await.unwrap();
    repo.user_erasure_request()
        .insert(NewUserErasureRequest {
            request_id: body.request_id.to_string(),
            user_id: user.id,
            request_digest: "sha256:different-canonical-bytes".to_owned(),
            canonical_outcome: b"{}".to_vec(),
            recorded_at: arkret_canonical::Timestamp::now(),
            withdrawal_window_ends_at: None,
        })
        .await
        .unwrap();
    repo.save().await.unwrap();

    let error = call(
        &state,
        &config,
        &user,
        Some(arkret_canonical::Timestamp::now()),
        &body,
    )
    .await
    .unwrap_err();
    assert_coded(&error, arkret_wire::ErrorCode::DUPLICATE_CONFLICT);

    // Another account replaying a foreign request_id is also a conflict,
    // never a cross-account replay of the stored outcome.
    let other = seed_account(&state).await;
    let error = call(
        &state,
        &config,
        &other,
        Some(arkret_canonical::Timestamp::now()),
        &body,
    )
    .await
    .unwrap_err();
    assert_coded(&error, arkret_wire::ErrorCode::DUPLICATE_CONFLICT);
}

#[tokio::test]
async fn two_requests_for_one_account_can_issue_only_one_record() {
    setup();
    let pool = coauth_storage_postgres::test_utils::setup_test_pool()
        .await
        .expect("actual PostgreSQL is required for concurrent account erasure");
    let state = TestState::from_pool_with_station(pool.clone())
        .await
        .unwrap();
    let user = seed_account(&state).await;
    let config = fresh_config(&state);
    let first = request_body();
    let second = request_body();
    assert_ne!(first.request_id, second.request_id);
    let auth = Some(arkret_canonical::Timestamp::now());
    let (left, right) = tokio::join!(
        call(&state, &config, &user, auth, &first),
        call(&state, &config, &user, auth, &second)
    );
    assert_ne!(left.is_ok(), right.is_ok());
    let mut repo = state.repository().await.unwrap();
    for (body, result) in [(&first, left), (&second, right)] {
        let row = repo
            .user_erasure_request()
            .lookup(body.request_id.as_str())
            .await
            .unwrap();
        match result {
            Ok(_) => assert!(row.unwrap().record_issued_at.is_some()),
            Err(error) => {
                assert_coded(&error, arkret_wire::ReasonCode::ACCOUNT_ERASED);
                assert!(row.is_none());
            }
        }
    }
    repo.cancel().await.unwrap();
}

#[tokio::test]
async fn observed_intent_then_final_current_read_fences_overlapping_terminal_commit() {
    setup();
    let pool = coauth_storage_postgres::test_utils::setup_test_pool()
        .await
        .expect("actual PostgreSQL is required for Account erasure authentication");
    let state = TestState::from_pool_with_station(pool.clone())
        .await
        .unwrap();
    let user = seed_account(&state).await;
    let config = fresh_config(&state);
    let body = request_body();
    let clock = SystemClock::default();
    let authenticated_at = Some(arkret_canonical::Timestamp::now());
    let mut earlier_transaction = state.repository().await.unwrap();
    let captured_active = current_erasure_caller(
        &mut earlier_transaction,
        &clock,
        &config,
        &user,
        authenticated_at,
    )
    .await
    .unwrap();
    assert_eq!(captured_active.status, AccountStatus::Active);
    // This second real PostgreSQL transaction atomically commits the
    // intent and terminal record while the first transaction stays open.
    let first = call(&state, &config, &user, authenticated_at, &body)
        .await
        .unwrap();
    let observed = earlier_transaction
        .user_erasure_request()
        .lookup(body.request_id.as_str())
        .await
        .unwrap()
        .unwrap();
    assert!(observed.record_issued_at.is_some());
    assert_eq!(observed.canonical_outcome, first);
    let digest = body.canonical_request_digest().unwrap().to_string();
    for (requested_digest, existing) in [
        (digest.as_str(), Some(observed.clone())),
        ("sha256:another-canonical-body", Some(observed.clone())),
        (digest.as_str(), None),
    ] {
        let error = replay_or_pending(
            &mut earlier_transaction,
            &clock,
            &config,
            &captured_active,
            authenticated_at,
            requested_digest,
            existing,
        )
        .await
        .unwrap_err();
        assert_coded(&error, arkret_wire::ReasonCode::ACCOUNT_ERASED);
    }
    let retained = earlier_transaction
        .user_erasure_request()
        .lookup(body.request_id.as_str())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(retained, observed);
    earlier_transaction.cancel().await.ok();
}

#[tokio::test]
async fn active_unissued_intent_exact_replay_keeps_its_original_bytes() {
    setup();
    let pool = coauth_storage_postgres::test_utils::setup_test_pool()
        .await
        .expect("actual PostgreSQL is required for Account erasure authentication");
    let state = TestState::from_pool_with_station(pool.clone())
        .await
        .unwrap();
    let user = seed_account(&state).await;
    let body = request_body();
    let recorded_at =
        arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let mut repo = state.repository().await.unwrap();
    let binding = repo
        .principal_did()
        .get_for_user_and_audience(&user, TEST_STATION_AUDIENCE)
        .await
        .unwrap()
        .unwrap();
    let original = arkret_canonical::canonical_json_bytes(&ErasureApplication {
        request_id: body.request_id.clone(),
        account_id: arkret_wire::AccountId::new(
            binding.principal_id,
            owning_station_id_for(&state.arkret_config),
        ),
        retention_expires_at: Timestamp::from_millisecond(recorded_at.as_millisecond() + 60_000)
            .unwrap(),
        recorded_at,
        withdrawal_window_ends_at: None,
    })
    .unwrap();
    repo.user_erasure_request()
        .insert(NewUserErasureRequest {
            request_id: body.request_id.to_string(),
            user_id: user.id,
            request_digest: body.canonical_request_digest().unwrap().to_string(),
            canonical_outcome: original.clone(),
            recorded_at,
            withdrawal_window_ends_at: None,
        })
        .await
        .unwrap();
    repo.save().await.unwrap();
    let replay = call(
        &state,
        &fresh_config(&state),
        &user,
        Some(arkret_canonical::Timestamp::now()),
        &body,
    )
    .await
    .unwrap();
    assert_eq!(replay, original);
    for authentication in [
        None,
        Some(
            arkret_canonical::Timestamp::now()
                - jiff::SignedDuration::from_secs(2)
                    .checked_mul(3600)
                    .unwrap(),
        ),
    ] {
        let refused = call(&state, &fresh_config(&state), &user, authentication, &body)
            .await
            .unwrap_err();
        assert_coded(&refused, arkret_wire::ReasonCode::REAUTHENTICATION_REQUIRED);
    }
    let refused = call(
        &state,
        &state.arkret_config,
        &user,
        Some(arkret_canonical::Timestamp::now()),
        &body,
    )
    .await
    .unwrap_err();
    assert_coded(&refused, arkret_wire::ReasonCode::REAUTHENTICATION_REQUIRED);
    let mut repo = state.repository().await.unwrap();
    let retained = repo
        .user_erasure_request()
        .lookup(body.request_id.as_str())
        .await
        .unwrap()
        .unwrap();
    assert!(retained.record_issued_at.is_none());
    assert_eq!(retained.canonical_outcome, original);
    repo.cancel().await.ok();
}

#[tokio::test]
async fn second_request_id_with_live_intent_is_erasure_request_already_pending() {
    setup();
    let pool = coauth_storage_postgres::test_utils::setup_test_pool()
        .await
        .expect("actual PostgreSQL is required for Account erasure authentication");
    let state = TestState::from_pool_with_station(pool.clone())
        .await
        .unwrap();
    let user = seed_account(&state).await;
    let config = fresh_config(&state);

    // Seed a live intent (record not yet signed), as a deployment with a
    // withdrawal window would hold between acceptance and issuance.
    let live = request_body();
    let mut repo = state.repository().await.unwrap();
    repo.user_erasure_request()
        .insert(NewUserErasureRequest {
            request_id: live.request_id.to_string(),
            user_id: user.id,
            request_digest: live.canonical_request_digest().unwrap().to_string(),
            canonical_outcome: b"{}".to_vec(),
            recorded_at: arkret_canonical::Timestamp::now(),
            withdrawal_window_ends_at: None,
        })
        .await
        .unwrap();
    repo.save().await.unwrap();

    let second = request_body();
    let error = call(
        &state,
        &config,
        &user,
        Some(arkret_canonical::Timestamp::now()),
        &second,
    )
    .await
    .unwrap_err();
    match &error {
        ArkretRouteError::CodedDetailed { code, details, .. } => {
            assert_eq!(*code, arkret_wire::ErrorCode::FAILED_PRECONDITION);
            assert_eq!(
                details,
                &vec![(
                    "reason_code",
                    serde_json::Value::String("erasure_request_already_pending".to_owned()),
                )]
            );
        }
        other => panic!("expected failed_precondition with reason_code, got {other:?}"),
    }
    assert_zero_writes(&state, &user, second.request_id.as_str()).await;
}

#[tokio::test]
async fn entry_conditions_follow_the_section_8_1_matrix() {
    setup();
    let pool = coauth_storage_postgres::test_utils::setup_test_pool()
        .await
        .expect("actual PostgreSQL is required for Account erasure authentication");
    let state = TestState::from_pool_with_station(pool.clone())
        .await
        .unwrap();
    let config = fresh_config(&state);

    // suspended: admitted.
    let user = seed_account(&state).await;
    let suspended = force_status(&state, &user, AccountStatus::Suspended).await;
    let accepted = call(
        &state,
        &config,
        &suspended,
        Some(arkret_canonical::Timestamp::now()),
        &request_body(),
    )
    .await
    .unwrap();
    let outcome: serde_json::Value = serde_json::from_slice(&accepted).unwrap();
    assert_acceptance_outcome(&outcome);

    // soft_logged_out: admitted.
    let user = seed_account(&state).await;
    let soft = force_status(&state, &user, AccountStatus::SoftLoggedOut).await;
    let accepted = call(
        &state,
        &config,
        &soft,
        Some(arkret_canonical::Timestamp::now()),
        &request_body(),
    )
    .await
    .unwrap();
    let outcome: serde_json::Value = serde_json::from_slice(&accepted).unwrap();
    assert_acceptance_outcome(&outcome);

    // locked: refused at the authentication layer with account_locked and
    // zero writes.
    let user = seed_account(&state).await;
    let locked = force_status(&state, &user, AccountStatus::Locked).await;
    let body = request_body();
    let error = call(
        &state,
        &config,
        &locked,
        Some(arkret_canonical::Timestamp::now()),
        &body,
    )
    .await
    .unwrap_err();
    assert_coded(&error, arkret_wire::ReasonCode::ACCOUNT_LOCKED);
    assert_zero_writes(&state, &locked, body.request_id.as_str()).await;

    // deactivated: refused with account_deactivated.
    let user = seed_account(&state).await;
    let deactivated = force_status(&state, &user, AccountStatus::Deactivated).await;
    let body = request_body();
    let error = call(
        &state,
        &config,
        &deactivated,
        Some(arkret_canonical::Timestamp::now()),
        &body,
    )
    .await
    .unwrap_err();
    assert_coded(&error, arkret_wire::ReasonCode::ACCOUNT_DEACTIVATED);
    assert_zero_writes(&state, &deactivated, body.request_id.as_str()).await;
}

#[tokio::test]
async fn http_cookie_alone_cannot_authorize_erasure() {
    setup();
    let pool = coauth_storage_postgres::test_utils::setup_test_pool()
        .await
        .expect("actual PostgreSQL is required for Account erasure authentication");
    let mut state = TestState::from_pool_with_station(pool.clone())
        .await
        .unwrap();
    state.arkret_config.erasure_request_max_auth_age =
        jiff::SignedDuration::from_secs(10).checked_mul(60);

    let mut repo = state.repository().await.unwrap();
    let clock = SystemClock::default();
    let mut rng = ChaChaRng::seed_from_u64(unique_test_nonce());
    let user = repo
        .user()
        .add(
            &mut rng,
            &clock,
            format!("erase{}", Ulid::generate().to_string().to_lowercase()),
        )
        .await
        .unwrap();
    let password = repo
        .user_password()
        .add(&mut rng, &clock, &user, 1, "hashed".to_owned())
        .await
        .unwrap();
    let session = repo
        .browser_session()
        .add(&mut rng, &clock, &user, None)
        .await
        .unwrap();
    // The freshness fact: a recent password authentication on the
    // session — exactly what the login handler records.
    repo.browser_session()
        .authenticate_with_password(&mut rng, &clock, &session, &password)
        .await
        .unwrap();
    repo.save().await.unwrap();
    state
        .seed_principal_binding(&user, &format!("erasure-http-{}", unique_test_nonce()))
        .await;

    let cookies = CookieHelper::new();
    cookies.import(state.cookie_jar().set_session(&session));

    // Without a session the gate endpoint is unauthenticated.
    let anonymous = state
        .request(
            Request::post("/_arkret/gate/account/erasure-requests").json(serde_json::json!({
                "request_id": format!("ak:request:{}", uuid::Uuid::now_v7()),
            })),
        )
        .await;
    anonymous.assert_status(hyper::StatusCode::UNAUTHORIZED);

    let request_id = format!("ak:request:{}", uuid::Uuid::now_v7());
    let response = state
        .request(cookies.with_cookies(
            Request::post("/_arkret/gate/account/erasure-requests").json(serde_json::json!({
                "request_id": request_id,
            })),
        ))
        .await;
    response.assert_status(hyper::StatusCode::UNAUTHORIZED);
}

#[test]
fn erasure_projection_orders_boundaries_and_preserves_the_only_hold_release() {
    use ErasureStorageBoundary::{AccountPrivateStore, BlobStore};
    use arkret_models_kernel::governance::erasure::{
        ErasureReceiptProof, ErasureScope, ErasureSubject, ErasureSubjectKind,
    };
    let home = arkret_wire::DidCoreId::new("ak:did_core:web:home.example").unwrap();
    let peer = arkret_wire::DidCoreId::new("ak:did_core:web:peer.example").unwrap();
    let id = |number: u8| format!("ak:receipt:0196419b-0000-7000-8000-{number:012}");
    let mut hold = ErasureReceipt {
        schema: ErasureReceipt::SCHEMA.into(),
        receipt_id: id(1),
        trigger:
            arkret_models_kernel::events_payloads::event_wire::ErasureTrigger::AccountStatusRecord {
                account_status_record_id:
                    "ak:account_status_record:Ae6YFfDokA1FLUx_l-MhAbSvTvoys2ZpRPmqFwrWjd9g"
                        .parse()
                        .unwrap(),
            },
        issuer_id: home.clone(),
        subject: ErasureSubject {
            kind: ErasureSubjectKind::Principal,
            subject_ref: "ak:did_core:web:alice.example".into(),
        },
        applicable_storage_boundaries: vec![AccountPrivateStore, BlobStore],
        supersedes_receipt_id: None,
        scope: Some(ErasureScope {
            storage_boundary: AccountPrivateStore,
            realm_id: None,
            target_refs: None,
            retention_policy_id: None,
            service_scope: Some("account_status.erasure_execution".into()),
        }),
        outcome: ErasureAttemptOutcome::BlockedByLegalHold,
        erased_classes: Some(Vec::new()),
        verification_linkage: None,
        legal_hold_ref: Some(arkret_canonical::canonical_sha256(&"hold").unwrap()),
        completed_at: arkret_canonical::normalize_timestamp_canonical(Timestamp::now()),
        issued_at: None,
        proofs: vec![ErasureReceiptProof {
            verification_method: arkret_wire::DidUrl::new("did:web:home.example#notary-key")
                .unwrap(),
            signature: "projection-only".into(),
        }],
    };
    let mut next = hold.clone();
    next.receipt_id = id(2);
    next.supersedes_receipt_id = Some(id(1));
    next.outcome = ErasureAttemptOutcome::Completed;
    next.legal_hold_ref = None;
    let mut blob = next.clone();
    blob.receipt_id = id(3);
    blob.scope.as_mut().unwrap().storage_boundary = BlobStore;
    blob.supersedes_receipt_id = None;
    let project = |entries| verified_receipt_winners(entries, &home, &home);
    for entries in [
        vec![blob.clone(), next.clone(), hold.clone()],
        vec![hold.clone(), next.clone(), blob.clone()],
        vec![next.clone(), blob.clone(), next.clone()],
    ] {
        assert_eq!(project(entries).unwrap(), vec![next.clone(), blob.clone()]);
    }
    let mut fork = next.clone();
    fork.receipt_id = id(4);
    assert!(project(vec![next.clone(), fork]).is_err());
    blob.applicable_storage_boundaries = vec![BlobStore];
    assert!(project(vec![next.clone(), blob]).is_err());
    hold.completed_at += jiff::SignedDuration::from_millis(1);
    assert!(project(vec![next.clone(), hold]).is_err());
    let mut empty = next;
    empty.scope = None;
    empty.applicable_storage_boundaries.clear();
    empty.erased_classes = None;
    empty.supersedes_receipt_id = None;
    empty.outcome = ErasureAttemptOutcome::NoApplicableBoundaries;
    assert!(project(vec![empty.clone()]).is_err());
    empty.issuer_id = peer;
    assert_eq!(
        project(vec![empty.clone(), empty.clone()]).unwrap(),
        vec![empty.clone()]
    );
    let mut duplicate = empty.clone();
    duplicate.receipt_id = id(5);
    assert!(project(vec![empty, duplicate]).is_err());
}

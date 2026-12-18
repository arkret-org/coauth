//! `POST /_arkret/gate/account/erasure-requests` —
//! `ak.gate.account.erasure_request.command.create.v1` (account-lifecycle.md §8.1).
//!
//! The only client entry point for self-initiated account erasure. The
//! Account Authority (coauth) accepts it directly on the gate surface and
//! does exactly three things, all inside this service and inside one
//! database transaction:
//!
//! 1. authenticates the holder as a high-risk action, judging authentication freshness from its own
//!    local facts (the browser session's most recent login / passkey authentication — coauth is the
//!    only party holding them);
//! 2. durably records the erasure intent (`user_erasure_requests`), which is also the idempotency
//!    carrier for the three-state `request_id` contract;
//! 3. continues the existing `erasure_pending` AccountStatusRecord issuance flow: issuer-ledger
//!    append + signature via [`author_and_enqueue_transition`], durable publication job, and the
//!    shared deactivation/projection-rewrite fanout jobs that already implement §8.
//!
//! This deployment grants **no withdrawal window** (§8.1 explicitly allows a
//! zero-length window as deployment governance), so acceptance and record
//! signing commit atomically and `withdrawal_window_ends_at` is always
//! omitted from the outcome. A deployment that later wants a non-zero window
//! must defer step 3 until the window ends and keep the intent live until
//! then.
//!
//! The success response is an acceptance confirmation only: it proves the
//! intent is durably recorded, not that physical erasure completed —
//! completion is observed through the account-status read surface and the
//! erasure receipt rail.
use arkret_canonical::Timestamp;
use arkret_models_identity::{AccountRequestErasureRequestBody, AccountRequestErasureResponseBody};
use arkret_models_kernel::objects::account_status::AccountStatus;
use coauth_config::ArkretConfig;
use coauth_data::queue::{
    AccountProjectionRewriteJob, DeactivateUserJob, QueueJobRepositoryExt as _,
};
use coauth_data::user::{PrincipalDidRepository as _, UserRepository as _};
use coauth_data::{
    BoxRepository, Clock, NewUserErasureRequest, RepositoryAccess as _, User, UserPatch,
};
use coauth_keyring::Keyring;
use coauth_principal::ConnectorAdmin;
use rand_core::RngCore;
use salvo::prelude::*;

use super::ArkretRouteError;
use crate::handlers::common::{DepotExt, extract_session_info, make_clock, make_rng};
use crate::services::account_status_publication::{
    author_and_enqueue_transition, validate_transition_plan,
};
use crate::services::station_trust::owning_station_id_for;

/// `reason_code` stamped on the self-service `erasure_pending` record so the
/// record expresses its trigger source (§8.1: SHOULD, e.g. `gdpr_request`).
const SELF_ERASURE_REASON_CODE: &str = "gdpr_request";

/// Byte-preserving acceptance response: replays must return the stored
/// canonical outcome verbatim, so the handler renders raw canonical JSON
/// bytes instead of re-serializing a struct.
pub struct ErasureAcceptanceCanonicalJson(Vec<u8>);

impl Scribe for ErasureAcceptanceCanonicalJson {
    fn render(self, response: &mut Response) {
        response.headers_mut().insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/json"),
        );
        response
            .write_body(self.0)
            .expect("erasure acceptance canonical JSON response body is writable");
    }
}

#[cfg(feature = "openapi")]
impl salvo::oapi::EndpointOutRegister for ErasureAcceptanceCanonicalJson {
    fn register(components: &mut salvo::oapi::Components, operation: &mut salvo::oapi::Operation) {
        use salvo::oapi::{Content, Response, ToSchema};
        operation.responses.insert(
            "200",
            Response::new("Erasure requested").add_content(
                "application/json",
                Content::new(AccountRequestErasureResponseBody::to_schema(components)),
            ),
        );
    }
}

/// `POST /_arkret/gate/account/erasure-requests`.
#[cfg_attr(feature = "openapi", salvo::oapi::endpoint(request_body = AccountRequestErasureRequestBody))]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
pub async fn request_account_erasure(
    req: &mut Request,
    depot: &Depot,
) -> Result<ErasureAcceptanceCanonicalJson, ArkretRouteError> {
    let body: AccountRequestErasureRequestBody = req
        .parse_json()
        .await
        .map_err(|_| ArkretRouteError::BadRequest("invalid json body".to_owned()))?;

    let arkret_config = depot.arkret_config()?;
    let keyring = depot.keyring()?;
    let station = depot.station()?;
    let clock = make_clock();
    let mut rng = make_rng();

    let session_info = extract_session_info(req, depot);
    let mut repo = depot.repo().await?;

    // Authenticate the holder from the coauth browser session. The lookup is
    // deliberately NOT `load_active_session`: that helper filters on
    // `User::is_valid()` (status == active), while §8.1 admits
    // `soft_logged_out` and `suspended` accounts to this operation. The
    // status matrix is applied explicitly below instead.
    let caller = async {
        let session_id = session_info.current_session_id().ok_or_else(|| {
            ArkretRouteError::Unauthorized(
                "account erasure requests require an authenticated session".to_owned(),
            )
        })?;
        let session = repo
            .browser_session()
            .lookup(session_id)
            .await?
            .ok_or_else(|| {
                ArkretRouteError::Unauthorized("session is finished or unknown".to_owned())
            })?;
        // Status is disclosed only after the authenticated cookie resolved
        // to its actual bound session and user. An issued terminal record
        // fences retries even before the asynchronous session cleanup runs.
        require_erasure_entry_status(&session.user)?;
        if session.finished_at.is_some() {
            return Err(ArkretRouteError::Unauthorized(
                "session is finished or unknown".to_owned(),
            ));
        }
        let last_authenticated_at = repo
            .browser_session()
            .get_last_authentication(&session)
            .await?
            .map(|authentication| authentication.created_at);
        Ok::<_, ArkretRouteError>((session.user.clone(), last_authenticated_at))
    }
    .await;
    let (user, last_authenticated_at) = match caller {
        Ok(caller) => caller,
        Err(error) => {
            repo.cancel().await.ok();
            return Err(error);
        }
    };

    let issuer_context =
        crate::services::account_status_publication::AccountStatusIssuerContext::from_depot(depot)?;
    let accepted = accept_erasure_request(
        &mut repo,
        &mut *rng,
        &*clock,
        &arkret_config,
        &keyring,
        station.as_ref(),
        &user,
        last_authenticated_at,
        &body,
        &issuer_context,
    )
    .await;
    match accepted {
        Ok(canonical_outcome) => {
            repo.save().await?;
            Ok(ErasureAcceptanceCanonicalJson(canonical_outcome))
        }
        Err(error) => {
            // Every refusal path is zero-write by construction; rolling the
            // transaction back keeps that guarantee even for failures after
            // the intent insert (e.g. a ledger conflict during issuance).
            repo.cancel().await.ok();
            Err(error)
        }
    }
}

/// Transport-independent §8.1 acceptance semantics.
///
/// On success the durable intent row, the signed issuer-ledger record, the
/// user status patch, the publication job and the §8 fanout jobs are all
/// pending in `repo`'s open transaction and the exact canonical acceptance
/// outcome bytes are returned; the caller commits. On error nothing must be
/// committed — the caller rolls back, which makes every refusal zero-write.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn accept_erasure_request(
    repo: &mut BoxRepository,
    rng: &mut (dyn RngCore + Send),
    clock: &dyn Clock,
    arkret_config: &ArkretConfig,
    keyring: &Keyring,
    station: &dyn ConnectorAdmin,
    user: &User,
    last_authenticated_at: Option<Timestamp>,
    body: &AccountRequestErasureRequestBody,
    issuer_context: &crate::services::account_status_publication::AccountStatusIssuerContext,
) -> Result<Vec<u8>, ArkretRouteError> {
    let current_user =
        current_erasure_caller(repo, clock, arkret_config, user, last_authenticated_at).await?;
    let user = &current_user;
    let now = arkret_canonical::normalize_timestamp_canonical(clock.now());
    let request_digest = body
        .canonical_request_digest()
        .map_err(|error| ArkretRouteError::BadRequest(error.to_string()))?
        .to_string();
    let request_id = body.request_id.to_string();

    // ── Idempotency (§8.1): exact replay returns the first recorded
    // outcome byte-for-byte; the same request_id with different canonical
    // bytes — or a request_id owned by another account — is
    // `duplicate_conflict` with zero writes.
    let existing = repo.user_erasure_request().lookup(&request_id).await?;
    if let Some(existing) = existing {
        return replay_or_pending(
            repo,
            clock,
            arkret_config,
            user,
            last_authenticated_at,
            &request_digest,
            Some(existing),
        )
        .await;
    }

    // ── Single live intent (§8.1): a different request_id while a live
    // (record not yet signed) intent exists is `failed_precondition` with
    // reason_code `erasure_request_already_pending`.
    if repo
        .user_erasure_request()
        .find_live_for_user(user.id)
        .await?
        .is_some()
    {
        return Err(already_pending());
    }

    // ── Durable principal binding: the acceptance outcome and the record
    // both carry the bound principal identity.
    let (_destination_name, audience) = station.account_status_destination().map_err(|error| {
        ArkretRouteError::coded(
            StatusCode::PRECONDITION_FAILED,
            arkret_wire::ErrorCode::FAILED_PRECONDITION,
            error.to_string(),
        )
    })?;
    let binding = repo
        .principal_did()
        .get_for_user_and_audience(user, audience.as_str())
        .await?
        .ok_or_else(|| {
            ArkretRouteError::coded(
                StatusCode::PRECONDITION_FAILED,
                arkret_wire::ErrorCode::PRINCIPAL_UNKNOWN,
                "principal_unknown",
            )
        })?;

    // ── Acceptance outcome. This deployment grants no withdrawal window, so
    // the field is omitted (§8.1: MUST omit when not configured).
    let outcome = AccountRequestErasureResponseBody {
        request_id: body.request_id.clone(),
        principal_id: binding.principal_id.clone(),
        recorded_at: now,
        withdrawal_window_ends_at: None,
    };
    outcome.validate()?;
    let canonical_outcome = arkret_canonical::canonical_json_bytes(&outcome)?;

    // ── Durable intent record. The insert races both on request_id and on
    // the single live-intent slot per user; losing either race re-applies
    // the idempotency rules.
    let inserted = repo
        .user_erasure_request()
        .insert(NewUserErasureRequest {
            request_id: request_id.clone(),
            user_id: user.id,
            request_digest: request_digest.clone(),
            canonical_outcome: canonical_outcome.clone(),
            recorded_at: now,
            withdrawal_window_ends_at: None,
        })
        .await?;
    if !inserted {
        let existing = repo.user_erasure_request().lookup(&request_id).await?;
        return replay_or_pending(
            repo,
            clock,
            arkret_config,
            user,
            last_authenticated_at,
            &request_digest,
            existing,
        )
        .await;
    }

    // ── Trigger the existing `erasure_pending` issuance flow (§8): sign and
    // append the issuer-ledger record, patch the local status truth source,
    // enqueue the exact durable publication, and schedule the shared §8
    // fanout jobs (session teardown + projection rewrite). All of it commits
    // with the intent in one transaction — receipt and issuance are same-side
    // by design, so no cross-service intermediate state exists.
    let plan = author_and_enqueue_transition(
        repo,
        rng,
        clock,
        station,
        keyring,
        owning_station_id_for(arkret_config).as_str(),
        user,
        &binding,
        AccountStatus::ErasurePending,
        Some(SELF_ERASURE_REASON_CODE.to_owned()),
        now,
        issuer_context,
    )
    .await
    .map_err(|error| {
        ArkretRouteError::coded(
            StatusCode::PRECONDITION_FAILED,
            arkret_wire::ErrorCode::FAILED_PRECONDITION,
            error.to_string(),
        )
    })?;
    validate_transition_plan(user, &binding, AccountStatus::ErasurePending, &plan).map_err(
        |error| {
            ArkretRouteError::coded(
                StatusCode::PRECONDITION_FAILED,
                arkret_wire::ErrorCode::FAILED_PRECONDITION,
                error.to_string(),
            )
        },
    )?;
    let record_id = plan.body.record().account_status_record_id.to_string();

    let updated_user = repo
        .user()
        .patch(
            clock,
            user.clone(),
            UserPatch {
                status: Some(AccountStatus::ErasurePending),
                ..UserPatch::default()
            },
        )
        .await?;

    // Shared §8 fanout: DeactivateUserJob tears down local sessions without
    // downgrading the terminal status (`principal_erase = true` also keeps it
    // from issuing a second connector command — the signed record is the only
    // erasure command); AccountProjectionRewriteJob rewrites local account
    // projections for the erasure lifecycle.
    repo.queue_job()
        .schedule_job(rng, clock, DeactivateUserJob::new(&updated_user, true))
        .await?;
    repo.queue_job()
        .schedule_job(
            rng,
            clock,
            AccountProjectionRewriteJob::new(&updated_user, true),
        )
        .await?;

    // The record is signed in this same transaction, so the intent stops
    // being "live" immediately: with a zero withdrawal window there is no
    // interval in which a second request_id could observe a live intent
    // after commit.
    repo.user_erasure_request()
        .mark_record_issued(&request_id, &record_id, now)
        .await?;

    Ok(canonical_outcome)
}

async fn current_erasure_caller(
    repo: &mut BoxRepository,
    clock: &dyn Clock,
    arkret_config: &ArkretConfig,
    user: &User,
    last_authenticated_at: Option<Timestamp>,
) -> Result<User, ArkretRouteError> {
    let current_user = repo
        .user()
        .lookup(user.id)
        .await?
        .ok_or_else(|| ArkretRouteError::Unauthorized("session user is unknown".to_owned()))?;
    require_erasure_entry_status(&current_user)?;
    // ── Fresh high-risk action authentication (§8.1): judged locally from
    // this deployment's own authentication facts. No configured policy, no
    // authentication fact, or a stale one all fail closed with zero writes.
    let now = arkret_canonical::normalize_timestamp_canonical(clock.now());
    let fresh = arkret_config
        .erasure_request_max_auth_age
        .is_some_and(|max_age| {
            last_authenticated_at
                .is_some_and(|authenticated_at| now.duration_since(authenticated_at) <= max_age)
        });
    if !fresh {
        return Err(ArkretRouteError::coded(
            StatusCode::UNAUTHORIZED,
            arkret_wire::ErrorCode::REAUTHENTICATION_REQUIRED,
            "this high-risk action requires fresh authentication",
        ));
    }
    Ok(current_user)
}

async fn replay_or_pending(
    repo: &mut BoxRepository,
    clock: &dyn Clock,
    arkret_config: &ArkretConfig,
    user: &User,
    last_authenticated_at: Option<Timestamp>,
    request_digest: &str,
    existing: Option<coauth_data::UserErasureRequest>,
) -> Result<Vec<u8>, ArkretRouteError> {
    // The immutable outcome was observed before this final current read.
    // At READ COMMITTED an issued intent and its terminal status commit
    // together, so this cannot answer 200 from an earlier Active snapshot.
    // A live outcome can linearize at this read without a new lock or network.
    let current =
        current_erasure_caller(repo, clock, arkret_config, user, last_authenticated_at).await?;
    match existing {
        Some(existing)
            if existing.user_id == current.id && existing.request_digest == request_digest =>
        {
            Ok(existing.canonical_outcome)
        }
        Some(_) => Err(duplicate_conflict()),
        None => Err(already_pending()),
    }
}

fn require_erasure_entry_status(user: &User) -> Result<(), ArkretRouteError> {
    match user.status {
        AccountStatus::Active | AccountStatus::SoftLoggedOut | AccountStatus::Suspended => {}
        AccountStatus::Locked => {
            return Err(ArkretRouteError::coded(
                StatusCode::UNAUTHORIZED,
                arkret_wire::ErrorCode::ACCOUNT_LOCKED,
                "account is locked",
            ));
        }
        AccountStatus::Deactivated => {
            return Err(ArkretRouteError::coded(
                StatusCode::UNAUTHORIZED,
                arkret_wire::ErrorCode::ACCOUNT_DEACTIVATED,
                "account is deactivated",
            ));
        }
        AccountStatus::ErasurePending => {
            return Err(ArkretRouteError::coded(
                StatusCode::UNAUTHORIZED,
                arkret_wire::ErrorCode::ACCOUNT_ERASED,
                "account erasure is already pending",
            ));
        }
    }
    Ok(())
}

fn duplicate_conflict() -> ArkretRouteError {
    ArkretRouteError::coded(
        StatusCode::CONFLICT,
        arkret_wire::ErrorCode::DUPLICATE_CONFLICT,
        "request_id was already used for a different erasure request",
    )
}

fn already_pending() -> ArkretRouteError {
    ArkretRouteError::CodedDetailed {
        status: StatusCode::CONFLICT,
        code: arkret_wire::ErrorCode::FAILED_PRECONDITION,
        message: "a live erasure intent is already recorded for this account".to_owned(),
        details: vec![(
            "reason_code",
            serde_json::Value::String("erasure_request_already_pending".to_owned()),
        )],
    }
}

#[cfg(test)]
mod tests {
    use coauth_data::SystemClock;
    use hyper::Request;
    use jiff::SignedDuration;
    use rand_chacha::ChaChaRng;
    use rand_core::SeedableRng;
    use ulid::Ulid;

    use super::*;
    use crate::handlers::test_utils::{
        CookieHelper, RequestBuilderExt, ResponseExt, TEST_STATION_AUDIENCE, TestState, setup,
        unique_test_nonce,
    };
    use crate::salvo_utils::SessionInfoExt as _;

    fn assert_acceptance_outcome(outcome: &serde_json::Value) {
        let accepted: AccountRequestErasureResponseBody =
            serde_json::from_value(outcome.clone()).unwrap();
        accepted.validate().unwrap();
        assert_eq!(
            outcome
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect::<std::collections::BTreeSet<_>>(),
            std::collections::BTreeSet::from(["request_id", "principal_id", "recorded_at"]),
        );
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
        assert_coded(&error, arkret_wire::ErrorCode::REAUTHENTICATION_REQUIRED);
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
        assert_coded(&error, arkret_wire::ErrorCode::REAUTHENTICATION_REQUIRED);
        assert_zero_writes(&state, &user, body.request_id.as_str()).await;

        let error = call(&state, &config, &user, None, &body).await.unwrap_err();
        assert_coded(&error, arkret_wire::ErrorCode::REAUTHENTICATION_REQUIRED);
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
        assert_eq!(outcome["request_id"], body.request_id.as_str());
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
        assert_coded(&error, arkret_wire::ErrorCode::ACCOUNT_ERASED);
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
        assert_coded(&error, arkret_wire::ErrorCode::ACCOUNT_ERASED);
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
        assert_coded(&error, arkret_wire::ErrorCode::ACCOUNT_ERASED);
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
            assert_coded(&error, arkret_wire::ErrorCode::ACCOUNT_ERASED);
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
        let original = arkret_canonical::canonical_json_bytes(&AccountRequestErasureResponseBody {
            request_id: body.request_id.clone(),
            principal_id: binding.principal_id,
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
            assert_coded(&refused, arkret_wire::ErrorCode::REAUTHENTICATION_REQUIRED);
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
        assert_coded(&refused, arkret_wire::ErrorCode::REAUTHENTICATION_REQUIRED);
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
        assert_coded(&error, arkret_wire::ErrorCode::ACCOUNT_LOCKED);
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
        assert_coded(&error, arkret_wire::ErrorCode::ACCOUNT_DEACTIVATED);
        assert_zero_writes(&state, &deactivated, body.request_id.as_str()).await;
    }

    #[tokio::test]
    async fn http_terminal_record_fences_live_and_finished_bound_browser_sessions() {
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
        response.assert_status(hyper::StatusCode::OK);
        let first_body = response.body().to_owned();
        let outcome: serde_json::Value = serde_json::from_str(&first_body).unwrap();
        assert_acceptance_outcome(&outcome);
        assert_eq!(outcome["request_id"], request_id);
        assert!(outcome.get("withdrawal_window_ends_at").is_none());

        // No dispatcher runs in TestState: the browser session is still
        // live, while the authority record already committed terminal.
        let replay = state
            .request(cookies.with_cookies(
                Request::post("/_arkret/gate/account/erasure-requests").json(serde_json::json!({
                    "request_id": request_id,
                })),
            ))
            .await;
        replay.assert_status(hyper::StatusCode::UNAUTHORIZED);
        let error: arkret_wire::problem_details::Problem = replay.json();
        assert_eq!(error.code(), "account_erased");
        let mut repo = state.repository().await.unwrap();
        assert!(
            repo.browser_session()
                .lookup(session.id)
                .await
                .unwrap()
                .unwrap()
                .finished_at
                .is_none()
        );
        let stored = repo
            .user_erasure_request()
            .lookup(&request_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.canonical_outcome, first_body.as_bytes());
        repo.browser_session()
            .finish(&clock, session.clone())
            .await
            .unwrap();
        repo.save().await.unwrap();
        let finished = state
            .request(
                cookies.with_cookies(
                    Request::post("/_arkret/gate/account/erasure-requests")
                        .json(serde_json::json!({"request_id":request_id})),
                ),
            )
            .await;
        finished.assert_status(hyper::StatusCode::UNAUTHORIZED);
        let error: arkret_wire::problem_details::Problem = finished.json();
        assert_eq!(error.code(), "account_erased");

        // A distinct request_id now fails at the authentication layer:
        // the account is erasure_pending.
        let after = state
            .request(cookies.with_cookies(
                Request::post("/_arkret/gate/account/erasure-requests").json(serde_json::json!({
                    "request_id": format!("ak:request:{}", uuid::Uuid::now_v7()),
                })),
            ))
            .await;
        after.assert_status(hyper::StatusCode::UNAUTHORIZED);
        let error: arkret_wire::problem_details::Problem = after.json();
        assert_eq!(error.code(), "account_erased");
    }
}

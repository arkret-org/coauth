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
        .schedule_job(rng, clock, DeactivateUserJob::new(&updated_user))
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
mod tests;

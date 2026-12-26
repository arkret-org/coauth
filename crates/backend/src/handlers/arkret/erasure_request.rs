//! Account erasure with a durable holder-bound application and renewable read access.
use arkret_canonical::Timestamp;
use arkret_models_identity::{
    AccountErasureRecoverRequestBody, AccountHandoffAllowedOperation,
    AccountRequestErasureRequestBody, AccountRequestErasureResponseBody, ErasureApplication,
    ErasureReadGrant,
};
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
use crate::handlers::common::{DepotExt, make_clock, make_rng};
use crate::services::account_status_publication::{
    author_and_enqueue_transition, validate_transition_plan,
};
use crate::services::station_trust::owning_station_id_for;

/// `reason_code` stamped on the self-service `erasure_pending` record so the
/// record expresses its trigger source (§8.1: SHOULD, e.g. `gdpr_request`).
const SELF_ERASURE_REASON_CODE: &str = "gdpr_request";

use arkret_models_kernel::governance::erasure::{
    AccountErasureStatusResponseBody, ErasureAttemptOutcome, ErasureReceipt, ErasureState,
    ErasureStorageBoundary,
};
use base64ct::{Base64UrlUnpadded as B64, Encoding};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

use crate::services::dpop::{dpop_authorization_token, dpop_header_from_request, dpop_htu};

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredApplication {
    application: ErasureApplication,
    issuer_id: arkret_wire::DidCoreId,
    holder_jkt: String,
    ticket_key: [u8; 32],
}

mod pages;

/// Only the retention horizon crosses the private channel. The ticket key and
/// holder binding stay with the issuer.
pub(crate) fn erasure_retention(
    row: &coauth_data::erasure_request::UserErasureRequest,
    account: &arkret_wire::AccountId,
    authority: &arkret_wire::DidCoreId,
) -> anyhow::Result<Timestamp> {
    let stored: StoredApplication = serde_json::from_slice(&row.canonical_outcome)?;
    stored.application.validate()?;
    anyhow::ensure!(
        stored.application.request_id.as_str() == row.request_id
            && &stored.application.account_id == account
            && &stored.issuer_id == authority,
        "erasure application differs from signed record"
    );
    Ok(stored.application.retention_expires_at)
}

fn invalid_holder() -> ArkretRouteError {
    ArkretRouteError::Unauthorized("missing or invalid holder proof".into())
}

impl StoredApplication {
    fn load(bytes: &[u8], holder: &str, now: Timestamp) -> Result<Self, ArkretRouteError> {
        let record: Self = serde_json::from_slice(bytes).map_err(|_| ArkretRouteError::NotFound)?;
        if record.holder_jkt != holder || now >= record.application.retention_expires_at {
            return Err(ArkretRouteError::NotFound);
        }
        record.application.validate()?;
        Ok(record)
    }

    fn mac(&self, prefix: &[u8]) -> Hmac<Sha256> {
        let mut mac =
            Hmac::<Sha256>::new_from_slice(&self.ticket_key).expect("fixed length HMAC key");
        mac.update(self.application.request_id.as_str().as_bytes());
        mac.update(prefix);
        mac
    }

    fn issue(
        self,
        now: Timestamp,
        rng: &mut (dyn RngCore + Send),
    ) -> Result<AccountRequestErasureResponseBody, ArkretRouteError> {
        let expires_at = Timestamp::from_millisecond(
            (now.as_millisecond() + 300_000)
                .min(self.application.retention_expires_at.as_millisecond()),
        )
        .map_err(|_| ArkretRouteError::NotFound)?;
        let mut raw = [0u8; 56];
        raw[..8].copy_from_slice(&expires_at.as_millisecond().to_be_bytes());
        rng.fill_bytes(&mut raw[8..24]);
        let tag = self.mac(&raw[..24]).finalize().into_bytes();
        raw[24..].copy_from_slice(&tag);
        let outcome = AccountRequestErasureResponseBody {
            application: self.application,
            read_grant: ErasureReadGrant {
                expires_at,
                erasure_status_token: B64::encode_string(&raw),
            },
        };
        outcome.validate()?;
        Ok(outcome)
    }

    fn check(&self, token: &str, now: Timestamp) -> Result<(), ArkretRouteError> {
        if token.len() != 75 {
            return Err(invalid_holder());
        }
        let raw = B64::decode_vec(token).map_err(|_| invalid_holder())?;
        if raw.len() != 56 {
            return Err(invalid_holder());
        }
        self.mac(&raw[..24])
            .verify_slice(&raw[24..])
            .map_err(|_| invalid_holder())?;
        let expires = i64::from_be_bytes(raw[..8].try_into().map_err(|_| invalid_holder())?);
        if now.as_millisecond() >= expires {
            return Err(ArkretRouteError::CodedDetailed {
                status: StatusCode::UNAUTHORIZED,
                code: arkret_wire::ErrorCode::AUTH_EXPIRED,
                message: "erasure read grant expired".into(),
                details: vec![(
                    "reason_code",
                    serde_json::Value::String("erasure_status_token_expired".into()),
                )],
            });
        }
        Ok(())
    }
}

pub struct ErasureAcceptanceCanonicalJson(Vec<u8>);

impl Scribe for ErasureAcceptanceCanonicalJson {
    fn render(self, response: &mut Response) {
        response.status_code(StatusCode::ACCEPTED);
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
            "202",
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

    let token = dpop_authorization_token(req).ok_or_else(invalid_holder)?;
    let mut repo = depot.repo().await?;
    let issuer = owning_station_id_for(&arkret_config);
    let grant = if let Ok(secret) = arkret_identifiers::SessionGrantSecret::new(token) {
        repo.oauth_session_grant()
            .lookup_by_secret(&issuer, &secret)
            .await?
    } else {
        None
    };
    let (account, session_id, holder, handoff, expected_principal, audience) =
        if let Some(grant) = grant.as_ref() {
            let claims = &grant.metadata;
            claims.validate()?;
            if grant.grant_id != claims.id
                || grant.issuer_id != claims.issuer_id
                || grant.subject_id != claims.account_id.principal_id
                || grant.audience_id != claims.audience_id
                || claims.credential_class
                    != arkret_models_identity::SessionGrantCredentialClass::Standard
                || !matches!(
                    claims.holder_binding,
                    arkret_models_identity::SessionGrantHolderBinding::HumanDevice { .. }
                )
                || grant.device_id.as_deref()
                    != claims.device_binding.as_ref().map(|b| b.device_id.as_str())
                || grant.device_id.is_none()
            {
                return Err(invalid_holder());
            }
            let proof = verify_reader(req, depot, token, clock.now()).await?;
            if claims
                .session_public_key
                .thumbprint_sha256()
                .map_err(|_| invalid_holder())?
                != proof
            {
                return Err(invalid_holder());
            }
            (
                grant
                    .local_account_id
                    .as_str()
                    .parse()
                    .map_err(|_| invalid_holder())?,
                grant.browser_session_id,
                proof,
                false,
                Some(claims.account_id.principal_id.clone()),
                claims.account_id.station_id.to_string(),
            )
        } else {
            repo.cancel().await?;
            let (grant, _) = super::account_handoff::authenticate_account_handoff(
                req,
                depot,
                AccountHandoffAllowedOperation::RequestErasure,
            )
            .await?;
            repo = depot.repo().await?;
            (
                grant.local_account_id,
                grant.browser_session_id,
                grant.cnf_jkt,
                true,
                None,
                grant.audience_id,
            )
        };
    let session = repo
        .browser_session()
        .lookup(session_id.ok_or_else(invalid_holder)?)
        .await?
        .ok_or_else(invalid_holder)?;
    if session.user.id != account {
        return Err(invalid_holder());
    }
    // Erasure closes both the grant and the browser session. Only after exact
    // credential, holder and owner checks may we expose the lifecycle refusal.
    if let Some(grant) = grant.as_ref() {
        require_erasure_entry_status(&session.user)?;
        if !grant.is_active(&*clock) {
            return Err(invalid_holder());
        }
    }
    if session.finished_at.is_some() {
        return Err(invalid_holder());
    }
    let last_authenticated_at = repo
        .browser_session()
        .get_last_authentication(&session)
        .await?
        .map(|a| a.created_at);
    let user = session.user;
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
        &holder,
        handoff,
        &issuer_context,
    )
    .await;
    match accepted {
        Ok(canonical_outcome) => {
            let now = clock.now();
            let record = StoredApplication::load(&canonical_outcome, &holder, now)?;
            if record.issuer_id != issuer
                || record.application.account_id.station_id.as_str() != audience
                || expected_principal
                    .as_ref()
                    .is_some_and(|id| id != &record.application.account_id.principal_id)
                || record.application.request_id != body.request_id
            {
                repo.cancel().await?;
                return Err(invalid_holder());
            }
            let response = arkret_canonical::canonical_json_bytes(&record.issue(now, &mut *rng)?)?;
            repo.save().await?;
            Ok(ErasureAcceptanceCanonicalJson(response))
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
    holder: &str,
    handoff: bool,
    issuer_context: &crate::services::account_status_publication::AccountStatusIssuerContext,
) -> Result<Vec<u8>, ArkretRouteError> {
    // Serialize all devices on the account row, including different request IDs.
    // Re-read status and freshness after the wait, before lookup or issuance.
    let locked = repo
        .user()
        .lookup_for_gate(user.id)
        .await?
        .ok_or_else(|| ArkretRouteError::Unauthorized("session user is unknown".to_owned()))?;
    if handoff
        && !matches!(
            locked.status,
            AccountStatus::Deactivated | AccountStatus::SoftLoggedOut
        )
    {
        return Err(invalid_holder());
    }
    require_erasure_freshness(
        clock,
        arkret_config,
        &locked,
        last_authenticated_at,
        handoff,
    )?;
    let user = &locked;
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
                arkret_wire::ReasonCode::PRINCIPAL_UNKNOWN,
                "principal_unknown",
            )
        })?;

    // ── Acceptance outcome. This deployment grants no withdrawal window, so
    // the field is omitted (§8.1: MUST omit when not configured).
    let outcome = ErasureApplication {
        request_id: body.request_id.clone(),
        account_id: arkret_wire::AccountId::new(
            binding.principal_id.clone(),
            binding.audience_id.clone(),
        ),
        retention_expires_at: Timestamp::from_millisecond(now.as_millisecond() + 30 * 86_400_000)
            .map_err(|_| ArkretRouteError::NotFound)?,
        recorded_at: now,
        withdrawal_window_ends_at: None,
    };
    outcome.validate()?;
    let mut ticket_key = [0u8; 32];
    rng.fill_bytes(&mut ticket_key);
    let canonical_outcome = arkret_canonical::canonical_json_bytes(&StoredApplication {
        application: outcome,
        issuer_id: owning_station_id_for(arkret_config),
        holder_jkt: holder.to_owned(),
        ticket_key,
    })?;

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
    require_erasure_freshness(
        clock,
        arkret_config,
        &current_user,
        last_authenticated_at,
        false,
    )?;
    Ok(current_user)
}

fn require_erasure_freshness(
    clock: &dyn Clock,
    arkret_config: &ArkretConfig,
    current_user: &User,
    last_authenticated_at: Option<Timestamp>,
    handoff: bool,
) -> Result<(), ArkretRouteError> {
    if !(handoff && current_user.status == AccountStatus::Deactivated) {
        require_erasure_entry_status(current_user)?;
    }
    // ── Fresh high-risk action authentication (§8.1): judged locally from
    // this deployment's own authentication facts. No configured policy, no
    // authentication fact, or a stale one all fail closed with zero writes.
    let now = arkret_canonical::normalize_timestamp_canonical(clock.now());
    let fresh = arkret_config
        .erasure_request_max_auth_age
        .is_some_and(|max_age| {
            last_authenticated_at.is_some_and(|authenticated_at| {
                authenticated_at <= now && now.duration_since(authenticated_at) <= max_age
            })
        });
    if !fresh {
        return Err(ArkretRouteError::coded(
            StatusCode::UNAUTHORIZED,
            arkret_wire::ReasonCode::REAUTHENTICATION_REQUIRED,
            "this high-risk action requires fresh authentication",
        ));
    }
    Ok(())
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
                arkret_wire::ReasonCode::ACCOUNT_LOCKED,
                "account is locked",
            ));
        }
        AccountStatus::Deactivated => {
            return Err(ArkretRouteError::coded(
                StatusCode::UNAUTHORIZED,
                arkret_wire::ReasonCode::ACCOUNT_DEACTIVATED,
                "account is deactivated",
            ));
        }
        AccountStatus::ErasurePending => {
            return Err(ArkretRouteError::coded(
                StatusCode::UNAUTHORIZED,
                arkret_wire::ReasonCode::ACCOUNT_ERASED,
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

async fn verify_reader(
    req: &Request,
    depot: &Depot,
    token: &str,
    now: Timestamp,
) -> Result<String, ArkretRouteError> {
    let header = dpop_header_from_request(req).ok_or_else(invalid_holder)?;
    let htu = dpop_htu(&depot.url_builder()?.http_base(), req);
    let proof = depot
        .dpop_verifier()?
        .verify(&header, req.method().as_str(), &htu, now, Some(token))
        .await
        .map_err(|_| invalid_holder())?;
    Ok(proof.jkt)
}

fn verify_recovery(
    body: &AccountErasureRecoverRequestBody,
    issuer: &arkret_wire::DidCoreId,
    now: Timestamp,
) -> Result<String, ArkretRouteError> {
    if &body.target_service_id != issuer
        || body.holder_public_key.len() != 43
        || body.signature.len() != 86
    {
        return Err(invalid_holder());
    }
    let raw: [u8; 32] = B64::decode_vec(&body.holder_public_key)
        .map_err(|_| invalid_holder())?
        .try_into()
        .map_err(|_| invalid_holder())?;
    let key = arkret_signatures::native_ed25519_key(&raw).map_err(|_| invalid_holder())?;
    let signature = ed25519_dalek::Signature::from_slice(
        &B64::decode_vec(&body.signature).map_err(|_| invalid_holder())?,
    )
    .map_err(|_| invalid_holder())?;
    key.verify_strict(
        &body.signing_bytes().map_err(|_| invalid_holder())?,
        &signature,
    )
    .map_err(|_| invalid_holder())?;
    if !body.is_fresh(now) {
        return Err(invalid_holder());
    }
    let jwk = format!(
        r#"{{"crv":"Ed25519","kty":"OKP","x":"{}"}}"#,
        body.holder_public_key
    );
    Ok(B64::encode_string(&Sha256::digest(jwk.as_bytes())))
}

#[cfg_attr(feature="openapi", salvo::oapi::endpoint(request_body=AccountErasureRecoverRequestBody))]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
pub async fn recover_account_erasure(
    req: &mut Request,
    depot: &Depot,
) -> Result<Json<AccountRequestErasureResponseBody>, ArkretRouteError> {
    let body: AccountErasureRecoverRequestBody =
        req.parse_json().await.map_err(|_| invalid_holder())?;
    let issuer = owning_station_id_for(&depot.arkret_config()?);
    let holder = verify_recovery(&body, &issuer, make_clock().now())?;
    let mut repo = depot.read_repo().await?;
    let row = repo
        .user_erasure_request()
        .lookup(body.request_id.as_str())
        .await?
        .ok_or(ArkretRouteError::NotFound)?;
    repo.cancel().await?;
    let now = make_clock().now();
    let record = StoredApplication::load(&row.canonical_outcome, &holder, now)?;
    if record.issuer_id != issuer
        || record.application.account_id != body.account_id
        || record.application.request_id != body.request_id
    {
        return Err(ArkretRouteError::NotFound);
    }
    Ok(Json(record.issue(now, &mut *make_rng())?))
}

#[cfg_attr(feature = "openapi", salvo::oapi::endpoint)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
pub async fn read_account_erasure(
    req: &mut Request,
    depot: &Depot,
) -> Result<Json<AccountErasureStatusResponseBody>, ArkretRouteError> {
    let token = dpop_authorization_token(req).ok_or_else(invalid_holder)?;
    let holder = verify_reader(req, depot, token, make_clock().now()).await?;
    let id = req
        .param::<String>("request_id")
        .ok_or(ArkretRouteError::NotFound)?;
    let mut repo = depot.read_repo().await?;
    let row = repo
        .user_erasure_request()
        .lookup(&id)
        .await?
        .ok_or(ArkretRouteError::NotFound)?;
    repo.cancel().await?;
    let now = make_clock().now();
    let stored = StoredApplication::load(&row.canonical_outcome, &holder, now)?;
    if stored.application.request_id.as_str() != id
        || stored.issuer_id != owning_station_id_for(&depot.arkret_config()?)
    {
        return Err(ArkretRouteError::NotFound);
    }
    stored.check(token, now)?;
    let continuation = pages::parse(&stored, req, now)?;
    let mut affected_peer_snapshot = None;
    let mut state = ErasureState::Accepted;
    let mut receipts = Vec::new();
    if let Some(record) = row.account_status_record_id {
        state = ErasureState::ErasurePending;
        let station = depot.station()?;
        let account = &stored.application.account_id;
        let config = depot.arkret_config()?;
        let matching: Vec<String> = config
            .stations
            .iter()
            .filter(|server| {
                crate::services::station_trust::effective_audience_shared(server)
                    .is_some_and(|audience| audience == account.station_id)
            })
            .map(|server| server.name.clone())
            .collect();
        let destinations = if matching.is_empty() {
            let (destination, _) = station
                .account_status_destination()
                .map_err(|e| ArkretRouteError::Internal(e.into()))?;
            vec![destination.to_owned()]
        } else {
            matching
        };
        let mut repo = depot.read_repo().await?;
        affected_peer_snapshot = repo
            .account_status_ledger()
            .erasure_peers(&record, account.station_id.as_str())
            .await?;
        repo.cancel().await?;
        if let Some(snapshot) = &affected_peer_snapshot
            && (snapshot.manifest.account_id != *account
                || snapshot.manifest.account_authority_id != stored.issuer_id)
        {
            return Err(ArkretRouteError::NotFound);
        }
        let record_id = arkret_wire::AccountStatusRecordId::new(record)
            .map_err(|_| ArkretRouteError::NotFound)?;
        for destination in &destinations {
            let request = coauth_principal::PrincipalErasureReceiptRequest::new(
                destination.clone(),
                record_id.clone(),
                account.to_string(),
                account.principal_id.clone(),
            );
            if let Some(package) = station
                .erasure_receipt(&request)
                .await
                .map_err(|e| ArkretRouteError::Internal(e.into()))?
            {
                let manifest = package.receipt.applicable_storage_boundaries.clone();
                receipts.push(package.receipt);
                for boundary in manifest {
                    if boundary == ErasureStorageBoundary::AccountPrivateStore {
                        continue;
                    }
                    if let Some(package) = station
                        .erasure_receipt(&request.for_boundary(boundary))
                        .await
                        .map_err(|error| ArkretRouteError::Internal(error.into()))?
                    {
                        receipts.push(package.receipt);
                    }
                }
            }
        }
        receipts = verified_receipt_winners(receipts, &account.station_id, &stored.issuer_id)
            .map_err(|error| ArkretRouteError::Internal(error.into()))?;
        // The owning Station's boundary reads do not attest convergence of
        // the authority's frozen recipient set. Keep this application pending
        // until the durable convergence ledger can establish that separately.
    }
    let now = make_clock().now();
    if now >= stored.application.retention_expires_at {
        return Err(ArkretRouteError::NotFound);
    }
    pages::page(
        &stored,
        continuation,
        state,
        affected_peer_snapshot,
        receipts,
        now,
    )
    .map(Json)
}

/// Project already authenticated receipts for a single application. A hold
/// release is ordered by its signed predecessor link, never by wall-clock time.
fn verified_receipt_winners(
    receipts: Vec<ErasureReceipt>,
    home: &arkret_wire::DidCoreId,
    authority: &arkret_wire::DidCoreId,
) -> anyhow::Result<Vec<ErasureReceipt>> {
    use std::collections::BTreeMap;
    use std::collections::btree_map::Entry;
    let mut winners = BTreeMap::new();
    let mut manifests = BTreeMap::new();
    let mut ids = BTreeMap::new();
    for receipt in receipts {
        receipt.validate_minimal()?;
        let issuer = receipt.issuer_id.as_str().to_owned();
        let boundary = receipt
            .scope
            .as_ref()
            .map_or("", |scope| scope.storage_boundary.as_str());
        anyhow::ensure!(
            !boundary.is_empty() || (&receipt.issuer_id != home && &receipt.issuer_id != authority),
            "an owning authority cannot claim an empty erasure manifest"
        );
        if let Some(manifest) = manifests.insert(
            issuer.clone(),
            receipt.applicable_storage_boundaries.clone(),
        ) {
            anyhow::ensure!(
                manifest == receipt.applicable_storage_boundaries,
                "conflicting signed erasure manifests"
            );
        }
        if let Some(earlier) = ids.insert(
            (issuer.clone(), receipt.receipt_id.clone()),
            receipt.clone(),
        ) {
            anyhow::ensure!(earlier == receipt, "conflicting signed receipt identity");
        }
        match winners.entry((issuer, boundary)) {
            Entry::Vacant(entry) => {
                entry.insert(receipt);
            }
            Entry::Occupied(mut entry) => {
                let old = entry.get();
                if old == &receipt {
                    continue;
                }
                let replaces = |next: &ErasureReceipt, prior: &ErasureReceipt| {
                    next.supersedes_receipt_id.as_deref() == Some(prior.receipt_id.as_str())
                        && prior.outcome == ErasureAttemptOutcome::BlockedByLegalHold
                        && next.outcome != ErasureAttemptOutcome::BlockedByLegalHold
                        && next.completed_at >= prior.completed_at
                        && next.scope.as_ref().map(|s| s.storage_boundary)
                            == prior.scope.as_ref().map(|s| s.storage_boundary)
                        && next.trigger == prior.trigger
                        && next.subject == prior.subject
                };
                if replaces(&receipt, old) {
                    entry.insert(receipt);
                } else {
                    anyhow::ensure!(
                        replaces(old, &receipt),
                        "conflicting erasure receipt winners"
                    );
                }
            }
        }
    }
    for ((issuer, _), receipt) in &winners {
        if let Some(id) = &receipt.supersedes_receipt_id
            && let Some(prior) = ids.get(&(issuer.clone(), id.clone()))
        {
            anyhow::ensure!(
                prior.scope.as_ref().map(|s| s.storage_boundary)
                    == receipt.scope.as_ref().map(|s| s.storage_boundary)
                    && prior.outcome == ErasureAttemptOutcome::BlockedByLegalHold,
                "cross-boundary hold release"
            );
        }
    }
    Ok(winners.into_values().collect())
}

#[cfg(test)]
mod tests;

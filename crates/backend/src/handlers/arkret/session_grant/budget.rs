use arkret_models_collaboration::session_grants::{
    SessionBudgetCheck, SessionBudgetOperation, SessionGrantValidationById,
    SessionGrantValidationInput,
};
use salvo::prelude::*;

use crate::handlers::arkret::*;

#[handler]
pub async fn check_session_budget(
    req: &mut Request,
    depot: &Depot,
) -> Result<Json<SessionBudgetCheck>, ArkretRouteError> {
    process(req, depot, false).await
}

#[handler]
pub async fn confirm_session_activity(
    req: &mut Request,
    depot: &Depot,
) -> Result<Json<SessionBudgetCheck>, ArkretRouteError> {
    process(req, depot, true).await
}

async fn process(
    req: &mut Request,
    depot: &Depot,
    confirm: bool,
) -> Result<Json<SessionBudgetCheck>, ArkretRouteError> {
    let config = depot.arkret_config()?;
    let (_, station) = authenticated_station(&config, req)
        .ok_or_else(|| ArkretRouteError::Unauthorized("invalid service bearer".into()))?;
    let operation: SessionBudgetOperation = req
        .parse_json()
        .await
        .map_err(|_| ArkretRouteError::BadRequest("invalid budget operation".into()))?;
    if station != operation.audience_id
        || operation.grant.issuer_id != owning_station_id_for(&config)
    {
        return Err(ArkretRouteError::Forbidden(
            "budget operation is outside this station binding".into(),
        ));
    }
    if confirm && !operation.qualifies_as_activity() {
        return Err(ArkretRouteError::BadRequest(
            "operation is not a qualifying activity".into(),
        ));
    }
    let mut repo = depot.repo().await?;
    let Some(original) = repo
        .oauth_session_grant()
        .lookup_by_grant_id(&operation.grant.issuer_id, &operation.grant.id)
        .await?
    else {
        return Ok(Json(SessionBudgetCheck::Inactive));
    };
    if original.metadata.account_id != operation.account_id
        || original.audience_id != operation.audience_id
    {
        return Ok(Json(SessionBudgetCheck::Inactive));
    }
    let grant = if confirm
        && original.lifecycle_state == coauth_data::SessionGrantLifecycleState::Superseded
    {
        let Some(current) = repo
            .oauth_session_grant()
            .budget_successor(&original)
            .await?
        else {
            return Ok(Json(SessionBudgetCheck::Inactive));
        };
        current
    } else {
        original
    };
    let input = SessionGrantValidationInput::ById(SessionGrantValidationById {
        id: grant.grant_id.clone(),
        audience_id: Some(grant.audience_id.clone()),
        proof: None,
    });
    let caller = SessionGrantCaller::station(vec![station.to_string()]);
    let validation = super::introspection::inspect_input(
        depot,
        &mut repo,
        &caller,
        input,
        super::introspection::Inspection::SessionBudget,
    )
    .await?;
    if confirm
        && validation.status
            == arkret_models_identity::SessionGrantAdminIntrospectionStatus::Superseded
    {
        return Ok(Json(SessionBudgetCheck::Unknown));
    }
    if validation.status
        == arkret_models_identity::SessionGrantAdminIntrospectionStatus::InvalidProof
    {
        return Ok(Json(SessionBudgetCheck::Unknown));
    }
    if !validation.active {
        return Ok(Json(SessionBudgetCheck::Inactive));
    }
    let clock = crate::handlers::make_clock();
    let result = repo
        .oauth_session_grant()
        .session_budget(&*clock, &grant, &operation, confirm)
        .await?;
    repo.save().await?;
    Ok(Json(result))
}

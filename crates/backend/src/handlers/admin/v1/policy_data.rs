// Copyright 2026 Arkret Team
//
// SPDX-License-Identifier: AGPL-3.0-only

use coauth_data::audit::AdminOperation;
use coauth_data::{PolicyDataDocument, RepositoryAccess};
use salvo::prelude::*;
use serde::Deserialize;

use crate::handlers::admin::CreatedJson;
use crate::handlers::admin::call_context::extract_call_context;
use crate::handlers::admin::model::PolicyData;
use crate::handlers::admin::parameters::extract_ulid_param;
use crate::handlers::admin::response::SingleOutcome;
use crate::handlers::common::DepotExt;
use crate::salvo_utils::endpoint;
use crate::{AppError, CreatedJsonResult, JsonResult};

/// Fetch a single policy data record by its ULID.
#[endpoint]
#[tracing::instrument(name = "handler.admin.v1.policy_data.get", skip_all)]
pub async fn get_by_id(req: &mut Request, depot: &Depot) -> JsonResult<SingleOutcome<PolicyData>> {
    let ctx = extract_call_context(req, depot).await?;
    let crate::handlers::admin::call_context::CallContext { mut repo, .. } = ctx;
    let record_id = extract_ulid_param(req)?;

    let entry =
        repo.policy_data().get().await?.ok_or_else(|| {
            AppError::not_found(format!("Policy data with ID {record_id} not found"))
        })?;

    Ok(Json(SingleOutcome::new_canonical(entry.into())))
}

/// Retrieve the most recent policy data record.
#[endpoint]
#[tracing::instrument(name = "handler.admin.v1.policy_data.get_latest", skip_all)]
pub async fn get_latest(req: &mut Request, depot: &Depot) -> JsonResult<SingleOutcome<PolicyData>> {
    let ctx = extract_call_context(req, depot).await?;
    let crate::handlers::admin::call_context::CallContext { mut repo, .. } = ctx;

    let entry = repo
        .policy_data()
        .get()
        .await?
        .ok_or_else(|| AppError::not_found("No policy data found"))?;

    Ok(Json(SingleOutcome::new_canonical(entry.into())))
}

#[cfg(feature = "openapi")]
fn data_example() -> serde_json::Value {
    serde_json::json!({
        "hello": "world",
        "foo": 42,
        "bar": true
    })
}

/// Request body for creating a new policy data record.
#[derive(Deserialize)]
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[serde(rename = "SetPolicyDataRequestBody")]
pub struct SetPolicyDataRequestBody {
    #[cfg_attr(feature = "openapi", schemars(example = data_example()))]
    #[cfg_attr(feature = "openapi", schemars(with = "serde_json::Value"))]
    pub data: PolicyDataDocument,
}

/// Store a new policy data snapshot, replacing the active policy in memory.
#[endpoint]
#[tracing::instrument(name = "handler.admin.v1.policy_data.set", skip_all)]
pub async fn set_data(
    req: &mut Request,
    depot: &Depot,
) -> CreatedJsonResult<SingleOutcome<PolicyData>> {
    let ctx = extract_call_context(req, depot).await?;
    let crate::handlers::admin::call_context::CallContext {
        mut repo,
        clock,
        user: admin_user,
        ..
    } = ctx;
    let mut rng = crate::handlers::account::make_rng();
    let factory = depot.policy_factory()?;

    let body: SetPolicyDataRequestBody = req
        .parse_json()
        .await
        .map_err(|_| AppError::bad_request("invalid JSON request body"))?;

    let record = repo.policy_data().set(&mut rng, &clock, body.data).await?;

    // Validate by attempting to load the new data into the policy engine.
    // Rolls back on failure since we haven't called save() yet.
    factory
        .set_dynamic_data(record.clone())
        .await
        .map_err(|err| {
            AppError::with_source(
                salvo::http::StatusCode::BAD_REQUEST,
                "Provided data could not be loaded as a valid policy",
                Box::new(err),
                false,
            )
        })?;

    crate::handlers::admin::audit_helper::record_admin_operation_signed(
        &crate::handlers::admin::audit_helper::RequestAudit::new(req, depot)?,
        &mut repo,
        &mut rng,
        &*clock,
        admin_user.as_ref(),
        AdminOperation::PolicyDataUpdated,
        "policy_data",
        Some(record.id),
        serde_json::json!({}),
    )
    .await?;

    repo.save().await?;

    Ok(CreatedJson(SingleOutcome::new_canonical(record.into())))
}

#[cfg(test)]
mod tests {
    use hyper::{Request, StatusCode};
    use insta::assert_json_snapshot;
    use ulid::Ulid;

    use crate::handlers::test_utils::{
        RequestBuilderExt, ResponseExt, TestState, setup, stable_json,
    };

    #[tokio::test]
    async fn test_get() {
        setup();
        let Some(pool) = coauth_storage_postgres::test_utils::setup_test_pool().await else {
            return;
        };
        let mut state = TestState::from_pool(pool.clone()).await.unwrap();
        let token = state.token_with_scope("urn:coauth:admin").await;

        let mut rng = state.rng();
        let mut repo = state.repository().await.unwrap();

        let policy_data = repo
            .policy_data()
            .set(
                &mut rng,
                &state.clock,
                serde_json::json!({"hello": "world"}).into(),
            )
            .await
            .unwrap();

        repo.save().await.unwrap();

        let request = Request::get(format!("/_coauth/admin/policy-data/{}", policy_data.id))
            .bearer(&token)
            .empty();
        let response = state.request(request).await;
        response.assert_status(StatusCode::OK);
        let body: serde_json::Value = response.json();
        assert_json_snapshot!(stable_json(&body), @r#"
        {
          "data": {
            "type": "policy-data",
            "id": "[id-1]",
            "attributes": {
              "created_at": "[timestamp-1]",
              "data": {
                "hello": "world"
              }
            },
            "links": {
              "self": "/_coauth/admin/policy-data/[id-1]"
            }
          },
          "links": {
            "self": "/_coauth/admin/policy-data/[id-1]"
          }
        }
        "#);
    }

    #[tokio::test]
    async fn test_get_not_found() {
        setup();
        let Some(pool) = coauth_storage_postgres::test_utils::setup_test_pool().await else {
            return;
        };
        let mut state = TestState::from_pool(pool.clone()).await.unwrap();
        let token = state.token_with_scope("urn:coauth:admin").await;

        let request = Request::get(format!("/_coauth/admin/policy-data/{}", Ulid::nil()))
            .bearer(&token)
            .empty();
        let response = state.request(request).await;
        response.assert_status(StatusCode::NOT_FOUND);
        let body: serde_json::Value = response.json();
        assert_json_snapshot!(stable_json(&body), @r#"
        {
          "errors": [
            {
              "title": "Policy data with ID [id-1] not found"
            }
          ]
        }
        "#);
    }

    #[tokio::test]
    async fn test_get_latest() {
        setup();
        let Some(pool) = coauth_storage_postgres::test_utils::setup_test_pool().await else {
            return;
        };
        let mut state = TestState::from_pool(pool.clone()).await.unwrap();
        let token = state.token_with_scope("urn:coauth:admin").await;

        let mut rng = state.rng();
        let mut repo = state.repository().await.unwrap();

        repo.policy_data()
            .set(
                &mut rng,
                &state.clock,
                serde_json::json!({"hello": "world"}).into(),
            )
            .await
            .unwrap();

        repo.save().await.unwrap();

        let request = Request::get("/_coauth/admin/policy-data/latest")
            .bearer(&token)
            .empty();
        let response = state.request(request).await;
        response.assert_status(StatusCode::OK);
        let body: serde_json::Value = response.json();
        assert_json_snapshot!(stable_json(&body), @r#"
        {
          "data": {
            "type": "policy-data",
            "id": "[id-1]",
            "attributes": {
              "created_at": "[timestamp-1]",
              "data": {
                "hello": "world"
              }
            },
            "links": {
              "self": "/_coauth/admin/policy-data/[id-1]"
            }
          },
          "links": {
            "self": "/_coauth/admin/policy-data/[id-1]"
          }
        }
        "#);
    }

    #[tokio::test]
    async fn test_get_no_latest() {
        setup();
        let Some(pool) = coauth_storage_postgres::test_utils::setup_test_pool().await else {
            return;
        };
        let mut state = TestState::from_pool(pool.clone()).await.unwrap();
        let token = state.token_with_scope("urn:coauth:admin").await;

        let request = Request::get("/_coauth/admin/policy-data/latest")
            .bearer(&token)
            .empty();
        let response = state.request(request).await;
        response.assert_status(StatusCode::NOT_FOUND);
        let body: serde_json::Value = response.json();
        assert_json_snapshot!(stable_json(&body), @r#"
        {
          "errors": [
            {
              "title": "No policy data found"
            }
          ]
        }
        "#);
    }

    #[tokio::test]
    async fn test_create() {
        setup();
        let Some(pool) = coauth_storage_postgres::test_utils::setup_test_pool().await else {
            return;
        };
        let mut state = TestState::from_pool(pool.clone()).await.unwrap();
        let token = state.token_with_scope("urn:coauth:admin").await;

        // Policy data is written with PUT: the endpoint replaces the current
        // document and returns the newly stored version.
        let request = Request::put("/_coauth/admin/policy-data")
            .bearer(&token)
            .json(serde_json::json!({
                "data": {
                    "hello": "world"
                }
            }));
        let response = state.request(request).await;
        response.assert_status(StatusCode::CREATED);
        let body: serde_json::Value = response.json();
        assert_json_snapshot!(stable_json(&body), @r#"
        {
          "data": {
            "type": "policy-data",
            "id": "[id-1]",
            "attributes": {
              "created_at": "[timestamp-1]",
              "data": {
                "hello": "world"
              }
            },
            "links": {
              "self": "/_coauth/admin/policy-data/[id-1]"
            }
          },
          "links": {
            "self": "/_coauth/admin/policy-data/[id-1]"
          }
        }
        "#);
    }
}

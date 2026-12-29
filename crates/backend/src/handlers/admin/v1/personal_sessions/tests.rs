use std::collections::BTreeSet;

use coauth_data::personal::session::PersonalSessionOwner;
use coauth_oauth_types::scope::{OPENID, Scope};
use hyper::{Request, StatusCode};
use insta::assert_json_snapshot;
use jiff::SignedDuration;
use serde_json::{Value, json};
use ulid::Ulid;

use crate::handlers::test_utils::{
    RequestBuilderExt, ResponseExt, TestState, assert_stamped_since, setup, stable_json,
};

#[tokio::test]
async fn test_create_personal_session_with_token() {
    setup();
    let Some(pool) = coauth_storage_postgres::test_utils::setup_test_pool().await else {
        return;
    };
    let mut state = TestState::from_pool(pool.clone()).await.unwrap();
    let token = state.token_with_scope("urn:coauth:admin").await;

    // Provision a user first
    let mut repo = state.repository().await.unwrap();
    let mut rng = state.rng();
    let user = repo
        .user()
        .add(&mut rng, &state.clock, "alice".to_owned())
        .await
        .unwrap();

    repo.save().await.unwrap();

    let payload = serde_json::json!({
        "actor_user_id": user.id,
        "human_name": "Test Session",
        "scope": "openid urn:coauth:admin",
        "expires_in": 3600
    });

    let request = Request::post("/_coauth/admin/personal-sessions")
        .header("user-agent", "coauth-audit-test")
        .bearer(&token)
        .json(&payload);

    let response = state.request(request).await;
    response.assert_status(StatusCode::CREATED);
    {
        let mut repo = state.repository().await.unwrap();
        let logs = repo
            .audit()
            .list_admin_operations(coauth_data::audit::AdminOperationFilter::new().with_limit(1))
            .await
            .unwrap();
        let log = logs.first().unwrap();
        assert_eq!(log.user_agent.as_deref(), Some("coauth-audit-test"));
        let issuer = crate::services::station_trust::owning_station_did_for(&state.arkret_config);
        assert_eq!(
            crate::handlers::admin::audit_helper::verify_admin_operation_signature(
                log,
                &state.keyring,
                &issuer
            ),
            coauth_admin_types::AuditSignatureStatus::Verified
        );
        repo.cancel().await.unwrap();
    }

    let mut body: Value = response.json();
    // The raw access token is minted from the process RNG: assert its
    // shape here and keep the snapshot free of it.
    let access_token = body["data"]["attributes"]["access_token"]
        .as_str()
        .expect("creation returns the raw access token")
        .to_owned();
    assert!(access_token.starts_with("mpt_"), "{access_token}");
    body["data"]["attributes"]["access_token"] = Value::String("[access-token]".to_owned());

    assert_json_snapshot!(stable_json(&body), @r#"
        {
          "data": {
            "type": "personal-session",
            "id": "[id-1]",
            "attributes": {
              "created_at": "[timestamp-1]",
              "revoked_at": null,
              "owner_user_id": "[id-2]",
              "owner_client_id": null,
              "actor_user_id": "[id-3]",
              "human_name": "Test Session",
              "scope": "openid urn:coauth:admin",
              "last_active_at": null,
              "last_active_ip": null,
              "expires_at": "[timestamp-2]",
              "access_token": "[access-token]"
            },
            "links": {
              "self": "/_coauth/admin/personal-sessions/[id-1]"
            }
          },
          "links": {
            "self": "/_coauth/admin/personal-sessions/[id-1]"
          }
        }
        "#);
}

#[tokio::test]
async fn test_create_personal_session_invalid_user() {
    setup();
    let Some(pool) = coauth_storage_postgres::test_utils::setup_test_pool().await else {
        return;
    };
    let mut state = TestState::from_pool(pool.clone()).await.unwrap();
    let token = state.token_with_scope("urn:coauth:admin").await;

    let payload = serde_json::json!({
        "actor_user_id": "01FSHN9AG0MZAA6S4AF7CTV32E",
        "scope": "openid",
        "human_name": "Test Session",
        "expires_in": 3600
    });

    let request = Request::post("/_coauth/admin/personal-sessions")
        .bearer(&token)
        .json(&payload);

    let response = state.request(request).await;
    response.assert_status(StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn test_create_personal_session_invalid_scope() {
    setup();
    let Some(pool) = coauth_storage_postgres::test_utils::setup_test_pool().await else {
        return;
    };
    let mut state = TestState::from_pool(pool.clone()).await.unwrap();
    let token = state.token_with_scope("urn:coauth:admin").await;

    // Provision a user first
    let mut repo = state.repository().await.unwrap();
    let mut rng = state.rng();
    let user = repo
        .user()
        .add(&mut rng, &state.clock, "alice".to_owned())
        .await
        .unwrap();

    repo.save().await.unwrap();

    let payload = serde_json::json!({
        "actor_user_id": user.id,
        "human_name": "Test Session",
        "scope": "invalid\nscope",
        "expires_in": 3600
    });

    let request = Request::post("/_coauth/admin/personal-sessions")
        .bearer(&token)
        .json(&payload);

    let response = state.request(request).await;
    response.assert_status(StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_get() {
    setup();
    let Some(pool) = coauth_storage_postgres::test_utils::setup_test_pool().await else {
        return;
    };
    let mut state = TestState::from_pool(pool.clone()).await.unwrap();
    let token = state.token_with_scope("urn:coauth:admin").await;

    // Create a user and personal session for testing
    let mut repo = state.repository().await.unwrap();
    let mut rng = state.rng();
    let user = repo
        .user()
        .add(&mut rng, &state.clock, "alice".to_owned())
        .await
        .unwrap();

    let personal_session = repo
        .personal_session()
        .add(
            &mut rng,
            &state.clock,
            PersonalSessionOwner::from(&user),
            &user,
            "Test session".to_owned(),
            Scope::from_iter([OPENID]),
        )
        .await
        .unwrap();
    repo.personal_access_token()
        .add(&mut rng, &state.clock, &personal_session, "mpt_hiss", None)
        .await
        .unwrap();

    repo.save().await.unwrap();

    let request = Request::get(format!(
        "/_coauth/admin/personal-sessions/{}",
        personal_session.id
    ))
    .bearer(&token)
    .empty();
    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let body: serde_json::Value = response.json();
    assert_eq!(body["data"]["id"], personal_session.id.to_string());
    assert_json_snapshot!(stable_json(&body), @r#"
        {
          "data": {
            "type": "personal-session",
            "id": "[id-1]",
            "attributes": {
              "created_at": "[timestamp-1]",
              "revoked_at": null,
              "owner_user_id": "[id-2]",
              "owner_client_id": null,
              "actor_user_id": "[id-2]",
              "human_name": "Test session",
              "scope": "openid",
              "last_active_at": null,
              "last_active_ip": null,
              "expires_at": null
            },
            "links": {
              "self": "/_coauth/admin/personal-sessions/[id-1]"
            }
          },
          "links": {
            "self": "/_coauth/admin/personal-sessions/[id-1]"
          }
        }
        "#);
}

#[tokio::test]
async fn test_not_found() {
    setup();
    let Some(pool) = coauth_storage_postgres::test_utils::setup_test_pool().await else {
        return;
    };
    let mut state = TestState::from_pool(pool.clone()).await.unwrap();
    let token = state.token_with_scope("urn:coauth:admin").await;

    let missing_id = Ulid::nil();
    let request = Request::get(format!("/_coauth/admin/personal-sessions/{missing_id}"))
        .bearer(&token)
        .empty();
    let response = state.request(request).await;
    response.assert_status(StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn test_list() {
    setup();
    let Some(pool) = coauth_storage_postgres::test_utils::setup_test_pool().await else {
        return;
    };
    let mut state = TestState::from_pool(pool.clone()).await.unwrap();

    // Provision a user and several personal sessions for testing
    let mut repo = state.repository().await.unwrap();
    let mut rng = state.rng();
    let user = repo
        .user()
        .add(&mut rng, &state.clock, "alice".to_owned())
        .await
        .unwrap();

    let sess_a = repo
        .personal_session()
        .add(
            &mut rng,
            &state.clock,
            PersonalSessionOwner::from(&user),
            &user,
            "Test session".to_owned(),
            Scope::from_iter([OPENID]),
        )
        .await
        .unwrap();
    repo.personal_access_token()
        .add(
            &mut rng,
            &state.clock,
            &sess_a,
            "mpt_hiss",
            Some(jiff::SignedDuration::from_hours((42) * 24)),
        )
        .await
        .unwrap();

    state
        .clock
        .advance(jiff::SignedDuration::from_hours((1) * 24));

    let sess_b = repo
        .personal_session()
        .add(
            &mut rng,
            &state.clock,
            PersonalSessionOwner::from(&user),
            &user,
            "Another test session".to_owned(),
            Scope::from_iter([OPENID]),
        )
        .await
        .unwrap();
    repo.personal_access_token()
        .add(
            &mut rng,
            &state.clock,
            &sess_b,
            "mpt_scratch",
            Some(jiff::SignedDuration::from_hours((21) * 24)),
        )
        .await
        .unwrap();
    let sess_b_id = sess_b.id;
    repo.personal_session()
        .revoke(&state.clock, sess_b)
        .await
        .unwrap();

    state
        .clock
        .advance(jiff::SignedDuration::from_hours((1) * 24));

    let sess_c = repo
        .personal_session()
        .add(
            &mut rng,
            &state.clock,
            PersonalSessionOwner::from(&user),
            &user,
            "Another test session".to_owned(),
            Scope::from_iter([OPENID, "urn:coauth:admin".parse().unwrap()]),
        )
        .await
        .unwrap();
    repo.personal_access_token()
        .add(
            &mut rng,
            &state.clock,
            &sess_c,
            "mpt_meow",
            Some(jiff::SignedDuration::from_hours((14) * 24)),
        )
        .await
        .unwrap();

    let sess_a_id = sess_a.id;
    let sess_c_id = sess_c.id;
    repo.save().await.unwrap();

    let token = state.token_with_scope("urn:coauth:admin").await;
    let admin_session_id = {
        let mut repo = state.repository().await.unwrap();
        let access = repo
            .personal_access_token()
            .find_by_token(&token)
            .await
            .unwrap()
            .expect("admin token resolves");
        repo.cancel().await.unwrap();
        access.session_id
    };
    let request = Request::get("/_coauth/admin/personal-sessions")
        .bearer(&token)
        .empty();
    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let body: serde_json::Value = response.json();
    assert_json_snapshot!(stable_json(&body), @r#"
        {
          "meta": {
            "count": 4
          },
          "data": [
            {
              "type": "personal-session",
              "id": "[id-1]",
              "attributes": {
                "created_at": "[timestamp-1]",
                "revoked_at": null,
                "owner_user_id": "[id-2]",
                "owner_client_id": null,
                "actor_user_id": "[id-2]",
                "human_name": "Test session",
                "scope": "openid",
                "last_active_at": null,
                "last_active_ip": null,
                "expires_at": "[timestamp-2]"
              },
              "links": {
                "self": "/_coauth/admin/personal-sessions/[id-1]"
              },
              "meta": {
                "page": {
                  "cursor": "[id-1]"
                }
              }
            },
            {
              "type": "personal-session",
              "id": "[id-3]",
              "attributes": {
                "created_at": "[timestamp-3]",
                "revoked_at": "[timestamp-3]",
                "owner_user_id": "[id-2]",
                "owner_client_id": null,
                "actor_user_id": "[id-2]",
                "human_name": "Another test session",
                "scope": "openid",
                "last_active_at": null,
                "last_active_ip": null,
                "expires_at": null
              },
              "links": {
                "self": "/_coauth/admin/personal-sessions/[id-3]"
              },
              "meta": {
                "page": {
                  "cursor": "[id-3]"
                }
              }
            },
            {
              "type": "personal-session",
              "id": "[id-4]",
              "attributes": {
                "created_at": "[timestamp-4]",
                "revoked_at": null,
                "owner_user_id": "[id-2]",
                "owner_client_id": null,
                "actor_user_id": "[id-2]",
                "human_name": "Another test session",
                "scope": "openid urn:coauth:admin",
                "last_active_at": null,
                "last_active_ip": null,
                "expires_at": "[timestamp-5]"
              },
              "links": {
                "self": "/_coauth/admin/personal-sessions/[id-4]"
              },
              "meta": {
                "page": {
                  "cursor": "[id-4]"
                }
              }
            },
            {
              "type": "personal-session",
              "id": "[id-5]",
              "attributes": {
                "created_at": "[timestamp-6]",
                "revoked_at": null,
                "owner_user_id": "[id-6]",
                "owner_client_id": null,
                "actor_user_id": "[id-6]",
                "human_name": "Admin test token",
                "scope": "urn:coauth:admin",
                "last_active_at": null,
                "last_active_ip": null,
                "expires_at": "[timestamp-7]"
              },
              "links": {
                "self": "/_coauth/admin/personal-sessions/[id-5]"
              },
              "meta": {
                "page": {
                  "cursor": "[id-5]"
                }
              }
            }
          ],
          "links": {
            "self": "/_coauth/admin/personal-sessions?page[first]=10",
            "first": "/_coauth/admin/personal-sessions?page[first]=10",
            "last": "/_coauth/admin/personal-sessions?page[last]=10"
          }
        }
        "#);

    // Validate individual filters against the seeded sessions. The ids are
    // minted per run, so the expectations name the seeded rows rather than
    // literal ULIDs:
    //   a — active,  expires in 42 days
    //   b — revoked, expired token
    //   c — active,  expires in 14 days, carries `urn:coauth:admin`
    // The admin token itself owns a fourth session, which the two
    // scope-independent status filters also see.
    let id_a = sess_a_id.to_string();
    let id_c = sess_c_id.to_string();
    let id_b = sess_b_id.to_string();
    let admin_session = admin_session_id.to_string();
    let cases: Vec<(String, Vec<&str>)> = vec![
        (
            "filter[expires_before]=2022-02-15T00:00:00.000Z".to_owned(),
            vec![id_c.as_str()],
        ),
        (
            "filter[expires_after]=2022-02-15T00:00:00.000Z".to_owned(),
            vec![id_a.as_str(), admin_session.as_str()],
        ),
        (
            "filter[status]=active".to_owned(),
            vec![id_a.as_str(), id_c.as_str(), admin_session.as_str()],
        ),
        ("filter[status]=revoked".to_owned(), vec![id_b.as_str()]),
        (
            "filter[expires]=true".to_owned(),
            vec![id_a.as_str(), id_c.as_str(), admin_session.as_str()],
        ),
        ("filter[expires]=false".to_owned(), vec![id_b.as_str()]),
        (
            "filter[scope]=urn:coauth:admin".to_owned(),
            vec![id_c.as_str(), admin_session.as_str()],
        ),
    ];

    for (qs, want_ids) in &cases {
        let request = Request::get(format!("/_coauth/admin/personal-sessions?{qs}"))
            .bearer(&token)
            .empty();
        let response = state.request(request).await;
        response.assert_status(StatusCode::OK);
        let body: serde_json::Value = response.json();
        let got: BTreeSet<&str> = body["data"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["id"].as_str().unwrap())
            .collect();
        let want: BTreeSet<&str> = want_ids.iter().copied().collect();

        assert_eq!(got, want, "filter {qs} returned unexpected results");
    }
}

#[tokio::test]
async fn test_regenerate_personal_session() {
    setup();
    let Some(pool) = coauth_storage_postgres::test_utils::setup_test_pool().await else {
        return;
    };
    let mut state = TestState::from_pool(pool.clone()).await.unwrap();
    let token = state.token_with_scope("urn:coauth:admin").await;

    // Provision a user first
    let mut repo = state.repository().await.unwrap();
    let mut rng = state.rng();
    let user = repo
        .user()
        .add(&mut rng, &state.clock, "alice".to_owned())
        .await
        .unwrap();

    repo.save().await.unwrap();

    let request = Request::post("/_coauth/admin/personal-sessions")
        .bearer(&token)
        .json(json!({
            "actor_user_id": user.id,
            "human_name": "SuperDuperAdminCLITool Token",
            "scope": "openid urn:coauth:admin",
            "expires_in": 3600
        }));

    let response = state.request(request).await;
    response.assert_status(StatusCode::CREATED);
    let created_body: Value = response.json();

    let sess_id = created_body["data"]["id"].as_str().unwrap();

    state.clock.advance(SignedDuration::from_mins(3));

    let request = Request::post(format!(
        "/_coauth/admin/personal-sessions/{sess_id}/regenerate"
    ))
    .bearer(&token)
    .json(json!({
        "expires_in": 86400
    }));

    let response = state.request(request).await;
    response.assert_status(StatusCode::CREATED);

    let mut body: Value = response.json();
    // The raw access token is minted from the process RNG: assert its
    // shape here and keep the snapshot free of it.
    let access_token = body["data"]["attributes"]["access_token"]
        .as_str()
        .expect("creation returns the raw access token")
        .to_owned();
    assert!(access_token.starts_with("mpt_"), "{access_token}");
    body["data"]["attributes"]["access_token"] = Value::String("[access-token]".to_owned());

    assert_json_snapshot!(stable_json(&body), @r#"
        {
          "data": {
            "type": "personal-session",
            "id": "[id-1]",
            "attributes": {
              "created_at": "[timestamp-1]",
              "revoked_at": null,
              "owner_user_id": "[id-2]",
              "owner_client_id": null,
              "actor_user_id": "[id-3]",
              "human_name": "SuperDuperAdminCLITool Token",
              "scope": "openid urn:coauth:admin",
              "last_active_at": null,
              "last_active_ip": null,
              "expires_at": "[timestamp-2]",
              "access_token": "[access-token]"
            },
            "links": {
              "self": "/_coauth/admin/personal-sessions/[id-1]"
            }
          },
          "links": {
            "self": "/_coauth/admin/personal-sessions/[id-1]"
          }
        }
        "#);
}

#[tokio::test]
async fn test_revoke_session() {
    setup();
    let Some(pool) = coauth_storage_postgres::test_utils::setup_test_pool().await else {
        return;
    };
    let mut state = TestState::from_pool(pool.clone()).await.unwrap();
    let token = state.token_with_scope("urn:coauth:admin").await;

    // Provision a user and a personal session
    let mut repo = state.repository().await.unwrap();
    let mut rng = state.rng();
    let user = repo
        .user()
        .add(&mut rng, &state.clock, "alice".to_owned())
        .await
        .unwrap();

    let sess = repo
        .personal_session()
        .add(
            &mut rng,
            &state.clock,
            PersonalSessionOwner::from(&user),
            &user,
            "Test session".to_owned(),
            Scope::from_iter([]),
        )
        .await
        .unwrap();

    repo.save().await.unwrap();

    let request = Request::post(format!(
        "/_coauth/admin/personal-sessions/{}/revoke",
        sess.id
    ))
    .bearer(&token)
    .empty();
    let before = arkret_canonical::Timestamp::now();
    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let body: serde_json::Value = response.json();

    assert_stamped_since(
        &body["data"]["attributes"]["revoked_at"],
        before,
        "revoked_at",
    );
}

#[tokio::test]
async fn test_revoke_already_revoked_session() {
    setup();
    let Some(pool) = coauth_storage_postgres::test_utils::setup_test_pool().await else {
        return;
    };
    let mut state = TestState::from_pool(pool.clone()).await.unwrap();
    let token = state.token_with_scope("urn:coauth:admin").await;

    // Provision a user and a personal session, then revoke it
    let mut repo = state.repository().await.unwrap();
    let mut rng = state.rng();
    let user = repo
        .user()
        .add(&mut rng, &state.clock, "alice".to_owned())
        .await
        .unwrap();

    let sess = repo
        .personal_session()
        .add(
            &mut rng,
            &state.clock,
            PersonalSessionOwner::from(&user),
            &user,
            "Test session".to_owned(),
            Scope::from_iter([]),
        )
        .await
        .unwrap();

    let revoked_sess = repo
        .personal_session()
        .revoke(&state.clock, sess)
        .await
        .unwrap();

    repo.save().await.unwrap();

    state
        .clock
        .advance(jiff::SignedDuration::from_secs(1).checked_mul(60).unwrap());

    let request = Request::post(format!(
        "/_coauth/admin/personal-sessions/{}/revoke",
        revoked_sess.id
    ))
    .bearer(&token)
    .empty();
    let response = state.request(request).await;
    response.assert_status(StatusCode::CONFLICT);
    let body: serde_json::Value = response.json();
    assert_eq!(
        body["errors"][0]["title"],
        format!(
            "Personal session with ID {} is already revoked",
            revoked_sess.id
        )
    );
}

#[tokio::test]
async fn test_revoke_unknown_session() {
    setup();
    let Some(pool) = coauth_storage_postgres::test_utils::setup_test_pool().await else {
        return;
    };
    let mut state = TestState::from_pool(pool.clone()).await.unwrap();
    let token = state.token_with_scope("urn:coauth:admin").await;

    let request =
        Request::post("/_coauth/admin/personal-sessions/01040G2081040G2081040G2081/revoke")
            .bearer(&token)
            .empty();
    let response = state.request(request).await;
    response.assert_status(StatusCode::NOT_FOUND);
    let body: serde_json::Value = response.json();
    assert_eq!(
        body["errors"][0]["title"],
        "Personal session with ID 01040G2081040G2081040G2081 not found"
    );
}

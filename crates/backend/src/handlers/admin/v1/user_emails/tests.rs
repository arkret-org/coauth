use coauth_data::RepositoryAccess;
use coauth_data::user::{UserEmailRepository, UserRepository};
use hyper::{Request, StatusCode};
use insta::assert_json_snapshot;
use jiff::SignedDuration;
use rand_chacha::ChaChaRng;
use rand_core::SeedableRng;
use ulid::Ulid;

use crate::handlers::test_utils::{
    RequestBuilderExt, ResponseExt, TestState, setup, stable_json, unique_test_nonce,
};

#[tokio::test]
async fn test_create() {
    setup();
    let Some(pool) = coauth_storage_postgres::test_utils::setup_test_pool().await else {
        return;
    };
    let mut state = TestState::from_pool(pool.clone()).await.unwrap();
    let token = state.token_with_scope("urn:coauth:admin").await;
    let mut rng = state.rng();

    // Provision a user
    let mut repo = state.repository().await.unwrap();
    let alice = repo
        .user()
        .add(&mut rng, &state.clock, "alice".to_owned())
        .await
        .unwrap();
    repo.save().await.unwrap();

    let request = Request::post("/_coauth/admin/user-emails")
        .bearer(&token)
        .json(serde_json::json!({
            "email": "alice@example.com",
            "user_id": alice.id,
        }));
    let response = state.request(request).await;
    response.assert_status(StatusCode::CREATED);
    let body: serde_json::Value = response.json();
    assert_json_snapshot!(stable_json(&body), @r#"
        {
          "data": {
            "type": "user-email",
            "id": "[id-1]",
            "attributes": {
              "created_at": "[timestamp-1]",
              "updated_at": "[timestamp-1]",
              "user_id": "[id-2]",
              "email": "alice@example.com",
              "confirmed_at": "[timestamp-1]",
              "is_primary": true
            },
            "links": {
              "self": "/_coauth/admin/user-emails/[id-1]"
            }
          },
          "links": {
            "self": "/_coauth/admin/user-emails/[id-1]"
          }
        }
        "#);
}

#[tokio::test]
async fn test_user_not_found() {
    setup();
    let Some(pool) = coauth_storage_postgres::test_utils::setup_test_pool().await else {
        return;
    };
    let mut state = TestState::from_pool(pool.clone()).await.unwrap();
    let token = state.token_with_scope("urn:coauth:admin").await;

    let request = Request::post("/_coauth/admin/user-emails")
        .bearer(&token)
        .json(serde_json::json!({
            "email": "alice@example.com",
            "user_id": Ulid::nil(),
        }));
    let response = state.request(request).await;
    response.assert_status(StatusCode::NOT_FOUND);
    let body: serde_json::Value = response.json();
    assert_json_snapshot!(body, @r#"
        {
          "errors": [
            {
              "title": "User ID 00000000000000000000000000 not found"
            }
          ]
        }
        "#);
}

#[tokio::test]
async fn test_email_already_exists() {
    setup();
    let Some(pool) = coauth_storage_postgres::test_utils::setup_test_pool().await else {
        return;
    };
    let mut state = TestState::from_pool(pool.clone()).await.unwrap();
    let token = state.token_with_scope("urn:coauth:admin").await;
    let mut rng = state.rng();

    let mut repo = state.repository().await.unwrap();
    let alice = repo
        .user()
        .add(&mut rng, &state.clock, "alice".to_owned())
        .await
        .unwrap();
    repo.user_email()
        .add(
            &mut rng,
            &state.clock,
            &alice,
            "alice@example.com".to_owned(),
        )
        .await
        .unwrap();
    repo.save().await.unwrap();

    let request = Request::post("/_coauth/admin/user-emails")
        .bearer(&token)
        .json(serde_json::json!({
            "email": "alice@example.com",
            "user_id": alice.id,
        }));
    let response = state.request(request).await;
    response.assert_status(StatusCode::CONFLICT);
    let body: serde_json::Value = response.json();
    assert_json_snapshot!(body, @r#"
        {
          "errors": [
            {
              "title": "User email \"alice@example.com\" already in use"
            }
          ]
        }
        "#);
}

#[tokio::test]
async fn test_invalid_email() {
    setup();
    let Some(pool) = coauth_storage_postgres::test_utils::setup_test_pool().await else {
        return;
    };
    let mut state = TestState::from_pool(pool.clone()).await.unwrap();
    let token = state.token_with_scope("urn:coauth:admin").await;
    let mut rng = state.rng();

    let mut repo = state.repository().await.unwrap();
    let alice = repo
        .user()
        .add(&mut rng, &state.clock, "alice".to_owned())
        .await
        .unwrap();
    repo.save().await.unwrap();

    let request = Request::post("/_coauth/admin/user-emails")
        .bearer(&token)
        .json(serde_json::json!({
            "email": "invalid-email",
            "user_id": alice.id,
        }));
    let response = state.request(request).await;
    response.assert_status(StatusCode::BAD_REQUEST);
    let body: serde_json::Value = response.json();
    assert_json_snapshot!(stable_json(&body), @r#"
        {
          "errors": [
            {
              "title": "Email \"invalid-email\" is not valid"
            }
          ]
        }
        "#);
}

#[tokio::test]
async fn test_delete() {
    setup();
    let Some(pool) = coauth_storage_postgres::test_utils::setup_test_pool().await else {
        return;
    };
    let mut state = TestState::from_pool(pool.clone()).await.unwrap();
    let token = state.token_with_scope("urn:coauth:admin").await;
    let mut rng = state.rng();

    // Provision a user and an email
    let mut repo = state.repository().await.unwrap();
    let alice = repo
        .user()
        .add(&mut rng, &state.clock, "alice".to_owned())
        .await
        .unwrap();
    let coauth_data::UserEmail { id, .. } = repo
        .user_email()
        .add(
            &mut rng,
            &state.clock,
            &alice,
            "alice@example.com".to_owned(),
        )
        .await
        .unwrap();

    repo.save().await.unwrap();

    let request = Request::delete(format!("/_coauth/admin/user-emails/{id}"))
        .bearer(&token)
        .empty();
    let response = state.request(request).await;
    response.assert_status(StatusCode::NO_CONTENT);

    // Verify that the email was deleted
    let request = Request::get(format!("/_coauth/admin/user-emails/{id}"))
        .bearer(&token)
        .empty();
    let response = state.request(request).await;
    response.assert_status(StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn test_delete_not_found() {
    setup();
    let Some(pool) = coauth_storage_postgres::test_utils::setup_test_pool().await else {
        return;
    };
    let mut state = TestState::from_pool(pool.clone()).await.unwrap();
    let token = state.token_with_scope("urn:coauth:admin").await;

    let email_id = Ulid::nil();
    let request = Request::delete(format!("/_coauth/admin/user-emails/{email_id}"))
        .bearer(&token)
        .empty();
    let response = state.request(request).await;
    response.assert_status(StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn test_get() {
    setup();
    let Some(pool) = coauth_storage_postgres::test_utils::setup_test_pool().await else {
        return;
    };
    let mut state = TestState::from_pool(pool.clone()).await.unwrap();
    let token = state.token_with_scope("urn:coauth:admin").await;
    let mut rng = state.rng();

    // Provision a user and an email
    let mut repo = state.repository().await.unwrap();
    let alice = repo
        .user()
        .add(&mut rng, &state.clock, "alice".to_owned())
        .await
        .unwrap();
    let coauth_data::UserEmail { id, .. } = repo
        .user_email()
        .add(
            &mut rng,
            &state.clock,
            &alice,
            "alice@example.com".to_owned(),
        )
        .await
        .unwrap();

    repo.save().await.unwrap();

    let request = Request::get(format!("/_coauth/admin/user-emails/{id}"))
        .bearer(&token)
        .empty();
    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let body: serde_json::Value = response.json();
    assert_eq!(body["data"]["type"], "user-email");
    insta::assert_json_snapshot!(stable_json(&body), @r#"
        {
          "data": {
            "type": "user-email",
            "id": "[id-1]",
            "attributes": {
              "created_at": "[timestamp-1]",
              "updated_at": "[timestamp-1]",
              "user_id": "[id-2]",
              "email": "alice@example.com",
              "confirmed_at": "[timestamp-1]",
              "is_primary": true
            },
            "links": {
              "self": "/_coauth/admin/user-emails/[id-1]"
            }
          },
          "links": {
            "self": "/_coauth/admin/user-emails/[id-1]"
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

    let email_id = Ulid::nil();
    let request = Request::get(format!("/_coauth/admin/user-emails/{email_id}"))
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
    let token = state.token_with_scope("urn:coauth:admin").await;
    let mut rng = state.rng();

    // Provision two users, two emails
    let mut repo = state.repository().await.unwrap();
    let alice = repo
        .user()
        .add(&mut rng, &state.clock, "alice".to_owned())
        .await
        .unwrap();
    let bob = repo
        .user()
        .add(&mut rng, &state.clock, "bob".to_owned())
        .await
        .unwrap();

    repo.user_email()
        .add(
            &mut rng,
            &state.clock,
            &alice,
            "alice@example.com".to_owned(),
        )
        .await
        .unwrap();
    repo.user_email()
        .add(&mut rng, &state.clock, &bob, "bob@example.com".to_owned())
        .await
        .unwrap();
    repo.save().await.unwrap();

    let request = Request::get("/_coauth/admin/user-emails")
        .bearer(&token)
        .empty();
    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let body: serde_json::Value = response.json();
    insta::assert_json_snapshot!(stable_json(&body), @r#"
        {
          "meta": {
            "count": 2
          },
          "data": [
            {
              "type": "user-email",
              "id": "[id-1]",
              "attributes": {
                "created_at": "[timestamp-1]",
                "updated_at": "[timestamp-1]",
                "user_id": "[id-2]",
                "email": "bob@example.com",
                "confirmed_at": "[timestamp-1]",
                "is_primary": true
              },
              "links": {
                "self": "/_coauth/admin/user-emails/[id-1]"
              },
              "meta": {
                "page": {
                  "cursor": "[id-1]"
                }
              }
            },
            {
              "type": "user-email",
              "id": "[id-3]",
              "attributes": {
                "created_at": "[timestamp-1]",
                "updated_at": "[timestamp-1]",
                "user_id": "[id-4]",
                "email": "alice@example.com",
                "confirmed_at": "[timestamp-1]",
                "is_primary": true
              },
              "links": {
                "self": "/_coauth/admin/user-emails/[id-3]"
              },
              "meta": {
                "page": {
                  "cursor": "[id-3]"
                }
              }
            }
          ],
          "links": {
            "self": "/_coauth/admin/user-emails?page[first]=10",
            "first": "/_coauth/admin/user-emails?page[first]=10",
            "last": "/_coauth/admin/user-emails?page[last]=10"
          }
        }
        "#);

    // Filter by user
    let request = Request::get(format!(
        "/_coauth/admin/user-emails?filter[user]={}",
        alice.id
    ))
    .bearer(&token)
    .empty();
    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let body: serde_json::Value = response.json();
    insta::assert_json_snapshot!(stable_json(&body), @r#"
        {
          "meta": {
            "count": 1
          },
          "data": [
            {
              "type": "user-email",
              "id": "[id-1]",
              "attributes": {
                "created_at": "[timestamp-1]",
                "updated_at": "[timestamp-1]",
                "user_id": "[id-2]",
                "email": "alice@example.com",
                "confirmed_at": "[timestamp-1]",
                "is_primary": true
              },
              "links": {
                "self": "/_coauth/admin/user-emails/[id-1]"
              },
              "meta": {
                "page": {
                  "cursor": "[id-1]"
                }
              }
            }
          ],
          "links": {
            "self": "/_coauth/admin/user-emails?filter[user]=[id-2]&page[first]=10",
            "first": "/_coauth/admin/user-emails?filter[user]=[id-2]&page[first]=10",
            "last": "/_coauth/admin/user-emails?filter[user]=[id-2]&page[last]=10"
          }
        }
        "#);

    // Filter by email
    let request = Request::get("/_coauth/admin/user-emails?filter[email]=alice@example.com")
        .bearer(&token)
        .empty();
    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let body: serde_json::Value = response.json();
    insta::assert_json_snapshot!(stable_json(&body), @r#"
        {
          "meta": {
            "count": 1
          },
          "data": [
            {
              "type": "user-email",
              "id": "[id-1]",
              "attributes": {
                "created_at": "[timestamp-1]",
                "updated_at": "[timestamp-1]",
                "user_id": "[id-2]",
                "email": "alice@example.com",
                "confirmed_at": "[timestamp-1]",
                "is_primary": true
              },
              "links": {
                "self": "/_coauth/admin/user-emails/[id-1]"
              },
              "meta": {
                "page": {
                  "cursor": "[id-1]"
                }
              }
            }
          ],
          "links": {
            "self": "/_coauth/admin/user-emails?filter[email]=alice@example.com&page[first]=10",
            "first": "/_coauth/admin/user-emails?filter[email]=alice@example.com&page[first]=10",
            "last": "/_coauth/admin/user-emails?filter[email]=alice@example.com&page[last]=10"
          }
        }
        "#);

    // Test count=false
    let request = Request::get("/_coauth/admin/user-emails?count=false")
        .bearer(&token)
        .empty();
    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let body: serde_json::Value = response.json();
    insta::assert_json_snapshot!(stable_json(&body), @r#"
        {
          "data": [
            {
              "type": "user-email",
              "id": "[id-1]",
              "attributes": {
                "created_at": "[timestamp-1]",
                "updated_at": "[timestamp-1]",
                "user_id": "[id-2]",
                "email": "bob@example.com",
                "confirmed_at": "[timestamp-1]",
                "is_primary": true
              },
              "links": {
                "self": "/_coauth/admin/user-emails/[id-1]"
              },
              "meta": {
                "page": {
                  "cursor": "[id-1]"
                }
              }
            },
            {
              "type": "user-email",
              "id": "[id-3]",
              "attributes": {
                "created_at": "[timestamp-1]",
                "updated_at": "[timestamp-1]",
                "user_id": "[id-4]",
                "email": "alice@example.com",
                "confirmed_at": "[timestamp-1]",
                "is_primary": true
              },
              "links": {
                "self": "/_coauth/admin/user-emails/[id-3]"
              },
              "meta": {
                "page": {
                  "cursor": "[id-3]"
                }
              }
            }
          ],
          "links": {
            "self": "/_coauth/admin/user-emails?count=false&page[first]=10",
            "first": "/_coauth/admin/user-emails?count=false&page[first]=10",
            "last": "/_coauth/admin/user-emails?count=false&page[last]=10"
          }
        }
        "#);

    // Test count=only
    let request = Request::get("/_coauth/admin/user-emails?count=only")
        .bearer(&token)
        .empty();
    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let body: serde_json::Value = response.json();
    insta::assert_json_snapshot!(stable_json(&body), @r#"
        {
          "meta": {
            "count": 2
          },
          "links": {
            "self": "/_coauth/admin/user-emails?count=only"
          }
        }
        "#);

    // Test count=false with filtering
    let request = Request::get(format!(
        "/_coauth/admin/user-emails?count=false&filter[user]={}",
        alice.id
    ))
    .bearer(&token)
    .empty();
    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let body: serde_json::Value = response.json();
    insta::assert_json_snapshot!(stable_json(&body), @r#"
        {
          "data": [
            {
              "type": "user-email",
              "id": "[id-1]",
              "attributes": {
                "created_at": "[timestamp-1]",
                "updated_at": "[timestamp-1]",
                "user_id": "[id-2]",
                "email": "alice@example.com",
                "confirmed_at": "[timestamp-1]",
                "is_primary": true
              },
              "links": {
                "self": "/_coauth/admin/user-emails/[id-1]"
              },
              "meta": {
                "page": {
                  "cursor": "[id-1]"
                }
              }
            }
          ],
          "links": {
            "self": "/_coauth/admin/user-emails?filter[user]=[id-2]&count=false&page[first]=10",
            "first": "/_coauth/admin/user-emails?filter[user]=[id-2]&count=false&page[first]=10",
            "last": "/_coauth/admin/user-emails?filter[user]=[id-2]&count=false&page[last]=10"
          }
        }
        "#);

    // Test count=only with filtering
    let request = Request::get(format!(
        "/_coauth/admin/user-emails?count=only&filter[user]={}",
        alice.id
    ))
    .bearer(&token)
    .empty();
    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let body: serde_json::Value = response.json();
    insta::assert_json_snapshot!(stable_json(&body), @r#"
        {
          "meta": {
            "count": 1
          },
          "links": {
            "self": "/_coauth/admin/user-emails?filter[user]=[id-1]&count=only"
          }
        }
        "#);
}

#[tokio::test]
async fn test_patch_user_email_updates_address_confirmation_and_primary() {
    setup();
    let Some(pool) = coauth_storage_postgres::test_utils::setup_test_pool().await else {
        return;
    };
    let mut state = TestState::from_pool(pool.clone()).await.unwrap();
    let unique = unique_test_nonce();
    state
        .clock
        .advance(SignedDuration::from_secs(unique as i64));
    let token = state.token_with_scope("urn:coauth:admin").await;
    let mut rng = ChaChaRng::seed_from_u64(unique);
    let mut repo = state.repository().await.unwrap();
    let suffix = Ulid::generate().to_string().to_lowercase();
    let username = format!("alice{suffix}");
    let primary_email = format!("alice+{suffix}@example.com");
    let secondary_email = format!("alice+secondary+{suffix}@example.com");
    let updated_email = format!("alice+updated+{suffix}@example.com");

    let user = repo
        .user()
        .add(&mut rng, &state.clock, username)
        .await
        .unwrap();
    let primary = repo
        .user_email()
        .add(&mut rng, &state.clock, &user, primary_email)
        .await
        .unwrap();
    let secondary = repo
        .user_email()
        .add(&mut rng, &state.clock, &user, secondary_email)
        .await
        .unwrap();
    repo.save().await.unwrap();

    let request = Request::patch(format!("/_coauth/admin/user-emails/{}", secondary.id))
        .bearer(&token)
        .json(serde_json::json!({
            "email": updated_email.clone(),
            "confirmed": false,
            "is_primary": true
        }));

    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let body: serde_json::Value = response.json();

    assert_eq!(body["data"]["attributes"]["email"], updated_email);
    assert_eq!(body["data"]["attributes"]["is_primary"], true);
    assert_eq!(
        body["data"]["attributes"]["confirmed_at"],
        serde_json::Value::Null
    );

    let mut repo = state.repository().await.unwrap();
    let updated = repo
        .user_email()
        .lookup(secondary.id)
        .await
        .unwrap()
        .unwrap();
    let old_primary = repo.user_email().lookup(primary.id).await.unwrap().unwrap();

    assert_eq!(updated.email, updated_email);
    assert!(updated.is_primary);
    assert!(updated.confirmed_at.is_none());
    assert!(!old_primary.is_primary);
}

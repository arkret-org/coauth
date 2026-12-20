use coauth_data::upstream_oauth::{
    UpstreamOAuthProviderParams, UpstreamOAuthProviderRepository, provider,
};
use coauth_data::{RepositoryAccess, UpstreamOAuthProvider};
use coauth_iana::jose::JsonWebSignatureAlg;
use coauth_oauth_types::scope::{OPENID, Scope};
use hyper::{Request, StatusCode};
use ulid::Ulid;

use crate::handlers::test_utils::{RequestBuilderExt, ResponseExt, TestState, setup, stable_json};

async fn create_test_provider(state: &mut TestState) -> UpstreamOAuthProvider {
    let mut repo = state.repository().await.unwrap();

    let parameters = UpstreamOAuthProviderParams {
        oidc_issuer_uri: Some("https://accounts.google.com".to_owned()),
        human_name: Some("Google".to_owned()),
        brand_name: Some("google".to_owned()),
        discovery_mode: provider::DiscoveryMode::Oidc,
        pkce_mode: provider::PkceMode::Auto,
        jwks_uri_override: None,
        authorization_endpoint_override: None,
        token_endpoint_override: None,
        userinfo_endpoint_override: None,
        fetch_userinfo: true,
        userinfo_signed_response_alg: None,
        client_id: "google-client-id".to_owned(),
        encrypted_client_secret: Some("encrypted-secret".to_owned()),
        token_endpoint_signing_alg: None,
        token_endpoint_auth_method: provider::TokenAuthMethod::ClientSecretPost,
        id_token_signed_response_alg: JsonWebSignatureAlg::Rs256,
        response_mode: None,
        scope: Scope::from_iter([OPENID]),
        claims_imports: provider::ClaimsImports::default(),
        additional_authorization_parameters: vec![],
        forward_login_hint: false,
        on_backchannel_logout: provider::OnBackchannelLogout::DoNothing,
        ui_order: 0,
        source: provider::ProviderSource::Config,
    };

    let provider = repo
        .upstream_oauth_provider()
        .add(&mut state.rng(), &state.clock, parameters)
        .await
        .unwrap();

    Box::new(repo).save().await.unwrap();

    provider
}

#[tokio::test]
async fn test_get_provider() {
    setup();
    let Some(pool) = coauth_storage_postgres::test_utils::setup_test_pool().await else {
        return;
    };
    let mut state = TestState::from_pool(pool.clone()).await.unwrap();
    let admin_token = state.token_with_scope("urn:coauth:admin").await;
    let provider = create_test_provider(&mut state).await;

    let request = Request::get(format!(
        "/_coauth/admin/upstream-oauth-providers/{}",
        provider.id
    ))
    .bearer(&admin_token)
    .empty();

    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let body: serde_json::Value = response.json::<serde_json::Value>();

    assert_eq!(body["data"]["type"], "upstream-oauth-provider");
    assert_eq!(body["data"]["id"], provider.id.to_string());
    assert_eq!(body["data"]["attributes"]["human_name"], "Google");

    insta::assert_json_snapshot!(stable_json(&body), @r#"
        {
          "data": {
            "type": "upstream-oauth-provider",
            "id": "[id-1]",
            "attributes": {
              "oidc_issuer_uri": "https://accounts.google.com",
              "human_name": "Google",
              "brand_name": "google",
              "created_at": "[timestamp-1]",
              "disabled_at": null,
              "source": "config"
            },
            "links": {
              "self": "/_coauth/admin/upstream-oauth-providers/[id-1]"
            }
          },
          "links": {
            "self": "/_coauth/admin/upstream-oauth-providers/[id-1]"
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
    let admin_token = state.token_with_scope("urn:coauth:admin").await;

    let provider_id = Ulid::nil();
    let request = Request::get(format!(
        "/_coauth/admin/upstream-oauth-providers/{provider_id}"
    ))
    .bearer(&admin_token)
    .empty();

    let response = state.request(request).await;
    response.assert_status(StatusCode::NOT_FOUND);
}

async fn create_test_providers(state: &mut TestState) {
    let mut repo = state.repository().await.unwrap();

    // Create an enabled provider
    let enabled_params = UpstreamOAuthProviderParams {
        oidc_issuer_uri: Some("https://accounts.google.com".to_owned()),
        human_name: Some("Google".to_owned()),
        brand_name: Some("google".to_owned()),
        discovery_mode: provider::DiscoveryMode::Oidc,
        pkce_mode: provider::PkceMode::Auto,
        jwks_uri_override: None,
        authorization_endpoint_override: None,
        token_endpoint_override: None,
        userinfo_endpoint_override: None,
        fetch_userinfo: true,
        userinfo_signed_response_alg: None,
        client_id: "google-client-id".to_owned(),
        encrypted_client_secret: Some("encrypted-secret".to_owned()),
        token_endpoint_signing_alg: None,
        token_endpoint_auth_method: provider::TokenAuthMethod::ClientSecretPost,
        id_token_signed_response_alg: JsonWebSignatureAlg::Rs256,
        response_mode: None,
        scope: Scope::from_iter([OPENID]),
        claims_imports: provider::ClaimsImports::default(),
        additional_authorization_parameters: vec![],
        forward_login_hint: false,
        on_backchannel_logout: provider::OnBackchannelLogout::DoNothing,
        ui_order: 0,
        source: provider::ProviderSource::Config,
    };

    repo.upstream_oauth_provider()
        .add(&mut state.rng(), &state.clock, enabled_params)
        .await
        .unwrap();

    // Create a disabled provider
    let disabled_params = UpstreamOAuthProviderParams {
        oidc_issuer_uri: Some("https://appleid.apple.com".to_owned()),
        human_name: Some("Apple ID".to_owned()),
        brand_name: Some("apple".to_owned()),
        discovery_mode: provider::DiscoveryMode::Oidc,
        pkce_mode: provider::PkceMode::S256,
        jwks_uri_override: None,
        authorization_endpoint_override: None,
        token_endpoint_override: None,
        userinfo_endpoint_override: None,
        fetch_userinfo: true,
        userinfo_signed_response_alg: None,
        client_id: "apple-client-id".to_owned(),
        encrypted_client_secret: Some("encrypted-secret".to_owned()),
        token_endpoint_signing_alg: None,
        token_endpoint_auth_method: provider::TokenAuthMethod::ClientSecretPost,
        id_token_signed_response_alg: JsonWebSignatureAlg::Rs256,
        response_mode: None,
        scope: Scope::from_iter([OPENID]),
        claims_imports: provider::ClaimsImports::default(),
        additional_authorization_parameters: vec![],
        forward_login_hint: false,
        on_backchannel_logout: provider::OnBackchannelLogout::DoNothing,
        ui_order: 1,
        source: provider::ProviderSource::Config,
    };

    let disabled_provider = repo
        .upstream_oauth_provider()
        .add(&mut state.rng(), &state.clock, disabled_params)
        .await
        .unwrap();

    // Disable the provider
    repo.upstream_oauth_provider()
        .disable(&state.clock, disabled_provider)
        .await
        .unwrap();

    // Create another enabled provider
    let another_enabled_params = UpstreamOAuthProviderParams {
        oidc_issuer_uri: Some("https://login.microsoftonline.com/common/v2.0".to_owned()),
        human_name: Some("Microsoft".to_owned()),
        brand_name: Some("microsoft".to_owned()),
        discovery_mode: provider::DiscoveryMode::Oidc,
        pkce_mode: provider::PkceMode::Auto,
        jwks_uri_override: None,
        authorization_endpoint_override: None,
        token_endpoint_override: None,
        userinfo_endpoint_override: None,
        fetch_userinfo: true,
        userinfo_signed_response_alg: None,
        client_id: "microsoft-client-id".to_owned(),
        encrypted_client_secret: Some("encrypted-secret".to_owned()),
        token_endpoint_signing_alg: None,
        token_endpoint_auth_method: provider::TokenAuthMethod::ClientSecretPost,
        id_token_signed_response_alg: JsonWebSignatureAlg::Rs256,
        response_mode: None,
        scope: Scope::from_iter([OPENID]),
        claims_imports: provider::ClaimsImports::default(),
        additional_authorization_parameters: vec![],
        forward_login_hint: false,
        on_backchannel_logout: provider::OnBackchannelLogout::DoNothing,
        ui_order: 2,
        source: provider::ProviderSource::Config,
    };

    repo.upstream_oauth_provider()
        .add(&mut state.rng(), &state.clock, another_enabled_params)
        .await
        .unwrap();

    Box::new(repo).save().await.unwrap();
}

#[tokio::test]
async fn test_list_all_providers() {
    setup();
    let Some(pool) = coauth_storage_postgres::test_utils::setup_test_pool().await else {
        return;
    };
    let mut state = TestState::from_pool(pool.clone()).await.unwrap();
    let admin_token = state.token_with_scope("urn:coauth:admin").await;
    create_test_providers(&mut state).await;

    let request = Request::get("/_coauth/admin/upstream-oauth-providers")
        .bearer(&admin_token)
        .empty();

    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let body: serde_json::Value = response.json::<serde_json::Value>();

    // Should return all providers
    assert_eq!(body["data"].as_array().unwrap().len(), 3);

    insta::assert_json_snapshot!(stable_json(&body), @r#"
        {
          "meta": {
            "count": 3
          },
          "data": [
            {
              "type": "upstream-oauth-provider",
              "id": "[id-1]",
              "attributes": {
                "oidc_issuer_uri": "https://appleid.apple.com",
                "human_name": "Apple ID",
                "brand_name": "apple",
                "created_at": "[timestamp-1]",
                "disabled_at": "[timestamp-1]",
                "source": "config"
              },
              "links": {
                "self": "/_coauth/admin/upstream-oauth-providers/[id-1]"
              },
              "meta": {
                "page": {
                  "cursor": "[id-1]"
                }
              }
            },
            {
              "type": "upstream-oauth-provider",
              "id": "[id-2]",
              "attributes": {
                "oidc_issuer_uri": "https://login.microsoftonline.com/common/v2.0",
                "human_name": "Microsoft",
                "brand_name": "microsoft",
                "created_at": "[timestamp-1]",
                "disabled_at": null,
                "source": "config"
              },
              "links": {
                "self": "/_coauth/admin/upstream-oauth-providers/[id-2]"
              },
              "meta": {
                "page": {
                  "cursor": "[id-2]"
                }
              }
            },
            {
              "type": "upstream-oauth-provider",
              "id": "[id-3]",
              "attributes": {
                "oidc_issuer_uri": "https://accounts.google.com",
                "human_name": "Google",
                "brand_name": "google",
                "created_at": "[timestamp-1]",
                "disabled_at": null,
                "source": "config"
              },
              "links": {
                "self": "/_coauth/admin/upstream-oauth-providers/[id-3]"
              },
              "meta": {
                "page": {
                  "cursor": "[id-3]"
                }
              }
            }
          ],
          "links": {
            "self": "/_coauth/admin/upstream-oauth-providers?page[first]=10",
            "first": "/_coauth/admin/upstream-oauth-providers?page[first]=10",
            "last": "/_coauth/admin/upstream-oauth-providers?page[last]=10"
          }
        }
        "#);
}

#[tokio::test]
async fn test_filter_by_enabled_true() {
    setup();
    let Some(pool) = coauth_storage_postgres::test_utils::setup_test_pool().await else {
        return;
    };
    let mut state = TestState::from_pool(pool.clone()).await.unwrap();
    let admin_token = state.token_with_scope("urn:coauth:admin").await;
    create_test_providers(&mut state).await;

    let request = Request::get("/_coauth/admin/upstream-oauth-providers?filter[enabled]=true")
        .bearer(&admin_token)
        .empty();

    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let body: serde_json::Value = response.json::<serde_json::Value>();

    insta::assert_json_snapshot!(stable_json(&body), @r#"
        {
          "meta": {
            "count": 2
          },
          "data": [
            {
              "type": "upstream-oauth-provider",
              "id": "[id-1]",
              "attributes": {
                "oidc_issuer_uri": "https://login.microsoftonline.com/common/v2.0",
                "human_name": "Microsoft",
                "brand_name": "microsoft",
                "created_at": "[timestamp-1]",
                "disabled_at": null,
                "source": "config"
              },
              "links": {
                "self": "/_coauth/admin/upstream-oauth-providers/[id-1]"
              },
              "meta": {
                "page": {
                  "cursor": "[id-1]"
                }
              }
            },
            {
              "type": "upstream-oauth-provider",
              "id": "[id-2]",
              "attributes": {
                "oidc_issuer_uri": "https://accounts.google.com",
                "human_name": "Google",
                "brand_name": "google",
                "created_at": "[timestamp-1]",
                "disabled_at": null,
                "source": "config"
              },
              "links": {
                "self": "/_coauth/admin/upstream-oauth-providers/[id-2]"
              },
              "meta": {
                "page": {
                  "cursor": "[id-2]"
                }
              }
            }
          ],
          "links": {
            "self": "/_coauth/admin/upstream-oauth-providers?filter[enabled]=true&page[first]=10",
            "first": "/_coauth/admin/upstream-oauth-providers?filter[enabled]=true&page[first]=10",
            "last": "/_coauth/admin/upstream-oauth-providers?filter[enabled]=true&page[last]=10"
          }
        }
        "#);
}

#[tokio::test]
async fn test_filter_by_enabled_false() {
    setup();
    let Some(pool) = coauth_storage_postgres::test_utils::setup_test_pool().await else {
        return;
    };
    let mut state = TestState::from_pool(pool.clone()).await.unwrap();
    let admin_token = state.token_with_scope("urn:coauth:admin").await;
    create_test_providers(&mut state).await;

    let request = Request::get("/_coauth/admin/upstream-oauth-providers?filter[enabled]=false")
        .bearer(&admin_token)
        .empty();

    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let body: serde_json::Value = response.json::<serde_json::Value>();

    insta::assert_json_snapshot!(stable_json(&body), @r#"
        {
          "meta": {
            "count": 1
          },
          "data": [
            {
              "type": "upstream-oauth-provider",
              "id": "[id-1]",
              "attributes": {
                "oidc_issuer_uri": "https://appleid.apple.com",
                "human_name": "Apple ID",
                "brand_name": "apple",
                "created_at": "[timestamp-1]",
                "disabled_at": "[timestamp-1]",
                "source": "config"
              },
              "links": {
                "self": "/_coauth/admin/upstream-oauth-providers/[id-1]"
              },
              "meta": {
                "page": {
                  "cursor": "[id-1]"
                }
              }
            }
          ],
          "links": {
            "self": "/_coauth/admin/upstream-oauth-providers?filter[enabled]=false&page[first]=10",
            "first": "/_coauth/admin/upstream-oauth-providers?filter[enabled]=false&page[first]=10",
            "last": "/_coauth/admin/upstream-oauth-providers?filter[enabled]=false&page[last]=10"
          }
        }
        "#);
}

#[tokio::test]
async fn test_pagination() {
    setup();
    let Some(pool) = coauth_storage_postgres::test_utils::setup_test_pool().await else {
        return;
    };
    let mut state = TestState::from_pool(pool.clone()).await.unwrap();
    let admin_token = state.token_with_scope("urn:coauth:admin").await;
    create_test_providers(&mut state).await;

    // Test first page with limit of 2
    let request = Request::get("/_coauth/admin/upstream-oauth-providers?page[first]=2")
        .bearer(&admin_token)
        .empty();

    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let body: serde_json::Value = response.json::<serde_json::Value>();

    insta::assert_json_snapshot!(stable_json(&body), @r#"
        {
          "meta": {
            "count": 3
          },
          "data": [
            {
              "type": "upstream-oauth-provider",
              "id": "[id-1]",
              "attributes": {
                "oidc_issuer_uri": "https://appleid.apple.com",
                "human_name": "Apple ID",
                "brand_name": "apple",
                "created_at": "[timestamp-1]",
                "disabled_at": "[timestamp-1]",
                "source": "config"
              },
              "links": {
                "self": "/_coauth/admin/upstream-oauth-providers/[id-1]"
              },
              "meta": {
                "page": {
                  "cursor": "[id-1]"
                }
              }
            },
            {
              "type": "upstream-oauth-provider",
              "id": "[id-2]",
              "attributes": {
                "oidc_issuer_uri": "https://login.microsoftonline.com/common/v2.0",
                "human_name": "Microsoft",
                "brand_name": "microsoft",
                "created_at": "[timestamp-1]",
                "disabled_at": null,
                "source": "config"
              },
              "links": {
                "self": "/_coauth/admin/upstream-oauth-providers/[id-2]"
              },
              "meta": {
                "page": {
                  "cursor": "[id-2]"
                }
              }
            }
          ],
          "links": {
            "self": "/_coauth/admin/upstream-oauth-providers?page[first]=2",
            "first": "/_coauth/admin/upstream-oauth-providers?page[first]=2",
            "last": "/_coauth/admin/upstream-oauth-providers?page[last]=2",
            "next": "/_coauth/admin/upstream-oauth-providers?page[after]=[id-2]&page[first]=2"
          }
        }
        "#);

    // Extract the ID of the last item for pagination
    let last_item_id = body["data"][1]["id"].as_str().unwrap();
    let request = Request::get(format!(
        "/_coauth/admin/upstream-oauth-providers?page[first]=2&page[after]={last_item_id}",
    ))
    .bearer(&admin_token)
    .empty();

    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let body: serde_json::Value = response.json::<serde_json::Value>();

    insta::assert_json_snapshot!(stable_json(&body), @r#"
        {
          "meta": {
            "count": 3
          },
          "data": [
            {
              "type": "upstream-oauth-provider",
              "id": "[id-1]",
              "attributes": {
                "oidc_issuer_uri": "https://accounts.google.com",
                "human_name": "Google",
                "brand_name": "google",
                "created_at": "[timestamp-1]",
                "disabled_at": null,
                "source": "config"
              },
              "links": {
                "self": "/_coauth/admin/upstream-oauth-providers/[id-1]"
              },
              "meta": {
                "page": {
                  "cursor": "[id-1]"
                }
              }
            }
          ],
          "links": {
            "self": "/_coauth/admin/upstream-oauth-providers?page[after]=[id-2]&page[first]=2",
            "first": "/_coauth/admin/upstream-oauth-providers?page[first]=2",
            "last": "/_coauth/admin/upstream-oauth-providers?page[last]=2"
          }
        }
        "#);
}

#[tokio::test]
async fn test_invalid_filter() {
    setup();
    let Some(pool) = coauth_storage_postgres::test_utils::setup_test_pool().await else {
        return;
    };
    let mut state = TestState::from_pool(pool.clone()).await.unwrap();
    let admin_token = state.token_with_scope("urn:coauth:admin").await;

    let request = Request::get("/_coauth/admin/upstream-oauth-providers?filter[enabled]=invalid")
        .bearer(&admin_token)
        .empty();

    let response = state.request(request).await;
    response.assert_status(StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_count_parameter() {
    setup();
    let Some(pool) = coauth_storage_postgres::test_utils::setup_test_pool().await else {
        return;
    };
    let mut state = TestState::from_pool(pool.clone()).await.unwrap();
    let admin_token = state.token_with_scope("urn:coauth:admin").await;
    create_test_providers(&mut state).await;

    // Test count=false
    let request = Request::get("/_coauth/admin/upstream-oauth-providers?count=false")
        .bearer(&admin_token)
        .empty();
    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let body: serde_json::Value = response.json::<serde_json::Value>();

    insta::assert_json_snapshot!(stable_json(&body), @r#"
        {
          "data": [
            {
              "type": "upstream-oauth-provider",
              "id": "[id-1]",
              "attributes": {
                "oidc_issuer_uri": "https://appleid.apple.com",
                "human_name": "Apple ID",
                "brand_name": "apple",
                "created_at": "[timestamp-1]",
                "disabled_at": "[timestamp-1]",
                "source": "config"
              },
              "links": {
                "self": "/_coauth/admin/upstream-oauth-providers/[id-1]"
              },
              "meta": {
                "page": {
                  "cursor": "[id-1]"
                }
              }
            },
            {
              "type": "upstream-oauth-provider",
              "id": "[id-2]",
              "attributes": {
                "oidc_issuer_uri": "https://login.microsoftonline.com/common/v2.0",
                "human_name": "Microsoft",
                "brand_name": "microsoft",
                "created_at": "[timestamp-1]",
                "disabled_at": null,
                "source": "config"
              },
              "links": {
                "self": "/_coauth/admin/upstream-oauth-providers/[id-2]"
              },
              "meta": {
                "page": {
                  "cursor": "[id-2]"
                }
              }
            },
            {
              "type": "upstream-oauth-provider",
              "id": "[id-3]",
              "attributes": {
                "oidc_issuer_uri": "https://accounts.google.com",
                "human_name": "Google",
                "brand_name": "google",
                "created_at": "[timestamp-1]",
                "disabled_at": null,
                "source": "config"
              },
              "links": {
                "self": "/_coauth/admin/upstream-oauth-providers/[id-3]"
              },
              "meta": {
                "page": {
                  "cursor": "[id-3]"
                }
              }
            }
          ],
          "links": {
            "self": "/_coauth/admin/upstream-oauth-providers?count=false&page[first]=10",
            "first": "/_coauth/admin/upstream-oauth-providers?count=false&page[first]=10",
            "last": "/_coauth/admin/upstream-oauth-providers?count=false&page[last]=10"
          }
        }
        "#);

    // Test count=only
    let request = Request::get("/_coauth/admin/upstream-oauth-providers?count=only")
        .bearer(&admin_token)
        .empty();
    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let body: serde_json::Value = response.json::<serde_json::Value>();

    insta::assert_json_snapshot!(stable_json(&body), @r#"
        {
          "meta": {
            "count": 3
          },
          "links": {
            "self": "/_coauth/admin/upstream-oauth-providers?count=only"
          }
        }
        "#);

    // Test count=false with filtering
    let request =
        Request::get("/_coauth/admin/upstream-oauth-providers?count=false&filter[enabled]=true")
            .bearer(&admin_token)
            .empty();
    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let body: serde_json::Value = response.json::<serde_json::Value>();

    insta::assert_json_snapshot!(stable_json(&body), @r#"
        {
          "data": [
            {
              "type": "upstream-oauth-provider",
              "id": "[id-1]",
              "attributes": {
                "oidc_issuer_uri": "https://login.microsoftonline.com/common/v2.0",
                "human_name": "Microsoft",
                "brand_name": "microsoft",
                "created_at": "[timestamp-1]",
                "disabled_at": null,
                "source": "config"
              },
              "links": {
                "self": "/_coauth/admin/upstream-oauth-providers/[id-1]"
              },
              "meta": {
                "page": {
                  "cursor": "[id-1]"
                }
              }
            },
            {
              "type": "upstream-oauth-provider",
              "id": "[id-2]",
              "attributes": {
                "oidc_issuer_uri": "https://accounts.google.com",
                "human_name": "Google",
                "brand_name": "google",
                "created_at": "[timestamp-1]",
                "disabled_at": null,
                "source": "config"
              },
              "links": {
                "self": "/_coauth/admin/upstream-oauth-providers/[id-2]"
              },
              "meta": {
                "page": {
                  "cursor": "[id-2]"
                }
              }
            }
          ],
          "links": {
            "self": "/_coauth/admin/upstream-oauth-providers?filter[enabled]=true&count=false&page[first]=10",
            "first": "/_coauth/admin/upstream-oauth-providers?filter[enabled]=true&count=false&page[first]=10",
            "last": "/_coauth/admin/upstream-oauth-providers?filter[enabled]=true&count=false&page[last]=10"
          }
        }
        "#);

    // Test count=only with filtering
    let request =
        Request::get("/_coauth/admin/upstream-oauth-providers?count=only&filter[enabled]=false")
            .bearer(&admin_token)
            .empty();
    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let body: serde_json::Value = response.json::<serde_json::Value>();

    insta::assert_json_snapshot!(stable_json(&body), @r#"
        {
          "meta": {
            "count": 1
          },
          "links": {
            "self": "/_coauth/admin/upstream-oauth-providers?filter[enabled]=false&count=only"
          }
        }
        "#);
}

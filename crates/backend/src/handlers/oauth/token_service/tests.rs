//! Tests for the token-service grant-type handlers.

#![allow(clippy::items_after_test_module)]

use std::sync::Arc;

use coauth_config::ArkretConfig;
use coauth_data::clock::MockClock;
use coauth_data::oauth::LocalizedClientMetadata;
use coauth_data::{
    AuthorizationCode, Client, Pkce, RefreshToken, RefreshTokenState, RepositoryFactory as _,
    SiteConfig, TokenType, UrlBuilder,
};
use coauth_iana::jose::JsonWebSignatureAlg;
use coauth_iana::oauth::{OAuthClientAuthenticationMethod, PkceCodeChallengeMethod};
use coauth_jose::jwt::Jwt;
use coauth_keyring::{JsonWebKey, JsonWebKeySet, Keyring, PrivateKey};
use coauth_oauth_types::pkce::CodeChallengeMethodExt as _;
use coauth_oauth_types::requests::{
    AccessTokenResponse, AuthorizationCodeGrant, GrantType, RefreshTokenGrant, ResponseMode,
};
use coauth_oauth_types::scope::{OPENID, Scope};
use coauth_storage_postgres::PgRepositoryFactory;
use rand_chacha::ChaChaRng;
use rand_core::SeedableRng;
use serde_json::Value;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use ulid::Ulid;
use url::Url;

use super::*;
use crate::handlers::{ActivityTracker, BoundActivityTracker};

fn client_with_auth_method(method: Option<OAuthClientAuthenticationMethod>) -> Client {
    Client {
        id: Ulid::generate(),
        client_id: "client".to_owned(),
        metadata_digest: None,
        encrypted_client_secret: None,
        application_type: None,
        redirect_uris: vec![Url::parse("https://client.example/callback").unwrap()],
        grant_types: vec![GrantType::AuthorizationCode],
        client_name: None,
        logo_uri: None,
        client_uri: None,
        policy_uri: None,
        tos_uri: None,
        localized_metadata: LocalizedClientMetadata::default(),
        jwks: None,
        id_token_signed_response_alg: None,
        userinfo_signed_response_alg: None,
        token_endpoint_auth_method: method,
        token_endpoint_auth_signing_alg: None,
        initiate_login_uri: None,
    }
}

fn ed25519_keyring() -> Keyring {
    let mut rng = ChaChaRng::seed_from_u64(701);
    let key = JsonWebKey::new(PrivateKey::generate_ed25519(&mut rng)).with_kid("oidc-test-ed25519");
    Keyring::new(JsonWebKeySet::new(vec![key]))
}

#[test]
fn public_authorization_code_clients_require_s256_pkce() {
    let client = client_with_auth_method(Some(OAuthClientAuthenticationMethod::None));
    assert!(authorization_code_pkce_required(&client));
    assert!(required_pkce_method_is_allowed(
        &PkceCodeChallengeMethod::S256
    ));
    assert!(!required_pkce_method_is_allowed(
        &PkceCodeChallengeMethod::Plain
    ));
}

#[test]
fn confidential_authorization_code_clients_do_not_require_pkce() {
    let client = client_with_auth_method(Some(OAuthClientAuthenticationMethod::ClientSecretBasic));
    assert!(!authorization_code_pkce_required(&client));
}

#[tokio::test]
async fn authorization_code_openid_exchange_does_not_require_principal_id_row() {
    crate::handlers::test_utils::setup();
    let Some(pool) = coauth_storage_postgres::test_utils::setup_test_pool().await else {
        return;
    };

    let factory = PgRepositoryFactory::new(pool.clone());
    let clock = Arc::new(MockClock::default());
    let task_tracker = TaskTracker::new();
    let cancellation_token = CancellationToken::new();
    let activity_tracker = ActivityTracker::new(
        factory.clone().boxed(),
        std::time::Duration::from_mins(1),
        &task_tracker,
        cancellation_token.clone(),
    )
    .bind(None);
    let site_config = crate::handlers::test_utils::test_site_config();
    let url_builder = UrlBuilder::new("https://auth.local.host/".parse().unwrap(), None, None);
    let arkret_config = ArkretConfig::default();
    let keyring = ed25519_keyring();

    let mut rng = ChaChaRng::seed_from_u64(702);
    let mut repo = factory.create().await.unwrap();
    let redirect_uri = Url::parse("https://client.example/callback").unwrap();
    let client = repo
        .oauth_client()
        .add(
            &mut rng,
            &*clock,
            vec![redirect_uri.clone()],
            None,
            None,
            None,
            vec![GrantType::AuthorizationCode, GrantType::RefreshToken],
            Some("local OIDC client".to_owned()),
            None,
            None,
            None,
            None,
            None,
            None,
            Some(JsonWebSignatureAlg::Ed25519),
            None,
            Some(OAuthClientAuthenticationMethod::None),
            None,
            None,
        )
        .await
        .unwrap();
    let user = repo
        .user()
        .add(&mut rng, &*clock, "oidc-no-principal-row".to_owned())
        .await
        .unwrap();
    let browser_session = repo
        .browser_session()
        .add(&mut rng, &*clock, &user, None)
        .await
        .unwrap();
    let scope = Scope::from_iter([OPENID]);
    let session = repo
        .oauth_session()
        .add_from_browser_session(&mut rng, &*clock, &client, &browser_session, scope.clone())
        .await
        .unwrap();

    let code_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let code_challenge = PkceCodeChallengeMethod::S256
        .compute_challenge(code_verifier)
        .unwrap()
        .into_owned();
    let authorization_code = AuthorizationCode {
        code: "auth-code-without-principal-did-row".to_owned(),
        pkce: Some(Pkce {
            challenge_method: PkceCodeChallengeMethod::S256,
            challenge: code_challenge,
        }),
    };
    let authorization_grant = repo
        .oauth_authorization_grant()
        .add(
            &mut rng,
            &*clock,
            &client,
            redirect_uri.clone(),
            scope,
            Some(authorization_code.clone()),
            Some("state".to_owned()),
            Some("nonce".to_owned()),
            ResponseMode::Query,
            false,
            None,
            Some("en".to_owned()),
        )
        .await
        .unwrap();
    repo.oauth_authorization_grant()
        .fulfill(&*clock, &session, authorization_grant)
        .await
        .unwrap();
    repo.save().await.unwrap();

    let grant = AuthorizationCodeGrant {
        code: authorization_code.code,
        redirect_uri: Some(redirect_uri),
        code_verifier: Some(code_verifier.to_owned()),
    };
    let repo = factory.create().await.unwrap();
    let (reply, repo) = exchange_authorization_code(
        &mut rng,
        &*clock,
        &activity_tracker,
        &grant,
        &client,
        &keyring,
        &url_builder,
        &arkret_config,
        &site_config,
        repo,
        None,
    )
    .await
    .unwrap();
    repo.save().await.unwrap();

    let id_token = reply
        .id_token
        .expect("openid exchange should return id_token");
    let jwt = Jwt::<std::collections::HashMap<String, Value>>::try_from(id_token.as_str())
        .expect("id_token should be a JWT");
    jwt.verify_with_jwks(&keyring.public_jwks()).unwrap();

    let expected_subject = crate::handlers::arkret::oidc_subject_for_user(&arkret_config, &user);
    assert_eq!(
        jwt.payload().get("sub").and_then(Value::as_str),
        Some(expected_subject.as_str())
    );
    assert!(
        !jwt.payload()
            .contains_key(crate::handlers::arkret::CLAIM_PRINCIPAL_ID)
    );

    cancellation_token.cancel();
}

struct RefreshFixture {
    factory: PgRepositoryFactory,
    clock: Arc<MockClock>,
    activity_tracker: BoundActivityTracker,
    client: Client,
    site_config: SiteConfig,
    initial_refresh_token: RefreshToken,
    initial_access_token_id: Ulid,
    session_grant_id: Ulid,
    cancellation_token: CancellationToken,
    _task_tracker: TaskTracker,
    /// Exclusive hold on the shared test database. Dropping it releases the
    /// advisory lock, so it has to outlive the fixture it seeded.
    _database: coauth_storage_postgres::test_utils::TestDatabase,
}

impl RefreshFixture {
    fn shutdown(&self) {
        self.cancellation_token.cancel();
    }
}

async fn make_refresh_fixture(seed: u64, handle: &str) -> Option<RefreshFixture> {
    let pool = coauth_storage_postgres::test_utils::setup_test_pool().await?;

    let factory = PgRepositoryFactory::new(pool.clone())
        .with_grant_encrypter(&coauth_keyring::Encrypter::new(&[0x42; 32]));
    let clock = Arc::new(MockClock::default());
    let task_tracker = TaskTracker::new();
    let cancellation_token = CancellationToken::new();
    let activity_tracker = ActivityTracker::new(
        factory.clone().boxed(),
        std::time::Duration::from_mins(1),
        &task_tracker,
        cancellation_token.clone(),
    )
    .bind(None);
    let site_config = crate::handlers::test_utils::test_site_config();
    let mut rng = ChaChaRng::seed_from_u64(seed);
    let mut repo = factory.create().await.unwrap();

    let client = repo
        .oauth_client()
        .add(
            &mut rng,
            &*clock,
            vec!["https://client.example/callback".parse().unwrap()],
            None,
            None,
            None,
            vec![
                GrantType::AuthorizationCode,
                GrantType::RefreshToken,
                GrantType::DeviceCode,
            ],
            Some(format!("{handle} client")),
            None,
            None,
            None,
            None,
            None,
            None,
            Some(JsonWebSignatureAlg::Ed25519),
            None,
            None,
            None,
            None,
        )
        .await
        .unwrap();
    let user = repo
        .user()
        .add(&mut rng, &*clock, handle.to_owned())
        .await
        .unwrap();
    let browser_session = repo
        .browser_session()
        .add(&mut rng, &*clock, &user, None)
        .await
        .unwrap();
    let scope = Scope::from_iter([OPENID]);
    let session = repo
        .oauth_session()
        .add_from_browser_session(&mut rng, &*clock, &client, &browser_session, scope.clone())
        .await
        .unwrap();
    let grant_config = ArkretConfig {
        deployment_profile: coauth_config::DeploymentProfileConfig::PersonalNode,
        principal_method: coauth_config::PrincipalMethodConfig::DidWebvh,
        runtime_owning_station_identity: coauth_config::RuntimeOwningStationIdentity::fixture(
            "did:web:issuer.example",
        ),
        // Session-grant audiences are Station core DIDs.
        admin_audience: Some("ak:did_core:web:principal.example.com".to_owned()),
        ..ArkretConfig::default()
    };
    let grant_url_builder = UrlBuilder::new("https://issuer.example/".parse().unwrap(), None, None);
    let grant_public_jwk = coauth_jose::jwk::PublicJsonWebKey::new(
        coauth_jose::jwk::JsonWebKeyPublicParameters::from(&PrivateKey::generate_ed25519(&mut rng)),
    );
    let principal_id = "ak:did_core:web:subject.example";
    let station_id =
        crate::services::station_trust::required_audience_for(&grant_url_builder, &grant_config);
    let account_id = arkret_wire::AccountId::new(
        arkret_identifiers::DidCoreId::new(principal_id).unwrap(),
        arkret_identifiers::DidCoreId::new(station_id).unwrap(),
    );
    let mut grant_material = crate::services::session_grant::issue_session_grant(
        &mut rng,
        &*clock,
        &grant_url_builder,
        &grant_config,
        crate::services::session_grant::TestGrantIssuance {
            browser_session: &browser_session,
            session_public_key: grant_public_jwk,
            subject_id: principal_id,
            account_id: &account_id,
            device_id: arkret_identifiers::DeviceId::new(
                "ak:device:01964137-0000-7000-8000-000000000001",
            )
            .unwrap(),
            scopes: vec![
                "ak.self.committed_event.stream.subscribe.v1".to_owned(),
                "urn:arkret:client:device:device-1".to_owned(),
            ],
        },
    )
    .unwrap();
    let session_grant = crate::services::session_grant::persist_session_grant(
        &mut repo,
        &mut rng,
        &*clock,
        &browser_session,
        &mut grant_material,
    )
    .await
    .unwrap();
    let access_token_value = TokenType::AccessToken.generate(&mut rng);
    let access_token = repo
        .oauth_access_token()
        .add(
            &mut rng,
            &*clock,
            &session,
            access_token_value,
            Some(site_config.access_token_ttl),
        )
        .await
        .unwrap();
    let refresh_token_value = TokenType::RefreshToken.generate(&mut rng);
    let refresh_token = repo
        .oauth_refresh_token()
        .add(
            &mut rng,
            &*clock,
            &session,
            &access_token,
            refresh_token_value,
        )
        .await
        .unwrap();

    repo.save().await.unwrap();

    Some(RefreshFixture {
        factory,
        clock,
        activity_tracker,
        client,
        site_config,
        initial_refresh_token: refresh_token,
        initial_access_token_id: access_token.id,
        session_grant_id: session_grant.id,
        cancellation_token,
        _task_tracker: task_tracker,
        _database: pool,
    })
}

async fn redeem_refresh_token(
    fixture: &RefreshFixture,
    refresh_token: String,
    rng_seed: u64,
) -> Result<AccessTokenResponse, RefreshTokenExchangeError> {
    let mut rng = ChaChaRng::seed_from_u64(rng_seed);
    let repo = fixture.factory.create().await.unwrap();
    let grant = RefreshTokenGrant {
        refresh_token,
        scope: None,
    };
    let (reply, repo) = handle_refresh_token(
        &mut rng,
        &fixture.clock,
        &fixture.activity_tracker,
        &grant,
        &fixture.client,
        &fixture.site_config,
        repo,
        None,
    )
    .await?;
    repo.save().await?;
    Ok(reply)
}

async fn find_refresh_token(fixture: &RefreshFixture, token: &str) -> RefreshToken {
    let mut repo = fixture.factory.create().await.unwrap();
    let refresh_token = repo
        .oauth_refresh_token()
        .find_by_token(token)
        .await
        .unwrap()
        .expect("refresh token should exist");
    repo.cancel().await.unwrap();
    refresh_token
}

async fn assert_refresh_tokens_revoked(fixture: &RefreshFixture, ids: &[Ulid]) {
    let mut repo = fixture.factory.create().await.unwrap();
    for id in ids {
        let token = repo
            .oauth_refresh_token()
            .lookup(*id)
            .await
            .unwrap()
            .expect("refresh token should exist");
        assert!(
            matches!(token.state, RefreshTokenState::Revoked { .. }),
            "refresh token {id} should be revoked, got {:?}",
            token.state
        );
    }
    repo.cancel().await.unwrap();
}

async fn assert_access_token_revoked(fixture: &RefreshFixture, id: Ulid) {
    let mut repo = fixture.factory.create().await.unwrap();
    let token = repo
        .oauth_access_token()
        .lookup(id)
        .await
        .unwrap()
        .expect("access token should exist");
    assert!(
        token.state.is_revoked(),
        "access token {id} should be revoked"
    );
    repo.cancel().await.unwrap();
}

async fn assert_session_grant_revoked(fixture: &RefreshFixture) {
    let mut repo = fixture.factory.create().await.unwrap();
    let grant = repo
        .oauth_session_grant()
        .lookup(fixture.session_grant_id)
        .await
        .unwrap()
        .expect("session grant should exist");
    assert!(grant.revoked_at.is_some());
    repo.cancel().await.unwrap();
}

#[tokio::test]
async fn concurrent_device_exchange_issues_only_one_token() {
    let Some(f) = make_refresh_fixture(880, "device-concurrent").await else {
        return;
    };
    let mut rng = ChaChaRng::seed_from_u64(881);
    let mut repo = f.factory.create().await.unwrap();
    let user = repo
        .user()
        .add(&mut rng, &f.clock, "device-owner".to_owned())
        .await
        .unwrap();
    let session = repo
        .browser_session()
        .add(&mut rng, &f.clock, &user, None)
        .await
        .unwrap();
    let grant = coauth_oauth_types::requests::DeviceCodeGrant {
        device_code: "device-code".into(),
    };
    let pending = repo
        .oauth_device_code_grant()
        .add(
            &mut rng,
            &f.clock,
            coauth_data::oauth::OAuthDeviceCodeGrantParams {
                client: &f.client,
                scope: Scope::from_iter([OPENID]),
                device_code: grant.device_code.clone(),
                user_code: "usercode".into(),
                expires_in: jiff::SignedDuration::from_secs(300),
                ip_address: None,
                user_agent: None,
            },
        )
        .await
        .unwrap();
    repo.oauth_device_code_grant()
        .fulfill(&f.clock, pending, &session)
        .await
        .unwrap();
    repo.save().await.unwrap();
    let keyring = ed25519_keyring();
    let url = UrlBuilder::new("https://auth.local.host/".parse().unwrap(), None, None);
    let redeem = async |seed| {
        let mut rng = ChaChaRng::seed_from_u64(seed);
        let repo = f.factory.create().await.unwrap();
        let (reply, repo) = exchange_device_code(
            &mut rng,
            &f.clock,
            &f.activity_tracker,
            &grant,
            &f.client,
            &keyring,
            &url,
            &ArkretConfig::default(),
            &f.site_config,
            repo,
            None,
        )
        .await?;
        repo.save().await.unwrap();
        Ok::<_, DeviceCodeExchangeError>(reply)
    };
    let results = tokio::join!(redeem(882), redeem(883));
    assert!(matches!(
        results,
        (Ok(_), Err(DeviceCodeExchangeError::DeviceCodeExchanged))
            | (Err(DeviceCodeExchangeError::DeviceCodeExchanged), Ok(_))
    ));
    f.shutdown();
}

#[tokio::test]
async fn concurrent_refresh_revokes_the_winning_successor() {
    let Some(fixture) = make_refresh_fixture(701, "refresh-race-user").await else {
        return;
    };
    let token = fixture.initial_refresh_token.refresh_token.clone();
    let (first, second) = tokio::join!(
        redeem_refresh_token(&fixture, token.clone(), 702),
        redeem_refresh_token(&fixture, token, 703)
    );
    let reply = match (first, second) {
        (Ok(reply), Err(RefreshTokenExchangeError::RefreshTokenInvalid(id)))
        | (Err(RefreshTokenExchangeError::RefreshTokenInvalid(id)), Ok(reply))
            if id == fixture.initial_refresh_token.id =>
        {
            reply
        }
        _ => panic!("exactly one rotation must succeed and the other must detect reuse"),
    };
    let successor = find_refresh_token(&fixture, reply.refresh_token.as_deref().unwrap()).await;
    assert_refresh_tokens_revoked(&fixture, &[fixture.initial_refresh_token.id, successor.id])
        .await;
    assert_session_grant_revoked(&fixture).await;
    fixture.shutdown();
}

#[tokio::test]
async fn refresh_handler_revokes_chain_on_old_token_reuse() {
    let Some(fixture) = make_refresh_fixture(101, "refresh-reuse-user").await else {
        return;
    };

    let first_reply = redeem_refresh_token(
        &fixture,
        fixture.initial_refresh_token.refresh_token.clone(),
        102,
    )
    .await
    .expect("first refresh should succeed");
    let successor = find_refresh_token(
        &fixture,
        first_reply
            .refresh_token
            .as_deref()
            .expect("successor refresh token should be returned"),
    )
    .await;

    let error = redeem_refresh_token(
        &fixture,
        fixture.initial_refresh_token.refresh_token.clone(),
        103,
    )
    .await
    .expect_err("old refresh token reuse should be rejected");
    assert!(matches!(
        error,
        RefreshTokenExchangeError::RefreshTokenInvalid(id)
            if id == fixture.initial_refresh_token.id
    ));

    assert_refresh_tokens_revoked(&fixture, &[fixture.initial_refresh_token.id, successor.id])
        .await;
    assert_access_token_revoked(&fixture, fixture.initial_access_token_id).await;
    assert_session_grant_revoked(&fixture).await;
    fixture.shutdown();
}

#[tokio::test]
async fn refresh_handler_revokes_chain_when_reused_successor_was_already_used() {
    let Some(fixture) = make_refresh_fixture(201, "refresh-next-used-user").await else {
        return;
    };

    let second_token_value = redeem_refresh_token(
        &fixture,
        fixture.initial_refresh_token.refresh_token.clone(),
        202,
    )
    .await
    .expect("first refresh should succeed")
    .refresh_token
    .expect("second refresh token should be returned");
    let second_token = find_refresh_token(&fixture, &second_token_value).await;
    let third_token_value = redeem_refresh_token(&fixture, second_token_value.clone(), 203)
        .await
        .expect("second refresh should succeed")
        .refresh_token
        .expect("third refresh token should be returned");
    let third_token = find_refresh_token(&fixture, &third_token_value).await;

    let error = redeem_refresh_token(&fixture, second_token_value, 204)
        .await
        .expect_err("reusing an already-used successor should be rejected");
    assert!(matches!(
        error,
        RefreshTokenExchangeError::RefreshTokenInvalid(id) if id == second_token.id
    ));

    assert_refresh_tokens_revoked(
        &fixture,
        &[
            fixture.initial_refresh_token.id,
            second_token.id,
            third_token.id,
        ],
    )
    .await;
    assert_session_grant_revoked(&fixture).await;
    fixture.shutdown();
}

#[tokio::test]
async fn refresh_handler_revokes_chain_when_idle_window_expired() {
    let Some(fixture) = make_refresh_fixture(301, "refresh-idle-user").await else {
        return;
    };
    fixture.clock.advance(
        jiff::SignedDuration::from_secs(13)
            .checked_mul(3600)
            .unwrap()
            + Some(jiff::SignedDuration::from_secs(1)).unwrap(),
    );

    let error = redeem_refresh_token(
        &fixture,
        fixture.initial_refresh_token.refresh_token.clone(),
        302,
    )
    .await
    .expect_err("idle refresh token should be rejected");
    assert!(matches!(
        error,
        RefreshTokenExchangeError::RefreshTokenInvalid(id)
            if id == fixture.initial_refresh_token.id
    ));

    assert_refresh_tokens_revoked(&fixture, &[fixture.initial_refresh_token.id]).await;
    assert_access_token_revoked(&fixture, fixture.initial_access_token_id).await;
    assert_session_grant_revoked(&fixture).await;
    fixture.shutdown();
}

#[tokio::test]
async fn refresh_handler_revokes_chain_when_rotation_window_expired() {
    let Some(fixture) = make_refresh_fixture(401, "refresh-rotation-user").await else {
        return;
    };
    fixture.clock.advance(
        jiff::SignedDuration::from_secs(25)
            .checked_mul(3600)
            .unwrap()
            + Some(jiff::SignedDuration::from_secs(1)).unwrap(),
    );

    let error = redeem_refresh_token(
        &fixture,
        fixture.initial_refresh_token.refresh_token.clone(),
        402,
    )
    .await
    .expect_err("expired rotation window should be rejected");
    assert!(matches!(
        error,
        RefreshTokenExchangeError::RefreshTokenInvalid(id)
            if id == fixture.initial_refresh_token.id
    ));

    assert_refresh_tokens_revoked(&fixture, &[fixture.initial_refresh_token.id]).await;
    assert_access_token_revoked(&fixture, fixture.initial_access_token_id).await;
    assert_session_grant_revoked(&fixture).await;
    fixture.shutdown();
}

#[tokio::test]
async fn device_logout_chain_revoke_blocks_current_refresh_token() {
    let Some(fixture) = make_refresh_fixture(501, "refresh-device-logout-user").await else {
        return;
    };
    let current_token_value = redeem_refresh_token(
        &fixture,
        fixture.initial_refresh_token.refresh_token.clone(),
        502,
    )
    .await
    .expect("first refresh should succeed")
    .refresh_token
    .expect("current refresh token should be returned");
    let current_token = find_refresh_token(&fixture, &current_token_value).await;

    let mut repo = fixture.factory.create().await.unwrap();
    let outcome = repo
        .oauth_refresh_token()
        .revoke_chain_by_root(&fixture.clock, current_token.chain_root_id)
        .await
        .unwrap();
    assert_eq!(outcome.refresh_tokens, 2);
    repo.save().await.unwrap();

    let error = redeem_refresh_token(&fixture, current_token_value, 503)
        .await
        .expect_err("device logout chain revoke should block refresh");
    assert!(matches!(
        error,
        RefreshTokenExchangeError::RefreshTokenInvalid(id) if id == current_token.id
    ));
    assert_refresh_tokens_revoked(
        &fixture,
        &[fixture.initial_refresh_token.id, current_token.id],
    )
    .await;
    assert_session_grant_revoked(&fixture).await;
    fixture.shutdown();
}

#[tokio::test]
async fn concurrent_refresh_only_one_exchange_succeeds() {
    let Some(fixture) = make_refresh_fixture(601, "refresh-concurrent-user").await else {
        return;
    };

    async fn redeem_with_owned_inputs(
        factory: PgRepositoryFactory,
        clock: Arc<MockClock>,
        activity_tracker: BoundActivityTracker,
        client: Client,
        site_config: SiteConfig,
        refresh_token: String,
        rng_seed: u64,
    ) -> Result<AccessTokenResponse, RefreshTokenExchangeError> {
        let mut rng = ChaChaRng::seed_from_u64(rng_seed);
        let repo = factory.create().await.unwrap();
        let grant = RefreshTokenGrant {
            refresh_token,
            scope: None,
        };
        let (reply, repo) = handle_refresh_token(
            &mut rng,
            &clock,
            &activity_tracker,
            &grant,
            &client,
            &site_config,
            repo,
            None,
        )
        .await?;
        repo.save().await?;
        Ok(reply)
    }

    let first = tokio::spawn(redeem_with_owned_inputs(
        fixture.factory.clone(),
        Arc::clone(&fixture.clock),
        fixture.activity_tracker.clone(),
        fixture.client.clone(),
        fixture.site_config.clone(),
        fixture.initial_refresh_token.refresh_token.clone(),
        602,
    ));
    let second = tokio::spawn(redeem_with_owned_inputs(
        fixture.factory.clone(),
        Arc::clone(&fixture.clock),
        fixture.activity_tracker.clone(),
        fixture.client.clone(),
        fixture.site_config.clone(),
        fixture.initial_refresh_token.refresh_token.clone(),
        603,
    ));

    let results = [first.await.unwrap(), second.await.unwrap()];
    let success_count = results.iter().filter(|result| result.is_ok()).count();
    let failure_count = results.iter().filter(|result| result.is_err()).count();

    assert_eq!(success_count, 1);
    assert_eq!(failure_count, 1);

    let mut repo = fixture.factory.create().await.unwrap();
    let original = repo
        .oauth_refresh_token()
        .lookup(fixture.initial_refresh_token.id)
        .await
        .unwrap()
        .expect("original refresh token should exist");
    // The loser of the race is a reuse of an already-consumed token, which
    // revokes the chain. Whether the original ends up `Consumed` or `Revoked`
    // therefore depends on the interleaving; what the exchange guarantees is
    // that it is no longer redeemable.
    assert!(
        !matches!(original.state, RefreshTokenState::Valid),
        "the redeemed refresh token must not stay valid, got {:?}",
        original.state
    );
    repo.cancel().await.unwrap();
    fixture.shutdown();
}

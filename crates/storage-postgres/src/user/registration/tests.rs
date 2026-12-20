#![allow(clippy::disallowed_methods)]

use std::net::{IpAddr, Ipv4Addr};

use coauth_account_types::PostAuthAction;
use coauth_data::clock::MockClock;
use coauth_data::upstream_oauth::{UpstreamOAuthProviderParams, provider};
use coauth_data::{
    Clock, RepositoryAccess as _, RepositoryFactory as _, UserRegistration,
    UserRegistrationPassword,
};
use coauth_iana::jose::JsonWebSignatureAlg;
use coauth_oauth_types::scope::Scope;
use ipnetwork::IpNetwork;
use rand_chacha::ChaChaRng;
use rand_core::SeedableRng;
use uuid::Uuid;

use super::UserRegistrationRow;
use crate::PgRepositoryFactory;

#[tokio::test]
async fn test_create_lookup_complete() {
    let Some(pool) = crate::test_utils::setup_test_pool().await else {
        return;
    };
    let mut rng = ChaChaRng::seed_from_u64(42);
    let clock = MockClock::default();

    let mut repo = PgRepositoryFactory::new(pool.clone())
        .create()
        .await
        .unwrap();

    let registration = repo
        .user_registration()
        .add(&mut rng, &clock, "alice".to_owned(), None, None, None)
        .await
        .unwrap();

    assert_eq!(registration.created_at, clock.now());
    assert_eq!(registration.completed_at, None);
    assert_eq!(registration.localpart, "alice");
    assert_eq!(registration.display_name, None);
    assert_eq!(registration.terms_url, None);
    assert_eq!(registration.email_authentication_id, None);
    assert_eq!(registration.password, None);
    assert_eq!(registration.user_agent, None);
    assert_eq!(registration.ip_address, None);
    assert_eq!(registration.post_auth_action, None);

    let lookup = repo
        .user_registration()
        .lookup(registration.id)
        .await
        .unwrap()
        .unwrap();

    assert_eq!(lookup.id, registration.id);
    assert_eq!(lookup.created_at, registration.created_at);
    assert_eq!(lookup.completed_at, registration.completed_at);
    assert_eq!(lookup.localpart, registration.localpart);
    assert_eq!(lookup.display_name, registration.display_name);
    assert_eq!(lookup.terms_url, registration.terms_url);
    assert_eq!(
        lookup.email_authentication_id,
        registration.email_authentication_id
    );
    assert_eq!(lookup.password, registration.password);
    assert_eq!(lookup.user_agent, registration.user_agent);
    assert_eq!(lookup.ip_address, registration.ip_address);
    assert_eq!(lookup.post_auth_action, registration.post_auth_action);

    // Mark the registration as completed
    let registration = repo
        .user_registration()
        .complete(&clock, registration)
        .await
        .unwrap();
    assert_eq!(registration.completed_at, Some(clock.now()));

    // Lookup the registration again
    let lookup = repo
        .user_registration()
        .lookup(registration.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(lookup.completed_at, registration.completed_at);

    // Do it again, it should fail
    let res = repo
        .user_registration()
        .complete(&clock, registration)
        .await;
    assert!(res.is_err());
}

#[tokio::test]
async fn test_create_useragent_ipaddress() {
    let Some(pool) = crate::test_utils::setup_test_pool().await else {
        return;
    };
    let mut rng = ChaChaRng::seed_from_u64(42);
    let clock = MockClock::default();

    let mut repo = PgRepositoryFactory::new(pool.clone())
        .create()
        .await
        .unwrap();

    let registration = repo
        .user_registration()
        .add(
            &mut rng,
            &clock,
            "alice".to_owned(),
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            Some("Mozilla/5.0".to_owned()),
            Some(PostAuthAction::ChangePassword),
        )
        .await
        .unwrap();

    assert_eq!(registration.user_agent, Some("Mozilla/5.0".to_owned()));
    assert_eq!(
        registration.ip_address,
        Some(IpAddr::V4(Ipv4Addr::LOCALHOST))
    );
    assert_eq!(
        registration.post_auth_action,
        Some(PostAuthAction::ChangePassword)
    );

    let lookup = repo
        .user_registration()
        .lookup(registration.id)
        .await
        .unwrap()
        .unwrap();

    assert_eq!(lookup.user_agent, registration.user_agent);
    assert_eq!(lookup.ip_address, registration.ip_address);
    assert_eq!(lookup.post_auth_action, registration.post_auth_action);
}

#[test]
fn test_row_maps_inet_to_ipaddr() {
    let row = UserRegistrationRow {
        id: Uuid::now_v7(),
        ip_address: Some("103.151.173.203/32".parse::<IpNetwork>().unwrap()),
        user_agent: Some("Mozilla/5.0".to_owned()),
        post_auth_action: None,
        localpart: "alice".to_owned(),
        display_name: None,
        avatar_url: None,
        terms_url: None,
        email_authentication_id: None,
        phone_authentication_id: None,
        user_registration_token_id: None,
        hashed_password: None,
        hashed_password_version: None,
        upstream_oauth_authorization_session_id: None,
        created_at: arkret_canonical::Timestamp::now(),
        completed_at: None,
    };

    let registration = UserRegistration::try_from(row).expect("row should convert");

    assert_eq!(
        registration.ip_address,
        Some(IpAddr::V4(Ipv4Addr::new(103, 151, 173, 203)))
    );
}

#[tokio::test]
async fn test_set_display_name() {
    let Some(pool) = crate::test_utils::setup_test_pool().await else {
        return;
    };
    let mut rng = ChaChaRng::seed_from_u64(42);
    let clock = MockClock::default();

    let mut repo = PgRepositoryFactory::new(pool.clone())
        .create()
        .await
        .unwrap();

    let registration = repo
        .user_registration()
        .add(&mut rng, &clock, "alice".to_owned(), None, None, None)
        .await
        .unwrap();

    assert_eq!(registration.display_name, None);

    let registration = repo
        .user_registration()
        .set_display_name(registration, "Alice".to_owned())
        .await
        .unwrap();

    assert_eq!(registration.display_name, Some("Alice".to_owned()));

    let lookup = repo
        .user_registration()
        .lookup(registration.id)
        .await
        .unwrap()
        .unwrap();

    assert_eq!(lookup.display_name, registration.display_name);

    // Setting it again should work
    let registration = repo
        .user_registration()
        .set_display_name(registration, "Bob".to_owned())
        .await
        .unwrap();

    assert_eq!(registration.display_name, Some("Bob".to_owned()));

    let lookup = repo
        .user_registration()
        .lookup(registration.id)
        .await
        .unwrap()
        .unwrap();

    assert_eq!(lookup.display_name, registration.display_name);

    // Can't set it once completed
    let registration = repo
        .user_registration()
        .complete(&clock, registration)
        .await
        .unwrap();

    let res = repo
        .user_registration()
        .set_display_name(registration, "Charlie".to_owned())
        .await;
    assert!(res.is_err());
}

#[tokio::test]
async fn test_set_terms_url() {
    let Some(pool) = crate::test_utils::setup_test_pool().await else {
        return;
    };
    let mut rng = ChaChaRng::seed_from_u64(42);
    let clock = MockClock::default();

    let mut repo = PgRepositoryFactory::new(pool.clone())
        .create()
        .await
        .unwrap();

    let registration = repo
        .user_registration()
        .add(&mut rng, &clock, "alice".to_owned(), None, None, None)
        .await
        .unwrap();

    assert_eq!(registration.terms_url, None);

    let registration = repo
        .user_registration()
        .set_terms_url(registration, "https://example.com/terms".parse().unwrap())
        .await
        .unwrap();

    assert_eq!(
        registration.terms_url,
        Some("https://example.com/terms".parse().unwrap())
    );

    let lookup = repo
        .user_registration()
        .lookup(registration.id)
        .await
        .unwrap()
        .unwrap();

    assert_eq!(lookup.terms_url, registration.terms_url);

    // Setting it again should work
    let registration = repo
        .user_registration()
        .set_terms_url(registration, "https://example.com/terms2".parse().unwrap())
        .await
        .unwrap();

    assert_eq!(
        registration.terms_url,
        Some("https://example.com/terms2".parse().unwrap())
    );

    let lookup = repo
        .user_registration()
        .lookup(registration.id)
        .await
        .unwrap()
        .unwrap();

    assert_eq!(lookup.terms_url, registration.terms_url);

    // Can't set it once completed
    let registration = repo
        .user_registration()
        .complete(&clock, registration)
        .await
        .unwrap();

    let res = repo
        .user_registration()
        .set_terms_url(registration, "https://example.com/terms3".parse().unwrap())
        .await;
    assert!(res.is_err());
}

#[tokio::test]
async fn test_set_email_authentication() {
    let Some(pool) = crate::test_utils::setup_test_pool().await else {
        return;
    };
    let mut rng = ChaChaRng::seed_from_u64(42);
    let clock = MockClock::default();

    let mut repo = PgRepositoryFactory::new(pool.clone())
        .create()
        .await
        .unwrap();

    let registration = repo
        .user_registration()
        .add(&mut rng, &clock, "alice".to_owned(), None, None, None)
        .await
        .unwrap();

    assert_eq!(registration.email_authentication_id, None);

    let authentication = repo
        .user_email()
        .add_authentication_for_registration(
            &mut rng,
            &clock,
            "alice@example.com".to_owned(),
            &registration,
        )
        .await
        .unwrap();

    let registration = repo
        .user_registration()
        .set_email_authentication(registration, &authentication)
        .await
        .unwrap();

    assert_eq!(
        registration.email_authentication_id,
        Some(authentication.id)
    );

    let lookup = repo
        .user_registration()
        .lookup(registration.id)
        .await
        .unwrap()
        .unwrap();

    assert_eq!(
        lookup.email_authentication_id,
        registration.email_authentication_id
    );

    // Setting it again should work
    let registration = repo
        .user_registration()
        .set_email_authentication(registration, &authentication)
        .await
        .unwrap();

    assert_eq!(
        registration.email_authentication_id,
        Some(authentication.id)
    );

    let lookup = repo
        .user_registration()
        .lookup(registration.id)
        .await
        .unwrap()
        .unwrap();

    assert_eq!(
        lookup.email_authentication_id,
        registration.email_authentication_id
    );

    // Can't set it once completed
    let registration = repo
        .user_registration()
        .complete(&clock, registration)
        .await
        .unwrap();

    let res = repo
        .user_registration()
        .set_email_authentication(registration, &authentication)
        .await;
    assert!(res.is_err());
}

#[tokio::test]
async fn test_set_password() {
    let Some(pool) = crate::test_utils::setup_test_pool().await else {
        return;
    };
    let mut rng = ChaChaRng::seed_from_u64(42);
    let clock = MockClock::default();

    let mut repo = PgRepositoryFactory::new(pool.clone())
        .create()
        .await
        .unwrap();

    let registration = repo
        .user_registration()
        .add(&mut rng, &clock, "alice".to_owned(), None, None, None)
        .await
        .unwrap();

    assert_eq!(registration.password, None);

    let registration = repo
        .user_registration()
        .set_password(registration, "fakehashedpassword".to_owned(), 1)
        .await
        .unwrap();

    assert_eq!(
        registration.password,
        Some(UserRegistrationPassword {
            hashed_password: "fakehashedpassword".to_owned(),
            version: 1,
        })
    );

    let lookup = repo
        .user_registration()
        .lookup(registration.id)
        .await
        .unwrap()
        .unwrap();

    assert_eq!(lookup.password, registration.password);

    // Setting it again should work
    let registration = repo
        .user_registration()
        .set_password(registration, "fakehashedpassword2".to_owned(), 2)
        .await
        .unwrap();

    assert_eq!(
        registration.password,
        Some(UserRegistrationPassword {
            hashed_password: "fakehashedpassword2".to_owned(),
            version: 2,
        })
    );

    let lookup = repo
        .user_registration()
        .lookup(registration.id)
        .await
        .unwrap()
        .unwrap();

    assert_eq!(lookup.password, registration.password);

    // Can't set it once completed
    let registration = repo
        .user_registration()
        .complete(&clock, registration)
        .await
        .unwrap();

    let res = repo
        .user_registration()
        .set_password(registration, "fakehashedpassword3".to_owned(), 3)
        .await;
    assert!(res.is_err());
}

#[tokio::test]
async fn test_set_upstream_oauth_session() {
    let Some(pool) = crate::test_utils::setup_test_pool().await else {
        return;
    };
    let mut rng = ChaChaRng::seed_from_u64(42);
    let clock = MockClock::default();

    let mut repo = PgRepositoryFactory::new(pool.clone())
        .create()
        .await
        .unwrap();

    let registration = repo
        .user_registration()
        .add(&mut rng, &clock, "alice".to_owned(), None, None, None)
        .await
        .unwrap();

    assert_eq!(registration.upstream_oauth_authorization_session_id, None);

    let provider = repo
        .upstream_oauth_provider()
        .add(
            &mut rng,
            &clock,
            UpstreamOAuthProviderParams {
                oidc_issuer_uri: Some("https://example.com/".to_owned()),
                human_name: Some("Example Ltd.".to_owned()),
                brand_name: None,
                scope: Scope::from_iter([coauth_oauth_types::scope::OPENID]),
                token_endpoint_auth_method: provider::TokenAuthMethod::None,
                token_endpoint_signing_alg: None,
                id_token_signed_response_alg: JsonWebSignatureAlg::Rs256,
                client_id: "client".to_owned(),
                encrypted_client_secret: None,
                claims_imports: provider::ClaimsImports::default(),
                authorization_endpoint_override: None,
                token_endpoint_override: None,
                userinfo_endpoint_override: None,
                fetch_userinfo: false,
                userinfo_signed_response_alg: None,
                jwks_uri_override: None,
                discovery_mode: provider::DiscoveryMode::Oidc,
                pkce_mode: provider::PkceMode::Auto,
                response_mode: None,
                additional_authorization_parameters: Vec::new(),
                forward_login_hint: false,
                ui_order: 0,
                on_backchannel_logout: provider::OnBackchannelLogout::DoNothing,
                source: provider::ProviderSource::Config,
            },
        )
        .await
        .unwrap();

    let session = repo
        .upstream_oauth_session()
        .add(&mut rng, &clock, &provider, "state".to_owned(), None, None)
        .await
        .unwrap();

    let registration = repo
        .user_registration()
        .set_upstream_oauth_authorization_session(registration, &session)
        .await
        .unwrap();

    assert_eq!(
        registration.upstream_oauth_authorization_session_id,
        Some(session.id)
    );

    let lookup = repo
        .user_registration()
        .lookup(registration.id)
        .await
        .unwrap()
        .unwrap();

    assert_eq!(
        lookup.upstream_oauth_authorization_session_id,
        registration.upstream_oauth_authorization_session_id
    );

    // Setting it again should work
    let registration = repo
        .user_registration()
        .set_upstream_oauth_authorization_session(registration, &session)
        .await
        .unwrap();

    assert_eq!(
        registration.upstream_oauth_authorization_session_id,
        Some(session.id)
    );

    let lookup = repo
        .user_registration()
        .lookup(registration.id)
        .await
        .unwrap()
        .unwrap();

    assert_eq!(
        lookup.upstream_oauth_authorization_session_id,
        registration.upstream_oauth_authorization_session_id
    );

    // Can't set it once completed
    let registration = repo
        .user_registration()
        .complete(&clock, registration)
        .await
        .unwrap();

    let res = repo
        .user_registration()
        .set_upstream_oauth_authorization_session(registration, &session)
        .await;
    assert!(res.is_err());
}

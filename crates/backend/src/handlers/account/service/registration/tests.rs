use arkret_canonical::Timestamp;
use coauth_data::clock::MockClock;
use coauth_data::user::UserRepository as _;
use coauth_data::{
    BoxRepository, RepositoryAccess as _, RepositoryFactory as _, UserEmailAuthentication,
    UserRegistration,
};
use jiff::SignedDuration;
use rand_chacha::ChaChaRng;
use rand_core::SeedableRng;
use ulid::Ulid;

use super::*;

fn sample_registration(created_at: Timestamp) -> UserRegistration {
    UserRegistration {
        id: Ulid::generate(),
        localpart: "alice".into(),
        display_name: None,
        avatar_url: None,
        terms_url: None,
        email_authentication_id: None,
        phone_authentication_id: None,
        user_registration_token_id: None,
        password: None,
        upstream_oauth_authorization_session_id: None,
        post_auth_action: None,
        ip_address: None,
        user_agent: None,
        created_at,
        completed_at: None,
    }
}

/// Returns `Some((database, repo))` when `DATABASE_URL` is configured; `None`
/// otherwise. Test bodies should early-return on `None`.
///
/// The [`TestDatabase`](coauth_storage_postgres::test_utils::TestDatabase)
/// guard is handed back rather than dropped here: dropping it releases the
/// advisory lock that keeps the shared test database exclusive, which would let
/// another test truncate the rows under this one.
async fn test_repo() -> Option<(
    coauth_storage_postgres::test_utils::TestDatabase,
    BoxRepository,
)> {
    let pool = coauth_storage_postgres::test_utils::setup_test_pool().await?;
    let repo = coauth_storage_postgres::PgRepositoryFactory::new(pool.clone())
        .create()
        .await
        .unwrap();
    Some((pool, repo))
}

#[tokio::test]
async fn registration_checks_finish_with_all_three_pool_connections_in_use() {
    use std::sync::Arc;
    use std::time::Duration;

    use coauth_data::Clock as _;
    use coauth_storage_postgres::{PgRepositoryFactory, test_utils::setup_test_pool_with_max_size};
    use futures_util::future::join_all;

    use super::finish::check_registration_finish_eligibility as check;
    use crate::services::principal_facade::DbConnectorAdmin;

    crate::handlers::test_utils::setup();
    let Some(pool) = setup_test_pool_with_max_size(3).await else {
        return;
    };
    let factory = PgRepositoryFactory::new(pool.clone());
    let station = Arc::new(DbConnectorAdmin::new(
        "auth.example.com",
        factory.clone().boxed(),
        coauth_config::ArkretConfig::default(),
        crate::reqwest_client(),
    ));
    let clock = MockClock::default();

    // Hold every transaction before checking any handle. A second checkout
    // inside the local connector would have to wait for itself.
    let mut transactions = Vec::new();
    for _ in 0..3 {
        transactions.push(factory.create().await.unwrap());
    }
    let checks = transactions.iter_mut().enumerate().map(|(i, repo)| {
        let station = &station;
        let clock = &clock;
        async move {
            let mut registration = sample_registration(clock.now());
            registration.localpart = format!("candidate-{i}");
            check(repo, clock, station, &registration, None)
                .await
                .unwrap();

            let mut rng = ChaChaRng::seed_from_u64(i as u64);
            repo.user()
                .add(&mut rng, clock, registration.localpart.clone())
                .await
                .unwrap();
            assert!(matches!(
                check(repo, clock, station, &registration, None).await,
                Err(CheckRegistrationFinishEligibilityError::HandleTaken)
            ));
        }
    });
    tokio::time::timeout(Duration::from_secs(2), join_all(checks))
        .await
        .expect("handle checks must not borrow an additional pool connection");
    for repo in transactions {
        repo.cancel().await.unwrap();
    }
}

#[tokio::test]
async fn independent_directory_can_reject_a_locally_available_handle() {
    use coauth_data::Clock as _;
    use coauth_principal::{ConnectorAccountProfile, ConnectorAdmin};

    struct IndependentDirectory;

    #[async_trait::async_trait]
    impl ConnectorAdmin for IndependentDirectory {
        fn account_id(&self) -> &str {
            "auth.example.com"
        }

        async fn verify_token(&self, _: &str) -> anyhow::Result<bool> {
            unreachable!()
        }

        async fn query_user(&self, _: &str) -> anyhow::Result<ConnectorAccountProfile> {
            unreachable!()
        }

        async fn is_handle_available(&self, handle: &str) -> anyhow::Result<bool> {
            assert_eq!(handle, "alice");
            Ok(false)
        }
    }

    let Some((_database, mut repo)) = test_repo().await else {
        return;
    };
    let clock = MockClock::default();
    let result = finish::check_registration_finish_eligibility(
        &mut repo,
        &clock,
        &IndependentDirectory,
        &sample_registration(clock.now()),
        None,
    )
    .await;
    assert!(matches!(
        result,
        Err(CheckRegistrationFinishEligibilityError::HandleNotAvailable)
    ));
    repo.cancel().await.unwrap();
}

#[tokio::test]
async fn prepare_admin_bootstrap_requires_exact_token_to_grant_admin() {
    let Some((_database, mut repo)) = test_repo().await else {
        return;
    };

    assert!(
        !prepare_admin_bootstrap(&mut repo, Some("bootstrap-secret"), None)
            .await
            .unwrap()
    );
    assert!(
        prepare_admin_bootstrap(
            &mut repo,
            Some("bootstrap-secret"),
            Some("bootstrap-secret")
        )
        .await
        .unwrap()
    );

    repo.cancel().await.unwrap();
}

#[tokio::test]
async fn prepare_admin_bootstrap_rejects_invalid_token_while_no_admin_exists() {
    let Some((_database, mut repo)) = test_repo().await else {
        return;
    };

    let error = prepare_admin_bootstrap(&mut repo, Some("bootstrap-secret"), Some("wrong"))
        .await
        .unwrap_err();

    assert!(matches!(error, PrepareAdminBootstrapError::InvalidToken));

    repo.cancel().await.unwrap();
}

#[tokio::test]
async fn prepare_admin_bootstrap_stops_granting_after_first_admin_exists() {
    let Some((_database, mut repo)) = test_repo().await else {
        return;
    };
    let mut rng = ChaChaRng::seed_from_u64(42);
    let clock = MockClock::default();

    let user = repo
        .user()
        .add(&mut rng, &clock, "admin".to_owned())
        .await
        .unwrap();
    repo.user().set_can_request_admin(user, true).await.unwrap();

    assert!(
        !prepare_admin_bootstrap(
            &mut repo,
            Some("bootstrap-secret"),
            Some("bootstrap-secret")
        )
        .await
        .unwrap()
    );

    repo.cancel().await.unwrap();
}

#[test]
fn workflow_snapshot_tracks_pending_email_verification() {
    let created_at = arkret_canonical::Timestamp::from_utc_calendar(2026, 3, 30, 12, 0, 0).unwrap();
    let email_authentication = UserEmailAuthentication {
        id: Ulid::generate(),
        user_session_id: None,
        user_registration_id: Some(Ulid::generate()),
        email: "alice@example.com".into(),
        created_at: created_at + SignedDuration::from_mins(1),
        completed_at: None,
    };

    let mut registration = sample_registration(created_at);
    registration.email_authentication_id = Some(email_authentication.id);

    let progress = RegistrationProgress {
        registration,
        email_authentication: Some(email_authentication),
        phone_authentication: None,
    };

    let snapshot = progress.workflow_snapshot();

    assert_eq!(
        snapshot.state,
        RegistrationWorkflowState::PendingEmailVerification
    );
    assert_eq!(snapshot.next_step, Some("verify_email"));
    assert_eq!(snapshot.deadlines.len(), 1);
    assert_eq!(
        snapshot.deadlines[0].due_at,
        created_at + SignedDuration::from_hours(1)
    );
    assert_eq!(snapshot.events.len(), 2);
    assert_eq!(
        snapshot.events[0].kind,
        RegistrationWorkflowEventKind::Started
    );
    assert_eq!(
        snapshot.events[1].kind,
        RegistrationWorkflowEventKind::EmailVerificationRequested
    );
}

#[test]
fn workflow_snapshot_tracks_completed_registration() {
    let created_at = arkret_canonical::Timestamp::from_utc_calendar(2026, 3, 30, 12, 0, 0).unwrap();
    let completed_at = created_at + SignedDuration::from_mins(10);
    let email_verified_at = created_at + SignedDuration::from_mins(2);

    let email_authentication = UserEmailAuthentication {
        id: Ulid::generate(),
        user_session_id: None,
        user_registration_id: Some(Ulid::generate()),
        email: "alice@example.com".into(),
        created_at: created_at + SignedDuration::from_mins(1),
        completed_at: Some(email_verified_at),
    };

    let mut registration = sample_registration(created_at);
    registration.display_name = Some("Alice".into());
    registration.email_authentication_id = Some(email_authentication.id);
    registration.completed_at = Some(completed_at);

    let progress = RegistrationProgress {
        registration,
        email_authentication: Some(email_authentication),
        phone_authentication: None,
    };

    let snapshot = progress.workflow_snapshot();

    assert_eq!(snapshot.state, RegistrationWorkflowState::Completed);
    assert_eq!(snapshot.next_step, None);
    assert_eq!(snapshot.deadlines.len(), 0);
    assert!(snapshot.completed_steps.contains(&"finish"));
    assert_eq!(
        snapshot.events.last().map(|event| event.kind),
        Some(RegistrationWorkflowEventKind::Completed)
    );
}

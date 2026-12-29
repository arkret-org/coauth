use coauth_data::clock::MockClock;
use coauth_data::{Clock, User, UserPhoneAuthentication};
use rand_core::SeedableRng;

use super::*;

fn roomy_pairing_config() -> RateLimitingConfig {
    let mut config = RateLimitingConfig::default();
    let roomy = RateLimiterConfiguration {
        burst: std::num::NonZeroU32::new(100).unwrap(),
        per_second: 100.0,
    };
    config.device_pairing.per_ip = roomy;
    config.device_pairing.per_account = roomy;
    config.device_pairing.per_device = roomy;
    config.device_pairing.per_service = roomy;
    config
}

#[tokio::test]
async fn device_pairing_transport_buckets_are_independent() {
    let tight = RateLimiterConfiguration {
        burst: std::num::NonZeroU32::new(1).unwrap(),
        per_second: 0.000_001,
    };
    let requester_a = RequesterFingerprint::new([192, 0, 2, 1].into());
    let requester_b = RequesterFingerprint::new([192, 0, 2, 2].into());
    let account_a = Ulid::from(1_u128);
    let account_b = Ulid::from(2_u128);

    let mut config = roomy_pairing_config();
    config.device_pairing.per_ip = tight;
    let limiter = Limiter::new(&config).unwrap();
    limiter
        .check_device_pairing(requester_a, account_a, "device-a")
        .await
        .unwrap();
    assert!(matches!(
        limiter
            .check_device_pairing(requester_a, account_b, "device-b")
            .await,
        Err(DevicePairingLimitedError::Requester(_))
    ));

    let mut config = roomy_pairing_config();
    config.device_pairing.per_account = tight;
    let limiter = Limiter::new(&config).unwrap();
    limiter
        .check_device_pairing(requester_a, account_a, "device-a")
        .await
        .unwrap();
    assert!(matches!(
        limiter
            .check_device_pairing(requester_b, account_a, "device-b")
            .await,
        Err(DevicePairingLimitedError::Account(id)) if id == account_a
    ));

    let mut config = roomy_pairing_config();
    config.device_pairing.per_device = tight;
    let limiter = Limiter::new(&config).unwrap();
    limiter
        .check_device_pairing(requester_a, account_a, "device-a")
        .await
        .unwrap();
    assert!(matches!(
        limiter
            .check_device_pairing(requester_b, account_b, "device-a")
            .await,
        Err(DevicePairingLimitedError::Device(id)) if id == "device-a"
    ));

    let mut config = roomy_pairing_config();
    config.device_pairing.per_service = tight;
    let limiter = Limiter::new(&config).unwrap();
    limiter
        .check_device_pairing(requester_a, account_a, "device-a")
        .await
        .unwrap();
    assert!(matches!(
        limiter
            .check_device_pairing(requester_b, account_b, "device-b")
            .await,
        Err(DevicePairingLimitedError::Service)
    ));
}

#[tokio::test]
async fn test_password_check_limiter() {
    let now = MockClock::default().now();
    let mut rng = rand_chacha::ChaChaRng::seed_from_u64(42);

    let limiter = Limiter::new(&RateLimitingConfig::default()).unwrap();

    let requesters: Vec<_> = (0..=255u8)
        .flat_map(|a| (0..3u8).map(move |b| RequesterFingerprint::new([a, a, b, b].into())))
        .collect();

    let alice = User {
        id: coauth_data::new_id(now, &mut rng),
        localpart: "alice".to_owned(),
        sub: "123-456".to_owned(),
        created_at: now,
        updated_at: now,
        status: arkret_models_kernel::objects::account_status::AccountStatus::Active,
        locked_at: None,
        deactivated_at: None,
        can_request_admin: false,
        display_name: Some("alice".to_owned()),
        avatar_url: None,
        preferred_locale: Some(arkret_locale::UiLocale::En),
        handle_aliases: Vec::new(),
    };

    let bob = User {
        id: coauth_data::new_id(now, &mut rng),
        localpart: "bob".to_owned(),
        sub: "123-456".to_owned(),
        created_at: now,
        updated_at: now,
        status: arkret_models_kernel::objects::account_status::AccountStatus::Active,
        locked_at: None,
        deactivated_at: None,
        can_request_admin: false,
        display_name: Some("bob".to_owned()),
        avatar_url: None,
        preferred_locale: Some(arkret_locale::UiLocale::En),
        handle_aliases: Vec::new(),
    };

    // Three times the same IP should be allowed (burst=3 for per_ip)
    assert!(limiter.check_password(requesters[0], &alice).await.is_ok());
    assert!(limiter.check_password(requesters[0], &alice).await.is_ok());
    assert!(limiter.check_password(requesters[0], &alice).await.is_ok());

    // Fourth time from same IP should be rejected
    assert!(limiter.check_password(requesters[0], &alice).await.is_err());
    // Different user, same IP: still rejected (IP limit)
    assert!(limiter.check_password(requesters[0], &bob).await.is_err());

    // Different IP should work (alice's per-account limit not hit yet)
    assert!(limiter.check_password(requesters[1], &alice).await.is_ok());

    // Bob isn't rate-limited from a fresh IP
    assert!(limiter.check_password(requesters[2], &bob).await.is_ok());
}

#[tokio::test]
async fn test_phone_authentication_limiter() {
    let now = MockClock::default().now();
    let mut rng = rand_chacha::ChaChaRng::seed_from_u64(7);

    let limiter = Limiter::new(&RateLimitingConfig::default()).unwrap();
    let requester = RequesterFingerprint::new([127, 0, 0, 1].into());
    let auth = UserPhoneAuthentication {
        id: coauth_data::new_id(now, &mut rng),
        user_registration_id: None,
        phone: "+8613800138000".to_owned(),
        created_at: now,
        completed_at: None,
    };

    assert!(
        limiter
            .check_phone_authentication_phone(requester, &auth.phone)
            .await
            .is_ok()
    );
    assert!(
        limiter
            .check_phone_authentication_phone(requester, &auth.phone)
            .await
            .is_ok()
    );
    assert!(
        limiter
            .check_phone_authentication_phone(requester, &auth.phone)
            .await
            .is_ok()
    );

    // After 3 per-phone attempts, the phone limiter kicks in (burst=3 for
    // per_phone) OR the per-IP limiter kicks in (burst=5 for per_ip) --
    // depends on config The phone limit should be hit first since burst=3 <
    // burst=5
    assert!(
        limiter
            .check_phone_authentication_phone(requester, &auth.phone)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn test_directory_lookup_limiter() {
    let limiter = Limiter::new(&RateLimitingConfig::default()).unwrap();
    let requester = RequesterFingerprint::new([203, 0, 113, 10].into());

    for _ in 0..20 {
        assert!(limiter.check_directory_lookup(requester).await.is_ok());
    }

    assert!(limiter.check_directory_lookup(requester).await.is_err());
    assert!(
        limiter
            .check_directory_lookup(RequesterFingerprint::new([203, 0, 113, 11].into()))
            .await
            .is_ok()
    );
}

fn test_user(name: &str) -> User {
    let now = MockClock::default().now();
    let mut rng = rand_chacha::ChaChaRng::seed_from_u64(u64::from(name.len() as u32));
    User {
        id: coauth_data::new_id(now, &mut rng),
        localpart: name.to_owned(),
        sub: "123-456".to_owned(),
        created_at: now,
        updated_at: now,
        status: arkret_models_kernel::objects::account_status::AccountStatus::Active,
        locked_at: None,
        deactivated_at: None,
        can_request_admin: false,
        display_name: Some(name.to_owned()),
        avatar_url: None,
        preferred_locale: Some(arkret_locale::UiLocale::En),
        handle_aliases: Vec::new(),
    }
}

fn lockout_config(consecutive_failures: u32, lockout_seconds: u64) -> RateLimitingConfig {
    let mut config = RateLimitingConfig::default();
    config.login.lockout = coauth_config::LoginLockoutConfig {
        consecutive_failures,
        lockout_seconds,
        failure_window_seconds: 3_600,
    };
    config
}

/// The control the sliding-window limiters do not provide: consecutive
/// failures against one account lock it, and the lock is what a later
/// attempt hits — including one carrying the correct password.
#[tokio::test]
async fn consecutive_failed_logins_lock_the_account() {
    let limiter = Limiter::new(&lockout_config(3, 900)).unwrap();
    let alice = test_user("lockout-alice");
    let bob = test_user("lockout-bob");

    for _ in 0..2 {
        limiter.record_failed_login(&alice).await;
        assert!(
            limiter.check_login_lockout(&alice).await.is_ok(),
            "below the threshold the account stays usable"
        );
    }

    limiter.record_failed_login(&alice).await;
    let locked = limiter
        .check_login_lockout(&alice)
        .await
        .expect_err("the third consecutive failure locks the account");
    assert_eq!(locked.failures, 3);
    assert!(locked.retry_after.as_secs() > 0);

    // The lockout is per account: one account's failures must not deny
    // service to another.
    assert!(limiter.check_login_lockout(&bob).await.is_ok());
}

/// A verified password ends the run. Without this a user who mistypes
/// twice, logs in, then mistypes once more would be locked out by three
/// failures that were never consecutive.
#[tokio::test]
async fn a_successful_login_clears_the_failure_run() {
    let limiter = Limiter::new(&lockout_config(3, 900)).unwrap();
    let alice = test_user("lockout-reset");

    limiter.record_failed_login(&alice).await;
    limiter.record_failed_login(&alice).await;
    limiter.record_successful_login(&alice).await;

    limiter.record_failed_login(&alice).await;
    limiter.record_failed_login(&alice).await;
    assert!(
        limiter.check_login_lockout(&alice).await.is_ok(),
        "the pre-success failures must not count toward the threshold"
    );

    limiter.record_failed_login(&alice).await;
    assert!(limiter.check_login_lockout(&alice).await.is_err());
}

/// `consecutive_failures = 0` disables the control outright rather than
/// locking on the first failure.
#[tokio::test]
async fn a_zero_threshold_disables_the_lockout() {
    let limiter = Limiter::new(&lockout_config(0, 900)).unwrap();
    let alice = test_user("lockout-disabled");

    for _ in 0..50 {
        limiter.record_failed_login(&alice).await;
    }

    assert!(limiter.check_login_lockout(&alice).await.is_ok());
}

#[tokio::test]
async fn saturation_does_not_discard_live_guards_or_penalties() {
    let limiter = KeyedLimiter::<usize>::from_config(&RateLimiterConfiguration {
        burst: std::num::NonZeroU32::new(1).unwrap(),
        per_second: 0.01,
    })
    .unwrap();
    let now = Instant::now();
    let mut state = limiter.state[shard(&0usize)].lock().await;
    for key in 1..=SHARD_CAPACITY {
        state.guards.insert(
            key,
            GuardEntry {
                guard: SlidingGuard::default(),
                last_seen: now,
            },
        );
    }
    drop(state);
    assert!(!limiter.check(&0).await);
    assert_eq!(
        limiter.state[shard(&0usize)].lock().await.guards.len(),
        SHARD_CAPACITY
    );
    let mut tracker = FailedLoginTracker::new(&coauth_config::LoginLockoutConfig::default());
    tracker.threshold = 10;
    let victim = Ulid::from(1u128);
    let mut state = tracker.state[shard(&victim)].lock().await;
    for id in 1..=SHARD_CAPACITY {
        state.insert(
            Ulid::from(id as u128),
            FailedLoginState {
                consecutive_failures: 10,
                last_failure: now,
                locked_until: Some(now + Duration::from_secs(60)),
            },
            tracker.failure_window,
        );
    }
    let other = (SHARD_CAPACITY + 1..)
        .map(|id| Ulid::from(id as u128))
        .find(|id| shard(id) == shard(&victim))
        .unwrap();
    drop(state);
    assert!(tracker.check(other).await.is_err());
    tracker.record_failure(other).await;
    assert!(tracker.check(victim).await.is_err());
}

#[test]
fn expiry_index_is_bounded_and_preserves_extended_lockouts() {
    let start = Instant::now();
    let window = Duration::from_secs(10);
    let mut shard = FailureShard::default();
    let penalty = FailedLoginState {
        consecutive_failures: 1,
        last_failure: start,
        locked_until: None,
    };
    for n in 0..=MAX_EXPIRATIONS_PER_CHECK + 1 {
        shard.insert(Ulid::from(n as u128), penalty, window);
    }
    let victim = Ulid::nil();
    let until = start + window + window;
    for _ in 0..100 {
        shard.insert(
            victim,
            FailedLoginState {
                locked_until: Some(until),
                ..penalty
            },
            window,
        );
    }
    assert_eq!(shard.expirations.len(), shard.accounts.len());
    shard.prune(start + window);
    assert_eq!(shard.accounts.len(), 2);
    shard.prune(start + window);
    assert_eq!(shard.accounts.len(), 1);
    assert!(shard.accounts.contains_key(&victim));
    shard.prune(until);
    assert!(shard.expirations.is_empty() && shard.accounts.is_empty());
}

#[tokio::test]
async fn success_also_removes_the_expiry_key() {
    let tracker = FailedLoginTracker::new(&coauth_config::LoginLockoutConfig::default());
    let id = Ulid::nil();
    tracker.record_failure(id).await;
    tracker.record_success(id).await;
    let shard = tracker.state[shard(&id)].lock().await;
    assert!(shard.expirations.is_empty() && shard.accounts.is_empty());
}

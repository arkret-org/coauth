use coauth_data::clock::MockClock;
use coauth_data::{Clock, UrlBuilder};
use coauth_storage_postgres::PgRepositoryFactory;
use coauth_storage_postgres::test_utils::setup_test_pool;
use horme::RunQueryDsl;
use rand_chacha::ChaChaRng;
use rand_core::SeedableRng;

use super::*;

fn urls() -> UrlBuilder {
    UrlBuilder::new("https://example.com/".parse().unwrap(), None, None)
}

async fn seed(factory: &PgRepositoryFactory, clock: &dyn Clock) -> NotificationDelivery {
    let mut db = coauth_storage_postgres::pool::queries(factory.pool());
    diesel::sql_query("INSERT INTO user_phone_authentications (id,phone,created_at) VALUES ('00000000-0000-0000-0000-000000000001','+15550100001',now())")
        .execute(&mut db).await.unwrap();
    let mut repo = factory.create().await.unwrap();
    let mut rng = ChaChaRng::seed_from_u64(1);
    let request = repo
        .notification()
        .add_request(
            &mut rng,
            clock,
            NewNotificationRequest::new(
                TEMPLATE_SMS_VERIFICATION,
                "en",
                NotificationRequestSource::UserPhoneAuthentication {
                    user_phone_authentication_id: Ulid::from(1u128),
                },
                json!({"code":"123456","language":"en"}),
            ),
        )
        .await
        .unwrap();
    let delivery = repo
        .notification()
        .add_delivery(
            &mut rng,
            clock,
            &request,
            NewNotificationDelivery::new(
                NotificationChannel::Sms,
                NotificationDestination::Sms {
                    phone_number: "+15550100001".into(),
                },
            ),
        )
        .await
        .unwrap();
    repo.save().await.unwrap();
    delivery
}

async fn get(factory: &PgRepositoryFactory, id: Ulid) -> NotificationDelivery {
    let mut repo = factory.create().await.unwrap();
    let delivery = repo
        .notification()
        .lookup_delivery(id)
        .await
        .unwrap()
        .unwrap();
    repo.cancel().await.unwrap();
    delivery
}

#[tokio::test]
async fn expired_reservation_can_be_reclaimed_and_stale_worker_cannot_overwrite_it() {
    let Some(db) = setup_test_pool().await else {
        return;
    };
    let factory = PgRepositoryFactory::new((*db).clone());
    let clock = MockClock::default();
    let delivery = seed(&factory, &clock).await;
    let mut repo = factory.create().await.unwrap();
    let old = repo
        .notification()
        .claim_due_delivery(&clock)
        .await
        .unwrap()
        .unwrap();
    repo.save().await.unwrap();
    clock.advance(jiff::SignedDuration::from_secs(119));
    let mut repo = factory.create().await.unwrap();
    assert!(
        repo.notification()
            .claim_due_delivery(&clock)
            .await
            .unwrap()
            .is_none()
    );
    clock.advance(jiff::SignedDuration::from_secs(1));
    let fresh = repo
        .notification()
        .claim_due_delivery(&clock)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((fresh.id, fresh.attempt_count), (old.id, 2));
    repo.save().await.unwrap();
    let mut repo = factory.create().await.unwrap();
    assert!(
        repo.notification()
            .cancel_delivery(&clock, old)
            .await
            .is_err()
    );
    repo.cancel().await.unwrap();
    assert_eq!(get(&factory, delivery.id).await, fresh);

    clock.advance(jiff::SignedDuration::from_mins(2));
    let mut rng = ChaChaRng::seed_from_u64(2);
    assert!(
        process_single_delivery(&factory, &clock, &urls(), &mut rng, async |request| {
            assert!(matches!(
                request,
                NotificationRequest::SmsVerificationCode { .. }
            ));
            Ok(Default::default())
        })
        .await
        .unwrap()
    );
    let accepted = get(&factory, delivery.id).await;
    assert_eq!(accepted.status, NotificationDeliveryStatus::Delivered);
    assert_eq!(accepted.attempt_count, 3);
}

#[tokio::test]
async fn blocked_provider_releases_only_slot_and_lost_ack_never_resends() {
    let Some(db) = coauth_storage_postgres::test_utils::setup_test_pool_with_max_size(1).await
    else {
        return;
    };
    let factory = PgRepositoryFactory::new((*db).clone());
    let clock = MockClock::default();
    let delivery = seed(&factory, &clock).await;
    let mut rng = ChaChaRng::seed_from_u64(2);
    let urls = urls();
    let accepted = tokio::sync::Notify::new();
    let release = tokio::sync::Notify::new();
    {
        let sending = process_single_delivery(&factory, &clock, &urls, &mut rng, async |_| {
            accepted.notify_one();
            release.notified().await;
            Ok(Default::default())
        });
        tokio::pin!(sending);
        tokio::select! {
            ()=accepted.notified()=>{},
            result=&mut sending=>panic!("premature completion: {result:?}"),
        }
        let sending_row = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            get(&factory, delivery.id),
        )
        .await
        .expect("provider must not retain the only connection");
        assert_eq!(sending_row.status, NotificationDeliveryStatus::Sending);
        let mut busy = factory.create().await.unwrap();
        assert!(
            busy.notification()
                .claim_due_delivery(&clock)
                .await
                .unwrap()
                .is_none()
        );
        busy.cancel().await.unwrap();
        // The repository may release its connection after an empty claim.
        // Hold the actual sole pool connection until the worker is dropped.
        let busy = coauth_storage_postgres::pool::get_connection(factory.pool())
            .await
            .unwrap();
        release.notify_one();
        tokio::select! {
            ()=tokio::time::sleep(std::time::Duration::from_millis(20))=>{},
            result=&mut sending=>panic!("completion must wait for database: {result:?}"),
        }
        // No further poll of the worker before its pending future is dropped.
        drop(busy);
    }
    let stale = get(&factory, delivery.id).await;
    clock.advance(jiff::SignedDuration::from_mins(2));
    for expected in [true, false] {
        assert_eq!(
            process_single_delivery(&factory, &clock, &urls, &mut rng, async |_| panic!(
                "ambiguous delivery was resent"
            ))
            .await
            .unwrap(),
            expected
        );
    }
    let unknown = get(&factory, delivery.id).await;
    assert_eq!(unknown.status, NotificationDeliveryStatus::OutcomeUnknown);
    assert_eq!(unknown.attempt_count, 1);
    let mut repo = factory.create().await.unwrap();
    let request = repo
        .notification()
        .lookup_request(unknown.notification_request_id)
        .await
        .unwrap()
        .unwrap();
    let events = repo.notification().list_events(&request).await.unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|event| event.kind == NotificationEventKind::DeliveryOutcomeUnknown)
            .count(),
        1
    );
    assert!(
        repo.notification()
            .mark_delivery_delivered(&clock, stale, None)
            .await
            .is_err()
    );
    repo.cancel().await.unwrap();
    let mut repo = factory.create().await.unwrap();
    repo.notification()
        .mark_delivery_delivered(&clock, unknown, Some("receipt".into()))
        .await
        .unwrap();
    repo.save().await.unwrap();
    assert_eq!(
        get(&factory, delivery.id).await.status,
        NotificationDeliveryStatus::Delivered
    );
}

#[tokio::test]
async fn explicit_rejection_retries_only_after_the_deadline() {
    let Some(db) = setup_test_pool().await else {
        return;
    };
    let factory = PgRepositoryFactory::new((*db).clone());
    let clock = MockClock::default();
    let delivery = seed(&factory, &clock).await;
    let mut rng = ChaChaRng::seed_from_u64(2);
    assert!(
        process_single_delivery(&factory, &clock, &urls(), &mut rng, async |_| Err(
            NotificationError::Sms(coauth_messaging::sms::SmsTransportError::ProviderError {
                status: 429,
                body: String::new()
            })
        ))
        .await
        .unwrap()
    );
    assert_eq!(
        get(&factory, delivery.id).await.next_retry_at,
        Some(clock.now() + jiff::SignedDuration::from_secs(30))
    );
    assert!(
        !process_single_delivery(&factory, &clock, &urls(), &mut rng, async |_| panic!(
            "premature retry"
        ))
        .await
        .unwrap()
    );
    clock.advance(jiff::SignedDuration::from_secs(30));
    assert!(
        process_single_delivery(&factory, &clock, &urls(), &mut rng, async |_| Ok(
            Default::default()
        ))
        .await
        .unwrap()
    );
    let saved = get(&factory, delivery.id).await;
    assert_eq!(
        (saved.status, saved.attempt_count),
        (NotificationDeliveryStatus::Delivered, 2)
    );
}

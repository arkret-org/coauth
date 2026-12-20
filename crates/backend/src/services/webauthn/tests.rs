use diesel::sql_types::{Bytea, Jsonb, Text, Timestamptz, Uuid as DieselUuid};
use diesel_async::RunQueryDsl as _;

use super::*;

#[test]
fn invalid_origin_is_rejected() {
    assert!(url::Url::parse("not-a-real-url").is_err());
}

#[test]
fn rp_builder_accepts_https_origin() {
    let origin = url::Url::parse("https://auth.example.com").unwrap();
    assert!(WebauthnBuilder::new("auth.example.com", &origin).is_ok());
}

#[test]
fn rp_builder_accepts_localhost_http_origin() {
    let origin = url::Url::parse("http://localhost:7080").unwrap();
    assert!(WebauthnBuilder::new("localhost", &origin).is_ok());
}

#[test]
fn secure_origin_policy_rejects_insecure_non_localhost_origin() {
    let origin = url::Url::parse("http://auth.example.com").unwrap();
    assert!(WebauthnBuilder::new("auth.example.com", &origin).is_ok());
    assert!(!is_secure_webauthn_origin(&origin));
    assert!(is_secure_webauthn_origin(
        &url::Url::parse("https://auth.example.com").unwrap()
    ));
    assert!(is_secure_webauthn_origin(
        &url::Url::parse("http://localhost:7080").unwrap()
    ));
}

#[test]
fn rp_builder_rejects_ip_literal_origin() {
    let origin = url::Url::parse("http://127.0.0.1:7080").unwrap();
    assert!(WebauthnBuilder::new("127.0.0.1", &origin).is_err());
}

#[test]
fn rp_builder_rejects_mismatched_id() {
    let origin = url::Url::parse("https://auth.example.com").unwrap();
    assert!(WebauthnBuilder::new("other-host.com", &origin).is_err());
}

#[test]
fn passkey_metadata_defaults_closed() {
    let (counter, transports, aaguid, backup_eligible, backup_state, user_verified) =
        passkey_metadata(&serde_json::json!({}));
    assert_eq!(counter, 0);
    assert_eq!(transports.len(), 0);
    assert_eq!(aaguid, None);
    assert!(!backup_eligible);
    assert!(!backup_state);
    assert!(!user_verified);
}

#[test]
fn passkey_metadata_reads_credential_projection() {
    let value = serde_json::json!({
        "cred": {
            "counter": 4,
            "transports": ["usb", "internal"],
            "backup_eligible": true,
            "backup_state": false,
            "user_verified": true
        }
    });
    assert_eq!(
        passkey_metadata(&value),
        (
            4,
            vec!["usb".to_owned(), "internal".to_owned()],
            None,
            true,
            false,
            true
        )
    );
}

#[test]
fn passkey_label_is_trimmed_and_bounded() {
    assert_eq!(
        normalize_label(Some("  Windows Hello  ".to_owned())).unwrap(),
        Some("Windows Hello".to_owned())
    );
    assert_eq!(normalize_label(Some("  ".to_owned())).unwrap(), None);
    assert!(matches!(
        normalize_label(Some("密".repeat(MAX_LABEL_CHARS + 1))),
        Err(WebauthnError::InvalidLabel)
    ));
}

#[test]
fn signature_counter_never_rolls_back_or_repeats() {
    assert!(counter_transition_is_valid(0, 0));
    assert!(counter_transition_is_valid(0, 1));
    assert!(counter_transition_is_valid(5, 6));
    assert!(!counter_transition_is_valid(5, 5));
    assert!(!counter_transition_is_valid(7, 6));
    assert!(!counter_transition_is_valid(1, 0));
}

#[tokio::test]
async fn durable_ceremony_is_cross_instance_bound_and_single_use() {
    let Some(pool) = coauth_storage_postgres::test_utils::setup_test_pool().await else {
        return;
    };
    let now = arkret_canonical::Timestamp::now();
    let account_id = Uuid::now_v7();
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query("INSERT INTO users (id, localpart, created_at) VALUES ($1, $2, $3)")
        .bind::<DieselUuid, _>(account_id)
        .bind::<Text, _>(format!("passkey-test-{}", Ulid::from(account_id)))
        .bind::<Timestamptz, _>(now)
        .execute(&mut *conn)
        .await
        .unwrap();
    drop(conn);

    let origin = url::Url::parse("https://auth.example.com").unwrap();
    let first =
        PgWebauthnService::new("auth.example.com", &origin, "Arkret", pool.clone()).unwrap();
    let second =
        PgWebauthnService::new("auth.example.com", &origin, "Arkret", pool.clone()).unwrap();

    let id = first
        .insert_ceremony(
            Ulid::from(account_id),
            REGISTRATION_KIND,
            "browser-a",
            &serde_json::json!({ "nonce": "one" }),
            now,
        )
        .await
        .unwrap();
    let wrong_browser = second
        .consume_ceremony::<serde_json::Value>(id, REGISTRATION_KIND, "browser-b", now)
        .await;
    assert!(matches!(wrong_browser, Err(WebauthnError::NoChallenge(_))));

    let state = second
        .consume_ceremony::<serde_json::Value>(id, REGISTRATION_KIND, "browser-a", now)
        .await
        .unwrap();
    assert_eq!(state.1, serde_json::json!({ "nonce": "one" }));
    let replay = first
        .consume_ceremony::<serde_json::Value>(id, REGISTRATION_KIND, "browser-a", now)
        .await;
    assert!(matches!(replay, Err(WebauthnError::NoChallenge(_))));

    let purpose_bound = first
        .insert_ceremony(
            Ulid::from(account_id),
            REGISTRATION_KIND,
            "browser-a",
            &serde_json::json!({ "nonce": "purpose" }),
            now,
        )
        .await
        .unwrap();
    let wrong_purpose = second
        .consume_ceremony::<serde_json::Value>(purpose_bound, AUTHENTICATION_KIND, "browser-a", now)
        .await;
    assert!(matches!(wrong_purpose, Err(WebauthnError::NoChallenge(_))));
    second
        .consume_ceremony::<serde_json::Value>(purpose_bound, REGISTRATION_KIND, "browser-a", now)
        .await
        .unwrap();

    let parallel_a = first
        .insert_ceremony(
            Ulid::from(account_id),
            AUTHENTICATION_KIND,
            "browser-a",
            &serde_json::json!({ "nonce": "two" }),
            now,
        )
        .await
        .unwrap();
    let parallel_b = first
        .insert_ceremony(
            Ulid::from(account_id),
            AUTHENTICATION_KIND,
            "browser-a",
            &serde_json::json!({ "nonce": "three" }),
            now,
        )
        .await
        .unwrap();
    assert_ne!(parallel_a, parallel_b);
    for ceremony_id in [parallel_a, parallel_b] {
        second
            .consume_ceremony::<serde_json::Value>(
                ceremony_id,
                AUTHENTICATION_KIND,
                "browser-a",
                now,
            )
            .await
            .unwrap();
    }

    let expired = first
        .insert_ceremony(
            Ulid::from(account_id),
            AUTHENTICATION_KIND,
            "browser-a",
            &serde_json::json!({ "nonce": "expired" }),
            now,
        )
        .await
        .unwrap();
    let expired_result = second
        .consume_ceremony::<serde_json::Value>(
            expired,
            AUTHENTICATION_KIND,
            "browser-a",
            now + CHALLENGE_TTL + SignedDuration::from_secs(1),
        )
        .await;
    assert!(matches!(expired_result, Err(WebauthnError::NoChallenge(_))));

    let credential_a = Ulid::generate();
    let credential_b = Ulid::generate();
    let mut conn = pool.get().await.unwrap();
    for (id, credential_id) in [
        (credential_a, b"credential-a".as_slice()),
        (credential_b, b"credential-b".as_slice()),
    ] {
        diesel::sql_query(
            r"
                INSERT INTO webauthn_credentials (
                    id, account_id, credential_id, public_key, created_at
                ) VALUES ($1, $2, $3, $4, $5)
                ",
        )
        .bind::<DieselUuid, _>(Uuid::from(id))
        .bind::<DieselUuid, _>(account_id)
        .bind::<Bytea, _>(credential_id)
        .bind::<Jsonb, _>(serde_json::json!({}))
        .bind::<Timestamptz, _>(now)
        .execute(&mut *conn)
        .await
        .unwrap();
    }
    drop(conn);

    let (revoke_a, revoke_b) = tokio::join!(
        first.revoke(Ulid::from(account_id), credential_a, now),
        second.revoke(Ulid::from(account_id), credential_b, now)
    );
    assert!(
        matches!(
            (&revoke_a, &revoke_b),
            (Ok(()), Err(WebauthnError::LastCredential))
                | (Err(WebauthnError::LastCredential), Ok(()))
        ),
        "concurrent last-passkey protection must allow exactly one revoke: {revoke_a:?}, {revoke_b:?}"
    );
    let remaining = if revoke_a.is_ok() {
        credential_b
    } else {
        credential_a
    };
    assert!(matches!(
        first.revoke(Ulid::from(account_id), remaining, now).await,
        Err(WebauthnError::LastCredential)
    ));

    let mut conn = pool.get().await.unwrap();
    diesel::sql_query("DELETE FROM users WHERE id = $1")
        .bind::<DieselUuid, _>(account_id)
        .execute(&mut *conn)
        .await
        .unwrap();
}

use rand_core::SeedableRng;

use super::*;

#[test]
fn hashing_bcrypt() {
    let mut rng = rand_chacha::ChaChaRng::seed_from_u64(42);
    let password = b"hunter2";
    let password2 = b"wrong-password";
    let pepper = b"a-secret-pepper";
    let pepper2 = b"the-wrong-pepper";

    let alg = Algorithm::Bcrypt { cost: Some(10) };
    // Hash with a pepper
    let hash = alg
        .hash_blocking(&mut rng, password, Some(pepper))
        .expect("Couldn't hash password");
    insta::assert_snapshot!(hash);

    assert_eq!(
        alg.verify_blocking(&hash, password, Some(pepper))
            .expect("Verification failed"),
        PasswordVerificationResult::Matched
    );
    assert_eq!(
        alg.verify_blocking(&hash, password2, Some(pepper))
            .expect("Verification failed"),
        PasswordVerificationResult::NotMatched
    );
    assert_eq!(
        alg.verify_blocking(&hash, password, Some(pepper2))
            .expect("Verification failed"),
        PasswordVerificationResult::NotMatched
    );
    assert_eq!(
        alg.verify_blocking(&hash, password, None)
            .expect("Verification failed"),
        PasswordVerificationResult::NotMatched
    );

    // Hash without pepper
    let hash = alg
        .hash_blocking(&mut rng, password, None)
        .expect("Couldn't hash password");
    insta::assert_snapshot!(hash);

    assert_eq!(
        alg.verify_blocking(&hash, password, None)
            .expect("Verification failed"),
        PasswordVerificationResult::Matched
    );
    assert_eq!(
        alg.verify_blocking(&hash, password2, None)
            .expect("Verification failed"),
        PasswordVerificationResult::NotMatched
    );
    assert_eq!(
        alg.verify_blocking(&hash, password, Some(pepper))
            .expect("Verification failed"),
        PasswordVerificationResult::NotMatched
    );
}

#[test]
fn hashing_argon2id() {
    let mut rng = rand_chacha::ChaChaRng::seed_from_u64(42);
    let password = b"hunter2";
    let password2 = b"wrong-password";
    let pepper = b"a-secret-pepper";
    let pepper2 = b"the-wrong-pepper";

    let alg = Algorithm::Argon2id;
    // Hash with a pepper
    let hash = alg
        .hash_blocking(&mut rng, password, Some(pepper))
        .expect("Couldn't hash password");
    insta::assert_snapshot!(hash);

    assert_eq!(
        alg.verify_blocking(&hash, password, Some(pepper))
            .expect("Verification failed"),
        PasswordVerificationResult::Matched
    );
    assert_eq!(
        alg.verify_blocking(&hash, password2, Some(pepper))
            .expect("Verification failed"),
        PasswordVerificationResult::NotMatched
    );
    assert_eq!(
        alg.verify_blocking(&hash, password, Some(pepper2))
            .expect("Verification failed"),
        PasswordVerificationResult::NotMatched
    );
    assert_eq!(
        alg.verify_blocking(&hash, password, None)
            .expect("Verification failed"),
        PasswordVerificationResult::NotMatched
    );

    // Hash without pepper
    let hash = alg
        .hash_blocking(&mut rng, password, None)
        .expect("Couldn't hash password");
    insta::assert_snapshot!(hash);

    assert_eq!(
        alg.verify_blocking(&hash, password, None)
            .expect("Verification failed"),
        PasswordVerificationResult::Matched
    );
    assert_eq!(
        alg.verify_blocking(&hash, password2, None)
            .expect("Verification failed"),
        PasswordVerificationResult::NotMatched
    );
    assert_eq!(
        alg.verify_blocking(&hash, password, Some(pepper))
            .expect("Verification failed"),
        PasswordVerificationResult::NotMatched
    );
}

#[test]
fn hashing_pbkdf2() {
    let mut rng = rand_chacha::ChaChaRng::seed_from_u64(42);
    let password = b"hunter2";
    let password2 = b"wrong-password";
    let pepper = b"a-secret-pepper";
    let pepper2 = b"the-wrong-pepper";

    let alg = Algorithm::Pbkdf2;
    // Hash with a pepper
    let hash = alg
        .hash_blocking(&mut rng, password, Some(pepper))
        .expect("Couldn't hash password");
    insta::assert_snapshot!(hash);

    assert_eq!(
        alg.verify_blocking(&hash, password, Some(pepper))
            .expect("Verification failed"),
        PasswordVerificationResult::Matched
    );
    assert_eq!(
        alg.verify_blocking(&hash, password2, Some(pepper))
            .expect("Verification failed"),
        PasswordVerificationResult::NotMatched
    );
    assert_eq!(
        alg.verify_blocking(&hash, password, Some(pepper2))
            .expect("Verification failed"),
        PasswordVerificationResult::NotMatched
    );
    assert_eq!(
        alg.verify_blocking(&hash, password, None)
            .expect("Verification failed"),
        PasswordVerificationResult::NotMatched
    );

    // Hash without pepper
    let hash = alg
        .hash_blocking(&mut rng, password, None)
        .expect("Couldn't hash password");
    insta::assert_snapshot!(hash);

    assert_eq!(
        alg.verify_blocking(&hash, password, None)
            .expect("Verification failed"),
        PasswordVerificationResult::Matched
    );
    assert_eq!(
        alg.verify_blocking(&hash, password2, None)
            .expect("Verification failed"),
        PasswordVerificationResult::NotMatched
    );
    assert_eq!(
        alg.verify_blocking(&hash, password, Some(pepper))
            .expect("Verification failed"),
        PasswordVerificationResult::NotMatched
    );
}

#[tokio::test]
async fn dummy_verify_succeeds_and_is_disabled_safe() {
    let mut rng = rand_chacha::ChaChaRng::seed_from_u64(7);
    let password = Zeroizing::new("hunter2".to_owned());

    let manager = PasswordManager::new(0, Hasher::argon2id(None));
    manager
        .dummy_verify(&mut rng, password.clone())
        .await
        .expect("dummy verify should succeed when enabled");

    let disabled = PasswordManager::disabled();
    disabled
        .dummy_verify(&mut rng, password)
        .await
        .expect("dummy verify on a disabled manager is a no-op");
}

#[tokio::test]
async fn active_scheme_verifies_password_and_rejects_unknown_tag() {
    let mut rng = rand_chacha::ChaChaRng::seed_from_u64(42);
    let password = Zeroizing::new("hunter2".to_owned());
    for hasher in [
        Hasher::argon2id(None),
        Hasher::bcrypt(Some(10), Some(Zeroizing::new(b"a-secret-pepper".to_vec()))),
        Hasher::pbkdf2(None),
    ] {
        let manager = PasswordManager::new(0, hasher);
        let (version, hash) = manager.hash(&mut rng, password.clone()).await.unwrap();
        assert_eq!(version, 1);
        assert_eq!(
            manager
                .verify(version, password.clone(), hash.clone())
                .await
                .unwrap(),
            PasswordVerificationResult::Matched
        );
        assert_eq!(
            manager
                .verify(
                    version,
                    Zeroizing::new("wrong-password".to_owned()),
                    hash.clone()
                )
                .await
                .unwrap(),
            PasswordVerificationResult::NotMatched
        );
        manager
            .verify(2, password.clone(), hash)
            .await
            .expect_err("unknown scheme tag must fail closed");
    }
}

#[test]
fn hasher_and_manager_debug_redact_pepper() {
    let manager = PasswordManager::new(
        3,
        Hasher::argon2id(Some(Zeroizing::new(b"active-secret-pepper".to_vec()))),
    );
    let debug = format!("{manager:?}");
    assert!(debug.contains("<redacted>"));
    assert!(!debug.contains("active-secret-pepper"));
}

#[tokio::test]
async fn bcrypt_boundary_and_utf8_bytes_are_enforced_without_truncation() {
    let mut rng = rand_chacha::ChaChaRng::seed_from_u64(42);

    // No pepper: 71 bytes accepted and full 71st byte participates, 72 bytes rejected.
    let manager = PasswordManager::new(0, Hasher::bcrypt(Some(4), None));
    let pw71 = Zeroizing::new("a".repeat(70) + "1");
    let pw71_alt = Zeroizing::new("a".repeat(70) + "2");
    let pw72 = Zeroizing::new("a".repeat(72));
    manager.validate_new_password(&pw71).unwrap();
    assert_eq!(
        manager.validate_new_password(&pw72),
        Err(PasswordValidationError::TooLong)
    );
    assert!(manager.hash(&mut rng, pw72.clone()).await.is_err());

    let (v, hash) = manager.hash(&mut rng, pw71.clone()).await.unwrap();
    assert_eq!(
        manager.verify(v, pw71.clone(), hash.clone()).await.unwrap(),
        PasswordVerificationResult::Matched
    );
    assert_eq!(
        manager.verify(v, pw71_alt, hash.clone()).await.unwrap(),
        PasswordVerificationResult::NotMatched
    );
    // Verification on over-limit candidate must not return Err (500), must return NotMatched.
    assert_eq!(
        manager.verify(v, pw72.clone(), hash.clone()).await.unwrap(),
        PasswordVerificationResult::NotMatched
    );
    manager.dummy_verify(&mut rng, pw72).await.unwrap();

    // Multi-byte UTF-8: 23 x 3-byte chars = 69 bytes (accepted), 24 x 3-byte chars = 72 bytes
    // (rejected).
    let utf8_69 = Zeroizing::new("\u{4e2d}".repeat(23));
    let utf8_69_alt = Zeroizing::new("\u{4e2d}".repeat(22) + "\u{6587}");
    let utf8_72 = Zeroizing::new("\u{4e2d}".repeat(24));
    assert_eq!(utf8_69.len(), 69);
    assert_eq!(utf8_72.len(), 72);
    manager.validate_new_password(&utf8_69).unwrap();
    assert_eq!(
        manager.validate_new_password(&utf8_72),
        Err(PasswordValidationError::TooLong)
    );
    let (v, hash_utf8) = manager.hash(&mut rng, utf8_69.clone()).await.unwrap();
    assert_eq!(
        manager.verify(v, utf8_69, hash_utf8.clone()).await.unwrap(),
        PasswordVerificationResult::Matched
    );
    assert_eq!(
        manager.verify(v, utf8_69_alt, hash_utf8).await.unwrap(),
        PasswordVerificationResult::NotMatched
    );

    // With 10-byte pepper: max password is 61 bytes; 62 bytes is rejected and error never leaks
    // pepper length.
    let pepper = Zeroizing::new(b"0123456789".to_vec());
    let peppered = PasswordManager::new(0, Hasher::bcrypt(Some(4), Some(pepper)));
    let pw61 = Zeroizing::new("b".repeat(60) + "x");
    let pw61_alt = Zeroizing::new("b".repeat(60) + "y");
    let pw62 = Zeroizing::new("b".repeat(62));
    peppered.validate_new_password(&pw61).unwrap();
    let err = peppered.validate_new_password(&pw62).unwrap_err();
    assert_eq!(err, PasswordValidationError::TooLong);
    assert!(!err.to_string().contains("61"));
    assert!(!err.to_string().contains("10"));
    let (v, hash_p) = peppered.hash(&mut rng, pw61.clone()).await.unwrap();
    assert_eq!(
        peppered.verify(v, pw61, hash_p.clone()).await.unwrap(),
        PasswordVerificationResult::Matched
    );
    assert_eq!(
        peppered.verify(v, pw61_alt, hash_p.clone()).await.unwrap(),
        PasswordVerificationResult::NotMatched
    );
    assert_eq!(
        peppered.verify(v, pw62, hash_p).await.unwrap(),
        PasswordVerificationResult::NotMatched
    );

    // NUL byte rejection on write and constant-time NotMatched on verify.
    let nul_pw = Zeroizing::new("abc\0def".to_owned());
    assert_eq!(
        peppered.validate_new_password(&nul_pw),
        Err(PasswordValidationError::ContainsNul)
    );
    assert_eq!(
        peppered.verify(v, nul_pw.clone(), hash).await.unwrap(),
        PasswordVerificationResult::NotMatched
    );
    peppered.dummy_verify(&mut rng, nul_pw).await.unwrap();
}

use coauth_data::RepositoryAccess;
use coauth_data::user::{UserEmailRepository, UserRegistrationRepository};
use hyper::{Request, StatusCode};

use crate::handlers::test_utils::{
    CookieHelper, RequestBuilderExt, ResponseExt, TestState, setup, test_site_config,
    unique_test_nonce,
};

#[tokio::test]
async fn three_parallel_registrations_share_three_connections() {
    setup();
    let Some(pool) = coauth_storage_postgres::test_utils::setup_test_pool_with_max_size(3).await
    else {
        return;
    };
    let state = TestState::from_pool(pool.clone()).await.unwrap();
    let requests = (0..3).map(|index| {
        let handle = format!("parallel-{index}");
        state.request(
            Request::post("/_coauth/account/auth/register").json(serde_json::json!({
                "handle": handle,
                "email": format!("{handle}@example.com"),
                "password": "1amTester!2026LongEnough",
                "password_confirm": "1amTester!2026LongEnough",
            })),
        )
    });
    for response in futures_util::future::join_all(requests).await {
        response.assert_status(StatusCode::OK);
        let outcome: coauth_account_types::RegisterOutcome = response.json();
        assert_eq!(outcome.status, "success");
        assert_eq!(outcome.next_step.as_deref(), Some("verify_email"));
    }
}

#[tokio::test]
async fn registration_steps_enforce_cookie_ownership_and_mask_pending_email() {
    setup();
    let Some(pool) = coauth_storage_postgres::test_utils::setup_test_pool().await else {
        return;
    };
    let mut config = test_site_config();
    config.password_registration_contact_required = true;
    let state = TestState::from_pool_with_site_config(pool.clone(), config)
        .await
        .unwrap();

    let nonce = unique_test_nonce();
    let handle = format!("reg-owner-{nonce}");
    let email = format!("secretalice-{nonce}@example.com");

    let start_res = state
        .request(
            Request::post("/_coauth/account/auth/register").json(serde_json::json!({
                "handle": handle,
                "email": email,
                "phone": null,
                "password": "1amTester!2026LongEnough",
                "password_confirm": "1amTester!2026LongEnough",
                "captcha_token": null,
                "post_auth_action": null
            })),
        )
        .await;
    start_res.assert_status(StatusCode::OK);
    assert!(
        start_res
            .headers()
            .contains_key(crate::server::ARKRET_REQUEST_ID_HEADER)
    );
    let started: coauth_account_types::RegisterOutcome = start_res.json();
    assert_eq!(started.status, "success");
    let reg_id = started.id.expect("registration id");
    assert_eq!(started.next_step.as_deref(), Some("verify_email"));

    let owner_cookies = CookieHelper::new();
    owner_cookies.import_response(&start_res);

    // Unauthenticated callers without the registration cookie get 403 on all step endpoints.
    for (method, path, body) in [
        (
            "GET",
            format!("/_coauth/account/auth/register/{reg_id}"),
            None,
        ),
        (
            "POST",
            format!("/_coauth/account/auth/register/{reg_id}/verify-email"),
            Some(serde_json::json!({"code": "000000"})),
        ),
        (
            "POST",
            format!("/_coauth/account/auth/register/{reg_id}/resend-verification"),
            Some(serde_json::json!({})),
        ),
        (
            "POST",
            format!("/_coauth/account/auth/register/{reg_id}/change-email"),
            Some(serde_json::json!({"email": "attacker@example.com"})),
        ),
        (
            "POST",
            format!("/_coauth/account/auth/register/{reg_id}/verify-phone"),
            Some(serde_json::json!({"code": "000000"})),
        ),
        (
            "POST",
            format!("/_coauth/account/auth/register/{reg_id}/display-name"),
            Some(serde_json::json!({"skip": true})),
        ),
        (
            "POST",
            format!("/_coauth/account/auth/register/{reg_id}/finish"),
            Some(serde_json::json!({})),
        ),
    ] {
        let req = match (method, body) {
            ("GET", _) => Request::get(&path).empty(),
            ("POST", Some(json)) => Request::post(&path).json(json),
            _ => unreachable!(),
        };
        let res = state.request(req).await;
        res.assert_status(StatusCode::FORBIDDEN);
        assert!(!res.body().contains("secretalice"));
    }

    // Owner receives masked pending_email on GET /register/:id.
    let status_res =
        state
            .request(owner_cookies.with_cookies(
                Request::get(format!("/_coauth/account/auth/register/{reg_id}")).empty(),
            ))
            .await;
    status_res.assert_status(StatusCode::OK);
    let status_json: serde_json::Value = status_res.json();
    assert_eq!(status_json["pending_email"], "s***@example.com");
    assert!(!status_res.body().contains("secretalice"));

    // Verify email with a seeded code from the DB, set display name, and finish.
    let reg_ulid: ulid::Ulid = reg_id.parse().unwrap();
    let mut repo = state.repository().await.unwrap();
    let reg = repo
        .user_registration()
        .lookup(reg_ulid)
        .await
        .unwrap()
        .unwrap();
    let email_auth = repo
        .user_email()
        .lookup_authentication(reg.email_authentication_id.unwrap())
        .await
        .unwrap()
        .unwrap();
    let mut rng = state.rng();
    let code = repo
        .user_email()
        .add_authentication_code(
            &mut rng,
            &state.clock,
            jiff::SignedDuration::from_mins(10),
            &email_auth,
            "654321".to_owned(),
        )
        .await
        .unwrap();
    repo.save().await.unwrap();

    let verify_res = state
        .request(
            owner_cookies.with_cookies(
                Request::post(format!(
                    "/_coauth/account/auth/register/{reg_id}/verify-email"
                ))
                .json(serde_json::json!({"code": code.code})),
            ),
        )
        .await;
    verify_res.assert_status(StatusCode::OK);
    let verify_json: serde_json::Value = verify_res.json();
    assert_eq!(verify_json["status"], "success");
    assert_eq!(verify_json["next_step"], "display_name");

    let display_res = state
        .request(
            owner_cookies.with_cookies(
                Request::post(format!(
                    "/_coauth/account/auth/register/{reg_id}/display-name"
                ))
                .json(serde_json::json!({"display_name": "Alice Tester"})),
            ),
        )
        .await;
    display_res.assert_status(StatusCode::OK);
    let display_json: serde_json::Value = display_res.json();
    assert_eq!(display_json["status"], "success");

    let finish_res = state
        .request(
            owner_cookies.with_cookies(
                Request::post(format!("/_coauth/account/auth/register/{reg_id}/finish"))
                    .json(serde_json::json!({})),
            ),
        )
        .await;
    finish_res.assert_status(StatusCode::OK);
    let finish_json: serde_json::Value = finish_res.json();
    assert_eq!(finish_json["status"], "success");

    // Finishing removes the registration ID from the cookie and logs the user in.
    owner_cookies.import_response(&finish_res);
    let after_finish_status =
        state
            .request(owner_cookies.with_cookies(
                Request::get(format!("/_coauth/account/auth/register/{reg_id}")).empty(),
            ))
            .await;
    after_finish_status.assert_status(StatusCode::FORBIDDEN);

    let viewer_res = state
        .request(owner_cookies.with_cookies(Request::get("/_coauth/self/viewer").empty()))
        .await;
    viewer_res.assert_status(StatusCode::OK);
    let viewer: coauth_account_types::ViewerOutcome = viewer_res.json();
    assert!(viewer.viewer.as_user().is_some());

    state.shutdown().await;
}

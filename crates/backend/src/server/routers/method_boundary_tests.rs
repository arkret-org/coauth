use salvo::test::{ResponseExt as _, TestClient};

use super::*;

#[handler]
async fn unused_goal() -> StatusCode {
    StatusCode::NO_CONTENT
}

#[tokio::test]
async fn account_api_has_no_invite_delivery_or_forwarding_routes() {
    let (protocol, account) = account_api_subrouters();
    let service = Service::new(Router::new().push(protocol).push(account));
    for path in [
        "/_coauth/self/account/unregistered",
        "/_coauth/self/account/invites/relay",
        "/_arkret/self/invites/dispatch",
        "/_arkret/peer/invites",
    ] {
        for body in [
            "{}",
            "not-json",
            r#"{"inviter_id":"ak:did_core:web:inviter","invite_delivery":{}}"#,
        ] {
            let response = TestClient::post(format!("https://example.com{path}"))
                .add_header("Content-Type", "application/json", true)
                .add_header("Authorization", "Bearer unused", true)
                .body(body)
                .send(&service)
                .await;
            assert_eq!(response.status_code, Some(StatusCode::NOT_FOUND), "{path}");
            assert!(response.headers().get("location").is_none());
        }
    }
}

#[tokio::test]
async fn allowed_methods_follow_actual_routes_without_a_path_registry() {
    let service = Service::new(finish_arkret_routes(
        Router::with_path("/_arkret").push(
            Router::with_path("new-capability/{id}")
                .delete(unused_goal)
                .get(unused_goal),
        ),
    ));
    let mut response = TestClient::post("https://example.com/_arkret/new-capability/example")
        .send(&service)
        .await;
    assert_eq!(response.status_code, Some(StatusCode::METHOD_NOT_ALLOWED));
    assert_eq!(response.headers()[http::header::ALLOW], "DELETE, GET");
    let problem = response.take_json::<serde_json::Value>().await.unwrap();
    assert_eq!(
        problem["type"],
        "https://arkret.org/problems/invalid_request"
    );
        assert_eq!(problem["reason_code"],"method_not_allowed");
}

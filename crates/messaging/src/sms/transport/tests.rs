use serde_json::json;
use wiremock::matchers::{body_partial_json, header, header_exists, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::*;

fn install_default_crypto_provider_once() {
    use std::sync::Once;
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        // reqwest pulls in rustls; under workspace test runs no other
        // binary has installed a `CryptoProvider` so the default lookup
        // panics. Install aws-lc-rs once per process. Idempotent.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

#[tokio::test]
async fn paloud_internal_transport_signs_request() {
    install_default_crypto_provider_once();
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/api/v1/internal/notifications/sms/send"))
        .and(header("x-paloud-key-id", "coauth-control-dev"))
        .and(header_exists("x-paloud-timestamp"))
        .and(header_exists("x-paloud-nonce"))
        .and(header_exists("x-paloud-signature"))
        .and(body_partial_json(json!({
            "workspace": "demo",
            "recipient": "+8613711112222",
            "body": "123456"
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "status": "accepted",
            "channel": "sms"
        })))
        .expect(1)
        .mount(&mock_server)
        .await;

    let transport = SmsTransport::paloud_internal(
        Url::parse(&mock_server.uri())
            .unwrap()
            .join("/api/v1/internal/notifications/sms/send")
            .unwrap(),
        "coauth-control-dev".to_owned(),
        "super-secret".to_owned(),
        Some("demo".to_owned()),
    );

    transport
        .deliver("+8613711112222", "123456", "123456")
        .await
        .unwrap();
}

#[test]
fn provider_error_display_redacts_body() {
    let error = SmsTransportError::ProviderError {
        status: 400,
        body: "Your verification code is 123456".to_owned(),
    };

    assert_eq!(
        error.to_string(),
        "SMS provider returned non-success status 400"
    );
    assert!(!error.to_string().contains("123456"));
}

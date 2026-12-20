use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Once};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::{
    DESCRIBE_MAX_BYTES, EgressGuard, OutboundAttemptHistory, OutboundRequestPolicy, egress_guard,
    principal_trust_policy, reqwest_client_builder, retry_after_hint, send_with_policy,
    server_trusted_loopback_https_hosts, telemetry_url,
};

#[test]
fn describe_bound_tracks_the_shared_sdk_transport_bound() {
    const { assert!(DESCRIBE_MAX_BYTES > 64 * 1024) };
}

#[test]
fn pq_hybrid_tls_client_config_builds_with_x25519_mlkem768() {
    install_crypto_provider();
    let config =
        arkret_http_client::pq_hybrid_rustls_client_config().expect("PQ-hybrid TLS config builds");
    assert_eq!(config.crypto_provider().kx_groups.len(), 1);
    assert_eq!(
        config.crypto_provider().kx_groups[0].name(),
        rustls::NamedGroup::X25519MLKEM768
    );

    let custom_roots = arkret_http_client::pq_hybrid_rustls_client_config_with_roots(
        rustls::RootCertStore::empty(),
    )
    .expect("PQ-hybrid custom root config builds");
    assert_eq!(custom_roots.crypto_provider().kx_groups.len(), 1);
    assert_eq!(
        custom_roots.crypto_provider().kx_groups[0].name(),
        rustls::NamedGroup::X25519MLKEM768
    );
}

fn addr(raw: &str) -> SocketAddr {
    raw.parse().expect("socket address")
}

fn install_crypto_provider() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

#[tokio::test]
async fn explicit_test_client_allows_only_loopback_plain_http() {
    install_crypto_provider();
    let (url, attempts) = spawn_status_http_server(200).await;
    let client = reqwest_client_builder(true, &[], false).build().unwrap();

    let response = client.get(url).send().await.unwrap();

    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(attempts.load(Ordering::SeqCst), 1);
    let non_loopback = client
        .get("http://example.com/")
        .send()
        .await
        .expect_err("non-loopback HTTP must stay blocked");
    assert!(
        non_loopback.is_connect() || non_loopback.is_builder(),
        "{non_loopback}"
    );
}

#[test]
fn configured_arkret_host_allows_only_exact_loopback_resolution() {
    let guard = egress_guard(false, &["local.host".to_owned()]);
    let loopback = [addr("127.0.0.1:443")];
    assert!(
        guard
            .validate_addresses("LOCAL.HOST.", &loopback, "test")
            .is_ok()
    );

    assert!(
        guard
            .validate_addresses("other.host", &loopback, "test")
            .is_err()
    );
    let private = [addr("192.168.1.10:443")];
    assert!(
        guard
            .validate_addresses("local.host", &private, "test")
            .is_err()
    );
    let mixed = [addr("127.0.0.1:443"), addr("8.8.8.8:443")];
    assert!(
        guard
            .validate_addresses("local.host", &mixed, "test")
            .is_err()
    );
}

#[test]
fn insecure_dev_client_allows_only_configured_named_loopback_hosts() {
    let guard = egress_guard(
        true,
        &["auth.local.host".to_owned(), "local.host".to_owned()],
    );
    let loopback = [addr("127.0.0.1:7080")];

    assert!(guard.validate_host("auth.local.host", "test").is_ok());
    assert!(
        guard
            .validate_addresses("auth.local.host", &loopback, "test")
            .is_ok()
    );
    assert!(guard.validate_host("attacker.local.host", "test").is_err());
    assert!(
        guard
            .validate_addresses("auth.local.host", &[addr("8.8.8.8:7080")], "test")
            .is_err()
    );
}

#[test]
fn server_self_issuer_is_an_exact_loopback_https_trust_anchor() {
    let config = coauth_config::ArkretConfig::default();
    let public_base_url = url::Url::parse("https://auth.local.host/").unwrap();
    let trusted_hosts = server_trusted_loopback_https_hosts(&config, &public_base_url, None);
    let guard = egress_guard(false, &trusted_hosts);
    let loopback = [addr("127.0.0.1:443")];

    assert!(
        guard
            .validate_addresses("auth.local.host", &loopback, "test")
            .is_ok()
    );
    assert!(
        guard
            .validate_addresses("attacker.local.host", &loopback, "test")
            .is_err()
    );
    let private = [addr("192.168.1.10:443")];
    assert!(
        guard
            .validate_addresses("auth.local.host", &private, "test")
            .is_err()
    );
}

#[test]
fn outbound_url_policy_blocks_ip_literals_that_bypass_dns_resolution() {
    for raw in [
        "http://8.8.8.8/jwks",
        "https://169.254.169.254/latest/meta-data/",
        "https://127.0.0.1/jwks",
        "https://[::1]/jwks",
        "https://198.18.0.1/jwks",
        "https://192.0.2.1/jwks",
        "https://[64:ff9b::a9fe:a9fe]/jwks",
        "https://[2002:0a00:0001::]/jwks",
        "https://[2001:0000:7f00:0001:0000:0000:3f57:fefe]/jwks",
    ] {
        let url = url::Url::parse(raw).unwrap();
        assert!(
            EgressGuard::public_https()
                .validate_url(&url, "test")
                .is_err(),
            "{raw} should be rejected before dispatch"
        );
    }
    assert!(
        EgressGuard::public_https()
            .validate_url(&url::Url::parse("https://8.8.8.8/jwks").unwrap(), "test")
            .is_ok()
    );
}

#[test]
fn telemetry_url_drops_credentials_query_and_fragment() {
    let url = url::Url::parse(
        "https://client:password@example.com/token?secret=top-secret&access_token=value#frag",
    )
    .unwrap();
    assert_eq!(telemetry_url(&url).as_str(), "https://example.com/token");
}

#[tokio::test]
async fn send_with_policy_applies_timeout() {
    install_crypto_provider();
    let (url, attempts) = spawn_sleeping_http_server(Duration::from_millis(200)).await;
    let client = reqwest::Client::new();
    let policy = OutboundRequestPolicy::new("test", "timeout")
        .with_timeout(Duration::from_millis(20))
        .with_max_attempts(1);

    let err = send_with_policy(policy, || client.get(url.clone()))
        .await
        .expect_err("request should time out");

    assert!(err.is_timeout(), "expected timeout, got {err}");
    assert_eq!(attempts.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn delegated_transport_history_preserves_ambiguity_before_a_final_refusal() {
    install_crypto_provider();
    for first_status in [400, 503] {
        let (url, attempts) = spawn_http_server(move |attempt| async move {
            let status = if attempt == 1 { first_status } else { 400 };
            format!("HTTP/1.1 {status} test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        })
        .await;
        let client = reqwest::Client::new();
        let policy = OutboundRequestPolicy::new("test", "pairing_attempt_history")
            .with_timeout(Duration::from_secs(1))
            .with_max_attempts(2)
            .with_retry(arkret_retry::RetryPolicy::none());
        let response = send_with_policy(policy, || client.post(url.clone()))
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), 400);
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            if first_status == 400 { 1 } else { 2 }
        );
        assert_eq!(
            response
                .extensions()
                .get::<OutboundAttemptHistory>()
                .unwrap()
                .had_prior_ambiguous_result,
            first_status == 503
        );
    }
    let (url, attempts) = spawn_http_server(move |attempt| async move {
        if attempt == 1 {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        "HTTP/1.1 400 test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned()
    })
    .await;
    let client = reqwest::Client::new();
    let policy = OutboundRequestPolicy::new("test", "pairing_timeout_history")
        .with_timeout(Duration::from_millis(20))
        .with_max_attempts(2)
        .with_retry(arkret_retry::RetryPolicy::none());
    let response = send_with_policy(policy, || client.post(url.clone()))
        .await
        .unwrap();
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    assert_eq!(response.status().as_u16(), 400);
    assert!(
        response
            .extensions()
            .get::<OutboundAttemptHistory>()
            .unwrap()
            .had_prior_ambiguous_result
    );
}

#[tokio::test]
async fn send_with_policy_stops_at_retry_budget() {
    install_crypto_provider();
    let (url, attempts) = spawn_status_http_server(500).await;
    let client = reqwest::Client::new();
    let policy = OutboundRequestPolicy::new("test", "retry_budget")
        .with_timeout(Duration::from_secs(1))
        .with_max_attempts(2)
        .with_retry(arkret_retry::RetryPolicy::none());

    let response = send_with_policy(policy, || client.get(url.clone()))
        .await
        .expect("final HTTP response is returned after retry budget is spent");

    assert_eq!(
        response.status(),
        reqwest::StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn principal_trust_policy_survives_gateway_readiness_window() {
    install_crypto_provider();
    let (url, attempts) = spawn_http_server(|attempt| async move {
        if attempt <= 5 {
            "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned()
        } else {
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned()
        }
    })
    .await;
    let client = reqwest::Client::new();
    let policy = principal_trust_policy("principal_trust_readiness")
        .with_retry(arkret_retry::RetryPolicy::none());

    let response = send_with_policy(policy, || client.get(url.clone()))
        .await
        .expect("the sixth attempt should observe the ready upstream");

    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(attempts.load(Ordering::SeqCst), 6);
}

#[tokio::test]
async fn send_with_policy_honours_retry_after_as_an_unclamped_floor() {
    install_crypto_provider();
    let (url, attempts) = spawn_http_server(|attempt| async move {
        if attempt == 1 {
            "HTTP/1.1 503 retry\r\nRetry-After: 1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_owned()
        } else {
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned()
        }
    })
    .await;
    let client = reqwest::Client::new();
    let policy = OutboundRequestPolicy::new("test", "retry_after")
        .with_timeout(Duration::from_secs(2))
        .with_max_attempts(2)
        .with_retry(arkret_retry::RetryPolicy::none());
    let started = std::time::Instant::now();

    let response = send_with_policy(policy, || client.get(url.clone()))
        .await
        .expect("retry should reach the second response");

    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    assert!(
        started.elapsed() >= Duration::from_millis(900),
        "Retry-After must not be shortened to the local zero-delay schedule"
    );
}

#[tokio::test]
async fn retry_after_parser_preserves_large_hints_and_rejects_invalid_values() {
    install_crypto_provider();
    let (large_url, _) = spawn_http_server(|_| async {
        "HTTP/1.1 503 retry\r\nRetry-After: 86400\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            .to_owned()
    })
    .await;
    let large = reqwest::Client::new().get(large_url).send().await.unwrap();
    assert_eq!(retry_after_hint(&large), Some(Duration::from_hours(24)));

    let (invalid_url, _) = spawn_http_server(|_| async {
            "HTTP/1.1 503 retry\r\nRetry-After: eventually\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned()
        })
        .await;
    let invalid = reqwest::Client::new()
        .get(invalid_url)
        .send()
        .await
        .unwrap();
    assert_eq!(retry_after_hint(&invalid), None);
}

async fn spawn_sleeping_http_server(delay: Duration) -> (String, Arc<AtomicUsize>) {
    spawn_http_server(move |_| {
        let delay = delay;
        async move {
            tokio::time::sleep(delay).await;
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned()
        }
    })
    .await
}

async fn spawn_status_http_server(status: u16) -> (String, Arc<AtomicUsize>) {
    spawn_http_server(move |_| async move {
        format!("HTTP/1.1 {status} test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
    })
    .await
}

async fn spawn_http_server<F, Fut>(response: F) -> (String, Arc<AtomicUsize>)
where
    F: Fn(usize) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = String> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind test http server");
    let addr = listener.local_addr().expect("test server addr");
    let attempts = Arc::new(AtomicUsize::new(0));
    let response = Arc::new(response);
    let attempts_for_task = Arc::clone(&attempts);
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let attempt = attempts_for_task.fetch_add(1, Ordering::SeqCst) + 1;
            let response = Arc::clone(&response);
            tokio::spawn(async move {
                let mut buffer = [0u8; 1024];
                let _ = stream.read(&mut buffer).await;
                let body = response(attempt).await;
                let _ = stream.write_all(body.as_bytes()).await;
            });
        }
    });
    (format!("http://{addr}/"), attempts)
}

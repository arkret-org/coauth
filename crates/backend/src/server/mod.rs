use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, ToSocketAddrs};
#[cfg(unix)]
use std::os::unix::net::UnixListener;
use std::time::Duration;

use anyhow::Context;
use coauth_config::UnixOrTcp;
use coauth_config::http::{BindConfig, Resource, TlsConfig};
use listenfd::ListenFd;
use rustls::ServerConfig;
use salvo::prelude::*;
use salvo::serve_static::StaticDir;

use crate::app_state::{AppState, RequestServices};
use crate::listener::unix_or_tcp::UnixOrTcpListener;

mod middleware;
pub(crate) mod routers;

#[cfg(all(test, feature = "cedar"))]
mod app_state_tests;

pub(crate) use middleware::{
    ARKRET_REQUEST_ID_HEADER, arkret_operation_binding_middleware, arkret_request_id_middleware,
    request_id_from_depot, request_id_from_response,
};
use middleware::{
    DeploymentPrefix, InjectAppState, RequestTimeout, StationTrustGate, favicon_handler,
    public_oidc_browser_cors,
};
pub use middleware::{
    cache_control_middleware, log_response_middleware, override_response_csp,
    override_response_frame_options, security_headers_middleware, sentry_middleware,
    tracing_middleware,
};
use routers::{
    build_account_api_router, build_admin_router, build_human_router, build_oauth_router,
    connection_info_handler,
};

/// Locate the entry point emitted by the Glory/Sapid frontend build.
#[must_use]
pub fn discover_frontend_script(assets_root: &camino::Utf8Path) -> Option<String> {
    assets_root
        .join("assets/bootstrap.js")
        .is_file()
        .then(|| "/assets/bootstrap.js".to_owned())
}

#[must_use]
pub fn build_router(
    state: AppState,
    resources: &[Resource],
    prefix: Option<&str>,
    _name: Option<&str>,
) -> Router {
    let templates = state.templates.clone();
    let max_body_bytes = usize::try_from(state.max_body_bytes).unwrap_or(usize::MAX);
    let request_timeout = (state.request_timeout_seconds > 0)
        .then(|| Duration::from_secs(state.request_timeout_seconds));

    // Build the resource routes before wrapping them in an optional prefix.
    let mut router = Router::new();

    // Build sub-routers for each resource
    use crate::handlers::health;
    use crate::handlers::oauth::{discovery, webfinger};

    for resource in resources {
        router = match resource {
            Resource::Health => router
                .push(Router::with_path("/health").get(health::get))
                .push(Router::with_path("/livez").get(health::livez))
                .push(Router::with_path("/healthz").get(health::get))
                .push(Router::with_path("/readyz").get(health::readyz)),
            Resource::Prometheus => {
                router.push(Router::with_path("/metrics").get(crate::telemetry::prometheus_handler))
            }
            Resource::Discovery => router
                .push(
                    Router::with_path("/.well-known/openid-configuration")
                        .hoop(public_oidc_browser_cors())
                        .get(discovery::get),
                )
                .push(
                    Router::with_path("/.well-known/webfinger")
                        .hoop(public_oidc_browser_cors())
                        .get(webfinger::get),
                ),
            // NOTE: coauth deliberately hosts NO DID documents
            // (`/.well-known/did.json`, `/did.json`, `/users/{id}/did.json`
            // were removed). DID hosting is the Station's job —
            // Coland hosts the WebVH log at the Station origin.
            // coauth-issued artefacts (session
            // grants, handle claims) are verified via the introspection
            // endpoints and the OAuth JWKS, never by resolving a
            // coauth-hosted DID document.
            Resource::Human => build_human_router(router, templates.clone()),
            Resource::RestApi => build_account_api_router(router),
            Resource::Assets { path } => router
                .push(Router::with_path("/favicon.ico").get(favicon_handler))
                .push(
                    Router::with_path("/assets/{**path}")
                        .hoop(cache_control_middleware)
                        .get(
                            StaticDir::new([path.join("assets")])
                                .include_dot_files(false)
                                .auto_list(false),
                        ),
                ),
            Resource::OAuth => build_oauth_router(router),
            Resource::AdminApi => build_admin_router(router),
            Resource::ConnectionInfo => {
                router.push(Router::with_path("/connection-info").get(connection_info_handler))
            }
        }
    }

    // Apply prefix if specified
    let prefix = DeploymentPrefix::new(prefix);
    if !prefix.0.is_empty() {
        let prefixed_router = Router::with_path(format!("{}/", prefix.0));
        router = prefixed_router.push(router);
    }

    // Attach all shared middleware to the final outer router. Salvo runs parent
    // hoops before child hoops, so state insertion must stay ahead of expansion
    // even when a prefix introduces another router level.
    router = router
        .hoop(prefix)
        .hoop(InjectAppState(std::sync::Arc::new(state.clone())))
        .hoop(StationTrustGate(state.clone()))
        .hoop(salvo::http::request::SecureMaxSize::new(max_body_bytes));

    if let Some(duration) = request_timeout {
        router = router.hoop(RequestTimeout { duration });
    }

    router
        .hoop(arkret_request_id_middleware)
        .hoop(RequestServices::new(state))
        .hoop(security_headers_middleware)
        .hoop(log_response_middleware)
        .hoop(tracing_middleware)
        .hoop(sentry_middleware)
}

pub fn build_tls_server_config(config: &TlsConfig) -> Result<ServerConfig, anyhow::Error> {
    build_tls_server_config_for_profile(
        config,
        coauth_config::DeploymentProfileConfig::default(),
        false,
    )
}

/// Build the TLS server configuration, pinning TLS 1.3 + `X25519MLKEM768`
/// for `high_security_organization` and `sovereign_deployment` profiles in
/// non-development mode.
pub fn build_tls_server_config_for_profile(
    config: &TlsConfig,
    profile: coauth_config::DeploymentProfileConfig,
    development_mode: bool,
) -> Result<ServerConfig, anyhow::Error> {
    let (key, chain) = config.load()?;

    let mut config = if profile.requires_pq_hybrid_tls() && !development_mode {
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
        rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .context("failed to configure TLS 1.3 versions")?
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .context("failed to build PQ-hybrid TLS server config")?
    } else {
        // Pin the protocol-version floor to TLS 1.2 (TLS 1.3 preferred and
        // negotiated automatically). rustls 0.23 already refuses TLS 1.0/1.1
        // by default, but stating the policy explicitly makes it reviewable
        // and prevents a silent downgrade if a future rustls release widens
        // its default range.
        rustls::ServerConfig::builder_with_protocol_versions(&[
            &rustls::version::TLS13,
            &rustls::version::TLS12,
        ])
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .context("failed to build TLS server config")?
    };
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    Ok(config)
}

fn bind_description(bind: &BindConfig) -> String {
    match bind {
        BindConfig::Listen { host, port } => match host {
            Some(host) => format!("TCP listener {host}:{port}"),
            None => format!("TCP listener [::]:{port} or 0.0.0.0:{port}"),
        },
        BindConfig::Address { address } => format!("TCP listener {address}"),
        BindConfig::Unix { socket } => format!("UNIX socket {socket}"),
        BindConfig::FileDescriptor {
            fd,
            kind: UnixOrTcp::Tcp,
        } => format!("TCP listener on file descriptor {fd}"),
        BindConfig::FileDescriptor {
            fd,
            kind: UnixOrTcp::Unix,
        } => format!("UNIX listener on file descriptor {fd}"),
    }
}

pub fn build_listeners(
    fd_manager: &mut ListenFd,
    configs: &[BindConfig],
) -> Result<Vec<UnixOrTcpListener>, anyhow::Error> {
    let mut listeners = Vec::with_capacity(configs.len());

    for bind in configs {
        let bind_description = bind_description(bind);
        let listener = match bind {
            BindConfig::Listen { host, port } => {
                let addrs = match host.as_deref() {
                    Some(host) => (host, *port)
                        .to_socket_addrs()
                        .with_context(|| {
                            format!("could not parse listener host for {bind_description}")
                        })?
                        .collect(),

                    None => vec![
                        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), *port),
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), *port),
                    ],
                };

                let listener = TcpListener::bind(&addrs[..])
                    .with_context(|| format!("could not bind {bind_description}"))?;
                listener.set_nonblocking(true)?;
                listener.try_into()?
            }

            BindConfig::Address { address } => {
                let addr: SocketAddr = address
                    .parse()
                    .with_context(|| format!("could not parse listener address {address}"))?;
                let listener = TcpListener::bind(addr)
                    .with_context(|| format!("could not bind {bind_description}"))?;
                listener.set_nonblocking(true)?;
                listener.try_into()?
            }

            #[cfg(unix)]
            BindConfig::Unix { socket } => {
                let listener = UnixListener::bind(socket)
                    .with_context(|| format!("could not bind {bind_description}"))?;
                listener.set_nonblocking(true)?;
                UnixOrTcpListener::Unix {
                    listener: tokio::net::UnixListener::from_std(listener)?,
                    path: Some(socket.clone()),
                }
            }

            #[cfg(not(unix))]
            BindConfig::Unix { .. } => {
                anyhow::bail!("UNIX domain sockets are not supported on this platform");
            }

            BindConfig::FileDescriptor {
                fd,
                kind: UnixOrTcp::Tcp,
            } => {
                let listener = fd_manager
                    .take_tcp_listener(*fd)?
                    .with_context(|| format!("no listener found for {bind_description}"))?;
                listener.set_nonblocking(true)?;
                listener.try_into()?
            }

            #[cfg(unix)]
            BindConfig::FileDescriptor {
                fd,
                kind: UnixOrTcp::Unix,
            } => {
                let listener = fd_manager
                    .take_unix_listener(*fd)?
                    .with_context(|| format!("no listener found for {bind_description}"))?;
                listener.set_nonblocking(true)?;
                listener.try_into()?
            }

            #[cfg(not(unix))]
            BindConfig::FileDescriptor {
                kind: UnixOrTcp::Unix,
                ..
            } => {
                anyhow::bail!(
                    "UNIX domain socket file descriptors are not supported on this platform"
                );
            }
        };

        listeners.push(listener);
    }

    Ok(listeners)
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "openapi")]
    use std::collections::BTreeSet;
    use std::net::TcpListener;

    use coauth_config::http::BindConfig;
    use coauth_data::UrlBuilder;
    use http::StatusCode;
    #[cfg(feature = "openapi")]
    use http::header::CONTENT_TYPE;
    use http::header::{ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_ORIGIN};
    use salvo::prelude::Router;
    use salvo::test::{ResponseExt, TestClient};

    use super::build_listeners;
    use super::routers::{
        absolute_redirect_location, build_account_api_router, build_admin_router,
    };
    #[cfg(feature = "openapi")]
    use super::routers::{account_api_subrouters, collect_arkret_protocol_routes};

    #[test]
    fn bind_error_mentions_requested_address() {
        let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = occupied.local_addr().unwrap().port();
        let mut fd_manager = listenfd::ListenFd::from_env();

        let error = match build_listeners(
            &mut fd_manager,
            &[BindConfig::Address {
                address: format!("127.0.0.1:{port}"),
            }],
        ) {
            Ok(_) => panic!("expected listener bind to fail"),
            Err(error) => error,
        };

        let message = format!("{error:#}");
        assert!(message.contains(&format!("127.0.0.1:{port}")), "{message}");
    }

    #[test]
    fn change_password_discovery_uses_frontend_route() {
        let url_builder = UrlBuilder::new("https://example.com/mas/".parse().unwrap(), None, None);

        let location = absolute_redirect_location(Some(&url_builder), "/password/change");

        assert_eq!(location, "https://example.com/mas/password/change");
    }

    #[cfg(feature = "openapi")]
    #[tokio::test]
    async fn admin_openapi_json_uses_coauth_title() {
        let service = salvo::Service::new(build_admin_router(Router::new()));
        let mut response = TestClient::get("http://127.0.0.1:8698/api-doc/admin/openapi.json")
            .send(&service)
            .await;

        assert_eq!(response.status_code, Some(StatusCode::OK));
        let body = response.take_string().await.unwrap();
        let json: serde_json::Value = serde_json::from_str(&body).unwrap();

        assert_eq!(json["info"]["title"], "coauth Admin API");
        assert_local_schema_refs_resolve(&json);
        assert!(json["paths"]["/_coauth/admin/user-sessions"].is_object());
        assert!(json["paths"]["/_coauth/admin/user-sessions/{id}"].is_object());
        assert!(json["paths"]["/_coauth/admin/user-sessions/{id}/finish"].is_object());
        assert!(json["paths"]["/_coauth/admin/oauth-sessions"].is_object());
        assert!(json["paths"]["/_coauth/admin/oauth-sessions/{id}"].is_object());
        assert!(json["paths"]["/_coauth/admin/oauth-sessions/{id}/finish"].is_object());
        assert!(json["paths"]["/_coauth/admin/personal-sessions"].is_object());
        assert!(json["paths"]["/_coauth/admin/personal-sessions/{id}"].is_object());
        assert!(json["paths"]["/_coauth/admin/personal-sessions/{id}/revoke"].is_object());
        assert!(json["paths"]["/_coauth/admin/accounts"].is_object());
        assert!(json["paths"]["/_coauth/admin/accounts/{id}"].is_object());
        assert!(json["paths"]["/_coauth/admin/accounts/{id}/lock"].is_object());
        assert!(json["paths"]["/_coauth/admin/accounts/{id}/disable"].is_object());
        let did_inventory = &json["paths"]["/_coauth/admin/accounts/{id}/dids"];
        assert!(did_inventory["get"].is_object());
        assert!(did_inventory.get("post").is_none());
        assert!(json["paths"]["/_coauth/admin/accounts/{id}/devices"].is_object());
        assert!(
            json["paths"]["/_coauth/admin/accounts/{id}/devices/{device_id}/revoke"].is_object()
        );
        assert!(json["paths"]["/_coauth/admin/devices"].is_object());
        assert!(json["paths"]["/_coauth/admin/devices/{id}/revoke"].is_object());
        assert!(json["paths"]["/_coauth/admin/claims"].is_object());
        assert!(json["paths"]["/_coauth/admin/claims/status"].is_object());
    }

    #[cfg(feature = "openapi")]
    #[tokio::test]
    async fn account_openapi_json_describes_account_not_admin_routes() {
        let service = salvo::Service::new(build_account_api_router(Router::new()));
        let mut response = TestClient::get("http://127.0.0.1:8698/api-doc/openapi.json")
            .send(&service)
            .await;
        assert_eq!(response.status_code, Some(StatusCode::OK));
        let doc = response.take_json::<serde_json::Value>().await.unwrap();
        assert_eq!(doc["info"]["title"], "coauth REST API");
        assert_local_schema_refs_resolve(&doc);
        let paths = doc["paths"].as_object().unwrap();
        assert!(paths.keys().any(|path| path.starts_with("/_coauth/")));
        assert!(
            paths
                .keys()
                .all(|path| !path.starts_with("/_coauth/admin/"))
        );
    }

    #[cfg(feature = "openapi")]
    #[tokio::test]
    async fn admin_openapi_yaml_is_served_from_admin_path() {
        let service = salvo::Service::new(build_admin_router(Router::new()));

        let mut response = TestClient::get("http://127.0.0.1:8698/_coauth/admin/openapi.yaml")
            .send(&service)
            .await;

        assert_eq!(response.status_code, Some(StatusCode::OK));
        assert_eq!(
            response
                .headers()
                .get(CONTENT_TYPE)
                .and_then(|value| value.to_str().ok()),
            Some("application/yaml; charset=utf-8")
        );

        let body = response.take_string().await.unwrap();
        assert!(body.contains("title: coauth Admin API"), "{body}");
        assert!(body.contains("/_coauth/admin/user-sessions:"), "{body}");

        // The protocol-surface well-known path must NOT be served by the admin
        // router — it is published by the account/protocol router instead.
        let not_found = TestClient::get("http://127.0.0.1:8698/.well-known/arkret/openapi.yaml")
            .send(&service)
            .await;
        assert_eq!(not_found.status_code, Some(StatusCode::NOT_FOUND));
    }

    #[cfg(feature = "openapi")]
    fn assert_local_schema_refs_resolve(doc: &serde_json::Value) {
        fn visit(doc: &serde_json::Value, node: &serde_json::Value) {
            match node {
                serde_json::Value::Object(fields) => {
                    if let Some(reference) = fields.get("$ref").and_then(serde_json::Value::as_str)
                    {
                        let pointer = reference
                            .strip_prefix('#')
                            .expect("runtime OpenAPI uses local references");
                        assert!(
                            doc.pointer(pointer).is_some(),
                            "unresolved OpenAPI reference: {reference}"
                        );
                    }
                    for value in fields.values() {
                        visit(doc, value);
                    }
                }
                serde_json::Value::Array(values) => {
                    for value in values {
                        visit(doc, value);
                    }
                }
                _ => {}
            }
        }
        visit(doc, doc);
    }

    #[cfg(feature = "openapi")]
    fn collect_doc_routes(doc: &serde_json::Value) -> BTreeSet<(String, String)> {
        const HTTP_METHODS: [&str; 8] = [
            "get", "put", "post", "delete", "options", "head", "patch", "trace",
        ];

        let mut routes = BTreeSet::new();
        let paths = doc["paths"]
            .as_object()
            .expect("OpenAPI document must carry a paths object");
        for (path, path_item) in paths {
            let item_obj = path_item
                .as_object()
                .expect("OpenAPI path item must be an object");
            for (method, _) in item_obj {
                if HTTP_METHODS.contains(&method.as_str()) {
                    routes.insert((method.to_ascii_uppercase(), path.clone()));
                }
            }
        }
        routes
    }

    #[cfg(feature = "openapi")]
    #[tokio::test]
    async fn arkret_protocol_openapi_yaml_is_served_from_well_known_path() {
        let service = salvo::Service::new(build_account_api_router(Router::new()));

        let mut response = TestClient::get("http://127.0.0.1:8698/.well-known/arkret/openapi.yaml")
            .send(&service)
            .await;

        assert_eq!(response.status_code, Some(StatusCode::OK));
        assert_eq!(
            response
                .headers()
                .get(CONTENT_TYPE)
                .and_then(|value| value.to_str().ok()),
            Some("application/yaml; charset=utf-8")
        );

        let body = response.take_string().await.unwrap();
        assert!(!body.contains("title: coauth Admin API"), "{body}");
        assert!(!body.contains("/_coauth/admin/"), "{body}");

        let doc: serde_json::Value =
            serde_saphyr::from_str(&body).expect("well-known YAML must decode cleanly");
        assert_eq!(doc["info"]["title"], "Arkret Protocol API");
        assert!(doc.get("security").is_none());

        assert_local_schema_refs_resolve(&doc);

        let (arkret_router, _) = account_api_subrouters();
        let live_routes = collect_arkret_protocol_routes(&arkret_router)
            .expect("live arkret router must yield canonical routes");
        let live_route_set: BTreeSet<_> = live_routes.into_iter().collect();
        let doc_route_set = collect_doc_routes(&doc);

        assert!(
            !doc_route_set.is_empty(),
            "well-known protocol OpenAPI paths must not be empty"
        );
        assert_eq!(
            doc_route_set, live_route_set,
            "OpenAPI paths must be bijectively equal to live arkret_router routes"
        );

        assert!(
            doc_route_set
                .iter()
                .all(|(_, path)| path.starts_with("/_arkret/"))
        );
        assert!(doc["paths"]["/_arkret/gate/account/register"]["post"]["requestBody"].is_object());
        assert!(
            doc["paths"]["/_arkret/gate/account/register"]["post"]["responses"]["200"].is_object()
        );
    }

    #[cfg(not(feature = "openapi"))]
    #[tokio::test]
    async fn default_router_does_not_serve_documentation_or_ui() {
        let service =
            salvo::Service::new(build_admin_router(build_account_api_router(Router::new())));
        for path in [
            "/.well-known/arkret/openapi.yaml",
            "/.well-known/arkret/openapi.json",
            "/api-doc/openapi.json",
            "/api-doc/admin/openapi.json",
            "/_coauth/admin/openapi.yaml",
            "/swagger-ui/",
            "/admin-swagger-ui/",
        ] {
            let response = TestClient::get(format!("http://127.0.0.1:8698{path}"))
                .send(&service)
                .await;
            assert_eq!(response.status_code, Some(StatusCode::NOT_FOUND), "{path}");
        }
    }

    #[tokio::test]
    async fn admin_organization_path_extraction_keeps_bad_request() {
        let service = salvo::Service::new(build_admin_router(Router::new()));
        let mut response =
            TestClient::get("http://127.0.0.1:8698/_coauth/admin/organizations/not-a-did")
                .send(&service)
                .await;
        assert_eq!(response.status_code, Some(StatusCode::BAD_REQUEST));
        let body = response.take_string().await.unwrap();
        assert!(body.contains("invalid organization_id"), "{body}");
    }

    #[tokio::test]
    async fn arkret_unknown_path_and_wrong_method_keep_router_errors() {
        let service = salvo::Service::new(build_account_api_router(Router::new()));

        let mut unknown = TestClient::get("http://127.0.0.1:8698/_arkret/missing")
            .send(&service)
            .await;
        assert_eq!(unknown.status_code, Some(StatusCode::NOT_FOUND));
        let unknown_body = unknown.take_json::<serde_json::Value>().await.unwrap();
        assert_eq!(
            unknown_body["type"],
            "https://arkret.org/problems/not_found"
        );
        assert_eq!(unknown_body["reason_code"], "unrecognized_endpoint");

        let mut wrong_method =
            TestClient::get("http://127.0.0.1:8698/_arkret/gate/account/register")
                .send(&service)
                .await;
        assert_eq!(
            wrong_method.status_code,
            Some(StatusCode::METHOD_NOT_ALLOWED)
        );
        assert_eq!(
            wrong_method
                .headers()
                .get(http::header::ALLOW)
                .and_then(|value| value.to_str().ok()),
            Some("OPTIONS, POST")
        );
        let wrong_method_body = wrong_method.take_json::<serde_json::Value>().await.unwrap();
        assert_eq!(
            wrong_method_body["type"],
            "https://arkret.org/problems/invalid_request"
        );
        assert_eq!(wrong_method_body["reason_code"], "method_not_allowed");
    }

    #[tokio::test]
    async fn session_grants_preflight_allows_dpop_header() {
        let service = salvo::Service::new(build_account_api_router(Router::new()));
        for path in [
            "/_arkret/gate/account/device-pairings",
            "/_arkret/gate/account/erasure-requests",
            "/_arkret/gate/account/erasure-requests/recover",
            "/_arkret/gate/account/erasure-requests/{request_id}",
            "/_arkret/gate/account/register",
            "/_arkret/gate/account/recovery-policy-approvals",
            "/_arkret/gate/account/device-revoke-approvals",
            "/_arkret/gate/account/session-grants",
            "/_arkret/gate/account/session-grants/refresh",
            "/_arkret/gate/account/session-grants/revoke",
        ] {
            let response = TestClient::options(format!("http://127.0.0.1:8698{path}"))
                .add_header("Origin", "http://127.0.0.1:8080", true)
                .add_header("Access-Control-Request-Method", "POST", true)
                .add_header("Access-Control-Request-Headers", "content-type,dpop", true)
                .send(&service)
                .await;

            assert_eq!(response.status_code, Some(StatusCode::NO_CONTENT), "{path}");
            assert_eq!(
                response
                    .headers()
                    .get(ACCESS_CONTROL_ALLOW_ORIGIN)
                    .and_then(|value| value.to_str().ok()),
                Some("*"),
                "{path}"
            );
            let allow_headers = response
                .headers()
                .get(ACCESS_CONTROL_ALLOW_HEADERS)
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default()
                .to_ascii_lowercase();
            assert!(
                allow_headers
                    .split(',')
                    .any(|header| header.trim() == "dpop"),
                "session-grant preflight for {path} must allow the DPoP header; got {allow_headers}",
            );
        }
    }

    #[tokio::test]
    async fn session_grants_post_error_keeps_browser_cors_headers() {
        let service = salvo::Service::new(build_account_api_router(Router::new()));
        let response =
            TestClient::post("http://127.0.0.1:8698/_arkret/gate/account/session-grants")
                .add_header("Origin", "http://127.0.0.1:8080", true)
                .add_header("Content-Type", "application/json", true)
                .add_header("DPoP", "malformed-proof", true)
                .body("{}")
                .send(&service)
                .await;

        assert_eq!(
            response
                .headers()
                .get(ACCESS_CONTROL_ALLOW_ORIGIN)
                .and_then(|value| value.to_str().ok()),
            Some("*"),
            "canonical session-grant issuance POST errors must remain visible to browser callers",
        );
    }
}

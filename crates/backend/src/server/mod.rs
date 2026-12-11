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

use crate::app_state::{AppState, inject_app_state};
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
            // coland's embedded webvh provider serves
            // `did:webvh` documents under its own authority; coauth only
            // mints/registers against it. coauth-issued artefacts (session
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
        .hoop(InjectAppState(state.clone()))
        .hoop(StationTrustGate(state))
        .hoop(salvo::http::request::SecureMaxSize::new(max_body_bytes));

    if let Some(duration) = request_timeout {
        router = router.hoop(RequestTimeout { duration });
    }

    router
        .hoop(arkret_request_id_middleware)
        .hoop(inject_app_state)
        .hoop(security_headers_middleware)
        .hoop(log_response_middleware)
        .hoop(tracing_middleware)
        .hoop(sentry_middleware)
}

pub fn build_tls_server_config(config: &TlsConfig) -> Result<ServerConfig, anyhow::Error> {
    let (key, chain) = config.load()?;

    // Pin the protocol-version floor to TLS 1.2 (TLS 1.3 preferred and
    // negotiated automatically). rustls 0.23 already refuses TLS 1.0/1.1
    // by default, but stating the policy explicitly makes it reviewable
    // and prevents a silent downgrade if a future rustls release widens
    // its default range.
    let mut config = rustls::ServerConfig::builder_with_protocol_versions(&[
        &rustls::version::TLS13,
        &rustls::version::TLS12,
    ])
    .with_no_client_auth()
    .with_single_cert(chain, key)
    .context("failed to build TLS server config")?;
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
    use std::collections::BTreeSet;
    use std::net::TcpListener;

    use coauth_config::http::BindConfig;
    use coauth_data::UrlBuilder;
    use http::StatusCode;
    use http::header::{ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_ORIGIN, CONTENT_TYPE};
    use salvo::prelude::{Router, handler};
    use salvo::test::{ResponseExt, TestClient};

    use super::build_listeners;
    use super::middleware::oidc_preflight_handler;
    use super::routers::{
        absolute_redirect_location, account_api_subrouters, build_account_api_router,
        build_admin_router, collect_arkret_protocol_routes, finish_arkret_routes,
        try_build_arkret_protocol_openapi_doc,
    };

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
        assert!(json["paths"]["/_coauth/admin/accounts/{id}/dids"].is_object());
        assert!(json["paths"]["/_coauth/admin/accounts/{id}/devices"].is_object());
        assert!(
            json["paths"]["/_coauth/admin/accounts/{id}/devices/{device_id}/revoke"].is_object()
        );
        assert!(json["paths"]["/_coauth/admin/devices"].is_object());
        assert!(json["paths"]["/_coauth/admin/devices/{id}/revoke"].is_object());
        assert!(json["paths"]["/_coauth/admin/claims"].is_object());
        assert!(json["paths"]["/_coauth/admin/claims/status"].is_object());
    }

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

    #[handler]
    async fn dummy_protocol_goal() -> StatusCode {
        StatusCode::NO_CONTENT
    }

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

        arkret_wire::validate_closed_openapi_refs(&doc)
            .expect("served protocol OpenAPI document must have closed refs");

        let (arkret_router, _) = account_api_subrouters();
        let live_routes = collect_arkret_protocol_routes(&arkret_router)
            .expect("live arkret router must yield canonical routes");
        let live_route_set: BTreeSet<(String, String)> = live_routes
            .iter()
            .map(|route| (route.method.clone(), route.path.clone()))
            .collect();
        let doc_route_set = collect_doc_routes(&doc);

        assert!(
            !doc_route_set.is_empty(),
            "well-known protocol OpenAPI paths must not be empty"
        );
        assert_eq!(
            doc_route_set, live_route_set,
            "OpenAPI paths must be bijectively equal to live arkret_router routes"
        );

        let mut used_schemes = BTreeSet::new();
        for (method, path) in &doc_route_set {
            assert!(
                path.starts_with("/_arkret/"),
                "protocol OpenAPI path must stay under /_arkret/: {path}"
            );
            assert!(
                !path.starts_with("/_coauth/") && !path.starts_with("/oauth/"),
                "private or OAuth route leaked into protocol OpenAPI: {path}"
            );

            let operation_id = arkret_wire::resolve_canonical_http_operation(method, path)
                .expect("every live route must resolve to a canonical ServiceOperationId");
            let operation = &doc["paths"][path][method.to_ascii_lowercase()];
            assert_eq!(operation["operationId"], operation_id.as_str());

            if let Some(security_list) = operation["security"].as_array() {
                for req in security_list {
                    for scheme in req.as_object().unwrap().keys() {
                        used_schemes.insert(scheme.clone());
                    }
                }
            }

            let responses = operation["responses"].as_object().unwrap();
            for descriptor in operation_id.http_responses() {
                let status_key = descriptor.status.to_string();
                let raw_response = responses.get(&status_key).unwrap_or_else(|| {
                    panic!("missing response status {status_key} for {operation_id}")
                });
                let response_obj = if let Some(ref_str) = raw_response["$ref"].as_str() {
                    let name = ref_str
                        .strip_prefix("#/components/responses/")
                        .unwrap_or_else(|| panic!("unexpected response $ref {ref_str}"));
                    &doc["components"]["responses"][name]
                } else {
                    raw_response
                };
                let has_problem_body = response_obj["content"]
                    .as_object()
                    .is_some_and(|content| content.contains_key("application/problem+json"));
                assert_eq!(
                    has_problem_body, descriptor.problem_body,
                    "problem+json mismatch on {operation_id} status {status_key}"
                );
                let headers = response_obj["headers"].as_object();
                for expected_header in descriptor.headers {
                    assert!(
                        headers.is_some_and(|map| map.contains_key(*expected_header)),
                        "missing header {expected_header} on {operation_id} status {status_key}"
                    );
                }
                for required_header in descriptor.required_headers {
                    let header_obj = headers
                        .and_then(|map| map.get(*required_header))
                        .unwrap_or_else(|| {
                            panic!("missing required header {required_header} on {operation_id}")
                        });
                    let resolved_header = if let Some(ref_str) = header_obj["$ref"].as_str() {
                        let name = ref_str
                            .strip_prefix("#/components/headers/")
                            .unwrap_or_else(|| panic!("unexpected header $ref {ref_str}"));
                        &doc["components"]["headers"][name]
                    } else {
                        header_obj
                    };
                    assert_eq!(
                        resolved_header["required"].as_bool(),
                        Some(true),
                        "missing required header {required_header} on {operation_id} status {status_key}"
                    );
                }
            }

            let carrier = &operation["x-arkret-idempotency-carrier"];
            match operation_id.idempotency_carrier() {
                None => assert!(
                    carrier.is_null(),
                    "unexpected idempotency carrier on {operation_id}"
                ),
                Some(arkret_wire::IdempotencyCarrier::Header(name)) => {
                    assert_eq!(carrier["kind"], "header");
                    assert_eq!(carrier["header_name"], name);
                }
                Some(arkret_wire::IdempotencyCarrier::Body(pointer)) => {
                    assert_eq!(carrier["kind"], "body");
                    assert_eq!(carrier["json_pointer"], pointer);
                }
            }
        }

        let defined_schemes: BTreeSet<String> = doc["components"]["securitySchemes"]
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        assert_eq!(
            defined_schemes, used_schemes,
            "projected OpenAPI must contain no redundant securitySchemes"
        );
    }

    #[test]
    fn protocol_openapi_projection_rejects_unregistered_removed_mismatched_and_private_routes() {
        // 1. Adding an unregistered /_arkret/ route must fail closed.
        let unregistered = finish_arkret_routes(
            Router::with_path("/_arkret")
                .push(Router::with_path("gate/account/register").post(dummy_protocol_goal))
                .push(Router::with_path("gate/account/unregistered").post(dummy_protocol_goal)),
        );
        assert!(
            try_build_arkret_protocol_openapi_doc(&unregistered).is_err(),
            "unregistered /_arkret/ route must be rejected"
        );

        // 2. Deleting all routes (leaving only the catch-all) fails projection, and deleting one
        //    route causes bidirectional set divergence from live.
        let empty = finish_arkret_routes(Router::with_path("/_arkret"));
        assert!(
            try_build_arkret_protocol_openapi_doc(&empty).is_err(),
            "router with no mounted protocol operations must be rejected"
        );
        let (full_arkret_router, coauth_router) = account_api_subrouters();
        let full_doc = try_build_arkret_protocol_openapi_doc(&full_arkret_router).unwrap();
        let full_routes = collect_doc_routes(&full_doc);
        let reduced = finish_arkret_routes(
            Router::with_path("/_arkret")
                .push(Router::with_path("gate/account/register").post(dummy_protocol_goal)),
        );
        let reduced_doc = try_build_arkret_protocol_openapi_doc(&reduced).unwrap();
        assert_ne!(
            collect_doc_routes(&reduced_doc),
            full_routes,
            "removing mounted routes must change projected paths and break bijective equality"
        );

        // 3. Mounting a canonical path with the wrong HTTP method must fail closed.
        let wrong_method = finish_arkret_routes(
            Router::with_path("/_arkret").push(
                Router::with_path("gate/account/register")
                    .options(oidc_preflight_handler)
                    .get(dummy_protocol_goal),
            ),
        );
        assert!(
            try_build_arkret_protocol_openapi_doc(&wrong_method).is_err(),
            "wrong HTTP method on canonical path must be rejected"
        );

        // 4. Mounting a wrong path template / renamed placeholder must fail closed.
        let wrong_placeholder =
            finish_arkret_routes(Router::with_path("/_arkret").push(
                Router::with_path("self/committed-events/{wrong_id}").get(dummy_protocol_goal),
            ));
        assert!(
            try_build_arkret_protocol_openapi_doc(&wrong_placeholder).is_err(),
            "mismatched path parameter template must be rejected"
        );

        // 5. Mixing in private /_coauth/ or /oauth/ routes, unbound goals, or wildcards must fail
        //    closed.
        assert!(
            try_build_arkret_protocol_openapi_doc(&coauth_router).is_err(),
            "coauth_router must be rejected from protocol OpenAPI projection"
        );
        let mixed_private = Router::new()
            .push(
                Router::with_path("/_arkret")
                    .push(Router::with_path("gate/account/register").post(dummy_protocol_goal)),
            )
            .push(Router::with_path("/oauth/token").post(dummy_protocol_goal));
        assert!(
            try_build_arkret_protocol_openapi_doc(&mixed_private).is_err(),
            "non-/_arkret/ route mixed into protocol router must be rejected"
        );
        let unbound_goal = Router::with_path("/_arkret")
            .push(Router::with_path("gate/account/register").goal(dummy_protocol_goal));
        assert!(
            try_build_arkret_protocol_openapi_doc(&unbound_goal).is_err(),
            "unbound goal without method filter must be rejected"
        );
        let illegal_wildcard = Router::with_path("/_arkret")
            .push(Router::with_path("gate/{**wild}").post(dummy_protocol_goal));
        assert!(
            try_build_arkret_protocol_openapi_doc(&illegal_wildcard).is_err(),
            "illegal wildcard route must be rejected"
        );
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
            "https://arkret.org/problems/unrecognized_endpoint"
        );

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
            "https://arkret.org/problems/method_not_allowed"
        );
    }

    #[tokio::test]
    async fn session_grants_preflight_allows_dpop_header() {
        let service = salvo::Service::new(build_account_api_router(Router::new()));
        for path in [
            "/_arkret/gate/account/did-binding-challenges",
            "/_arkret/gate/account/erasure-requests",
            "/_arkret/gate/account/register",
            "/_arkret/gate/account/recovery-policy-approvals",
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

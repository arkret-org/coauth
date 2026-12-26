use std::time::Duration;

use headers::{CacheControl, HeaderMapExt as _, UserAgent};
use http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderName, USER_AGENT};
use http::{HeaderValue, Method, StatusCode, Version};
use opentelemetry_http::HeaderExtractor;
use opentelemetry_semantic_conventions::trace::{
    HTTP_REQUEST_METHOD, HTTP_RESPONSE_STATUS_CODE, HTTP_ROUTE, NETWORK_PROTOCOL_NAME,
    NETWORK_PROTOCOL_VERSION, URL_PATH, URL_QUERY, URL_SCHEME, USER_AGENT_ORIGINAL,
};
use salvo::cors::{Any, Cors};
use salvo::prelude::*;
use tracing::Instrument as _;
use tracing_opentelemetry::OpenTelemetrySpanExt;

use crate::app_state::AppState;
use crate::listener::ConnectionInfo;
use crate::services::station_trust;

pub(crate) const ARKRET_REQUEST_ID_HEADER: &str = "x-arkret-request-id";

/// The listener mount is routing context, never a rewrite of the authenticated URL.
#[derive(Clone)]
pub(super) struct DeploymentPrefix(pub(super) String);

impl DeploymentPrefix {
    pub(super) fn new(prefix: Option<&str>) -> Self {
        let prefix = prefix.unwrap_or_default().trim_matches('/');
        Self(if prefix.is_empty() {
            String::new()
        } else {
            format!("/{prefix}")
        })
    }
}

#[salvo::async_trait]
impl Handler for DeploymentPrefix {
    async fn handle(
        &self,
        req: &mut Request,
        depot: &mut Depot,
        res: &mut Response,
        ctrl: &mut FlowCtrl,
    ) {
        depot.insert("deployment_prefix", self.clone());
        ctrl.call_next(req, depot, res).await;
    }
}

fn deployment_relative_path<'a>(req: &'a Request, depot: &Depot) -> &'a str {
    let path = req.uri().path();
    depot
        .get::<DeploymentPrefix>("deployment_prefix")
        .ok()
        .and_then(|prefix| path.strip_prefix(&prefix.0))
        .filter(|relative| relative.starts_with('/'))
        .unwrap_or(path)
}

fn arkret_request_id(req: &Request) -> String {
    req.headers()
        .get(ARKRET_REQUEST_ID_HEADER)
        .and_then(|value| value.to_str().ok())
        .filter(|value| arkret_identifiers::RequestId::new((*value).to_owned()).is_ok())
        .map_or_else(
            || format!("ak:request:{}", uuid::Uuid::now_v7()),
            ToOwned::to_owned,
        )
}

pub(crate) fn request_id_from_depot(depot: &Depot) -> Option<&str> {
    depot
        .get::<String>("arkret_request_id")
        .ok()
        .map(String::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

pub(crate) fn request_id_from_response(res: &Response) -> Option<&str> {
    res.headers()
        .get(ARKRET_REQUEST_ID_HEADER)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

/// Establish one correlation id before any Arkret handler or error renderer
/// runs. A caller-provided id is preserved; otherwise the server allocates a
/// protocol-shaped UUIDv7 id. Setting the response header before `call_next`
/// lets error renderers copy or log the same id.
#[handler]
pub(crate) async fn arkret_request_id_middleware(
    req: &mut Request,
    depot: &mut Depot,
    res: &mut Response,
    ctrl: &mut FlowCtrl,
) {
    let request_id = arkret_request_id(req);
    let header_value =
        HeaderValue::from_str(&request_id).expect("generated request id is a valid header value");
    depot.insert("arkret_request_id", request_id);
    res.headers_mut()
        .insert(ARKRET_REQUEST_ID_HEADER, header_value.clone());
    ctrl.call_next(req, depot, res).await;
    res.headers_mut()
        .entry(ARKRET_REQUEST_ID_HEADER)
        .or_insert(header_value);
}

// Only live requests occupy this bounded table. A cancelled future drops
// its permit just as a completed response does. Unknown peers share a bucket.
#[derive(Clone, Copy, PartialEq, Eq)]
struct GateSlot(Option<std::net::IpAddr>, arkret_wire::ServiceOperationId);

static ACTIVE_GATE_REQUESTS: std::sync::Mutex<Vec<GateSlot>> = std::sync::Mutex::new(Vec::new());

struct GatePermit(GateSlot);

impl GatePermit {
    fn acquire(slot: GateSlot) -> Option<Self> {
        let mut active = ACTIVE_GATE_REQUESTS.lock().ok()?;
        let source_limit = if slot.0.is_some() { 8 } else { 4 };
        if active.len() >= 128
            || active.iter().filter(|s| s.1 == slot.1).count() >= 32
            || active.iter().filter(|s| s.0 == slot.0).count() >= source_limit
        {
            return None;
        }
        active.push(slot);
        Some(Self(slot))
    }
}

impl Drop for GatePermit {
    fn drop(&mut self) {
        if let Ok(mut active) = ACTIVE_GATE_REQUESTS.lock()
            && let Some(index) = active.iter().position(|s| *s == self.0)
        {
            active.swap_remove(index);
        }
    }
}

#[cfg(test)]
#[test]
fn gate_capacity_releases_on_drop_and_separates_sources() {
    let op = arkret_wire::ServiceOperationId::from_http_request(
        "POST",
        "/_arkret/gate/account/session-grants",
    )
    .unwrap();
    let slot = GateSlot(Some("192.0.2.8".parse().unwrap()), op);
    let mut held: Vec<_> = (0..8).map(|_| GatePermit::acquire(slot).unwrap()).collect();
    assert!(GatePermit::acquire(slot).is_none());
    assert!(GatePermit::acquire(GateSlot(Some("192.0.2.9".parse().unwrap()), op)).is_some());
    held.pop();
    assert!(GatePermit::acquire(slot).is_some());
}

#[handler]
pub(crate) async fn arkret_operation_binding_middleware(
    req: &mut Request,
    depot: &mut Depot,
    res: &mut Response,
    ctrl: &mut FlowCtrl,
) {
    if req.method() == Method::OPTIONS {
        ctrl.call_next(req, depot, res).await;
        return;
    }

    let relative = deployment_relative_path(req, depot);
    if let Some(operation) =
        arkret_wire::ServiceOperationId::from_http_request(req.method().as_str(), relative)
    {
        use arkret_server::http_selector::{self, SelectorError};
        use arkret_wire::ErrorCode;

        use crate::handlers::arkret;
        if let Err(reason) = http_selector::check(
            operation,
            req.headers().keys().map(|name| name.as_str()),
            req.queries().iter_all().any(|(name, _)| name == "presign"),
            false,
        ) {
            let error = match reason {
                SelectorError::Unauthenticated => {
                    arkret::ArkretRouteError::Unauthorized("invalid HTTP subject selector".into())
                }
                SelectorError::SignatureRequired => arkret::ArkretRouteError::CodedDetailed {
                    status: salvo::http::StatusCode::UNAUTHORIZED,
                    code: ErrorCode::UNAUTHENTICATED,
                    message: "HTTP signature required".into(),
                    details: vec![("reason_code", serde_json::json!("http_signature_required"))],
                },
                SelectorError::PresignWithAuthorization => arkret::ArkretRouteError::BadRequest(
                    "presign conflicts with Authorization".into(),
                ),
            };
            res.render(error);
            ctrl.skip_rest();
            return;
        }
        let _permit =
            if relative.starts_with("/_arkret/gate/") || relative.starts_with("/_arkret/open/") {
                let source = req
                    .extensions()
                    .get::<crate::handlers::common::ObservedIp>()
                    .and_then(|ip| ip.0);
                let Some(permit) = GatePermit::acquire(GateSlot(source, operation)) else {
                    res.render(crate::handlers::arkret::ArkretRouteError::rate_limited(
                        "request budget exhausted",
                        1_000,
                    ));
                    ctrl.skip_rest();
                    return;
                };
                Some(permit)
            } else {
                None
            };
        ctrl.call_next(req, depot, res).await;
        return;
    }
    let status = StatusCode::NOT_FOUND;
    let code = arkret_wire::ReasonCode::UNRECOGNIZED_ENDPOINT;
    let message = "no Arkret operation is bound to this method and path";
    let request_id = depot.get::<String>("arkret_request_id").ok().cloned();
    let mut envelope = arkret_wire::Problem::from_code(code, message);
    if let Some(request_id) = request_id {
        envelope = envelope.with_instance(request_id);
    }
    crate::handlers::arkret::render_problem(res, status, envelope);
    ctrl.skip_rest();
}

#[inline]
fn otel_http_method(method: &Method) -> &'static str {
    match method {
        &Method::OPTIONS => "OPTIONS",
        &Method::GET => "GET",
        &Method::POST => "POST",
        &Method::PUT => "PUT",
        &Method::DELETE => "DELETE",
        &Method::HEAD => "HEAD",
        &Method::TRACE => "TRACE",
        &Method::CONNECT => "CONNECT",
        &Method::PATCH => "PATCH",
        _other => "_OTHER",
    }
}

#[inline]
fn otel_net_protocol_version(version: Version) -> &'static str {
    match version {
        Version::HTTP_09 => "0.9",
        Version::HTTP_10 => "1.0",
        Version::HTTP_11 => "1.1",
        Version::HTTP_2 => "2.0",
        Version::HTTP_3 => "3.0",
        _other => "_OTHER",
    }
}

fn otel_url_scheme(req: &Request) -> &'static str {
    // Check if connection info indicates TLS
    req.extensions()
        .get::<ConnectionInfo>()
        .map_or("http", |conn_info| {
            if conn_info.tls().is_some() {
                "https"
            } else {
                "http"
            }
        })
}

// URL credential rejection must not itself copy credentials into telemetry.
fn telemetry_path(path: &str) -> &str {
    if path.starts_with("/_arkret/") {
        "/_arkret"
    } else {
        path
    }
}

/// Middleware for logging responses
#[handler]
pub async fn log_response_middleware(
    req: &mut Request,
    depot: &mut Depot,
    res: &mut Response,
    ctrl: &mut FlowCtrl,
) {
    let user_agent: Option<UserAgent> = req.headers().typed_get();
    let user_agent_str = user_agent.as_ref().map_or("-", |u| u.as_str());
    let method = otel_http_method(req.method());
    let path = telemetry_path(req.uri().path()).to_owned();
    let version = otel_net_protocol_version(req.version());

    ctrl.call_next(req, depot, res).await;

    let status_code = res.status_code.unwrap_or(StatusCode::OK);
    let request_id = request_id_from_depot(depot)
        .or_else(|| request_id_from_response(res))
        .unwrap_or("unavailable");
    match status_code.as_u16() {
        100..=399 => tracing::info!(
            name: "http.server.response",
            request_id = %request_id,
            arkret_request_id = %request_id,
            "\"{method} {path} HTTP/{version}\" {status_code} {user_agent_str:?}",
        ),
        400..=499 => tracing::warn!(
            name: "http.server.response",
            request_id = %request_id,
            arkret_request_id = %request_id,
            "\"{method} {path} HTTP/{version}\" {status_code} {user_agent_str:?}",
        ),
        500..=599 => tracing::error!(
            name: "http.server.response",
            request_id = %request_id,
            arkret_request_id = %request_id,
            "\"{method} {path} HTTP/{version}\" {status_code} {user_agent_str:?}",
        ),
        _ => { /* This shouldn't happen */ }
    }
}

/// Middleware for OpenTelemetry tracing
#[handler]
pub async fn tracing_middleware(
    req: &mut Request,
    depot: &mut Depot,
    res: &mut Response,
    ctrl: &mut FlowCtrl,
) {
    let method = otel_http_method(req.method());
    let path = telemetry_path(req.uri().path()).to_owned();
    let version = otel_net_protocol_version(req.version());
    let scheme = otel_url_scheme(req);

    let user_agent = req
        .headers()
        .get(USER_AGENT)
        .and_then(|ua| ua.to_str().ok())
        .map(String::from);

    // Query inputs can contain credentials; never record raw query strings.
    let query: Option<String> = None;
    let request_id = request_id_from_depot(depot)
        .or_else(|| request_id_from_response(res))
        .map(ToOwned::to_owned);

    let span = tracing::info_span!(
        "http.server.request",
        "otel.kind" = "server",
        "otel.name" = format!("{method} {path}"),
        "otel.status_code" = tracing::field::Empty,
        "arkret_request_id" = tracing::field::Empty,
        "request_id" = tracing::field::Empty,
        { NETWORK_PROTOCOL_NAME } = "http",
        { NETWORK_PROTOCOL_VERSION } = version,
        { HTTP_REQUEST_METHOD } = method,
        { HTTP_ROUTE } = %path,
        { HTTP_RESPONSE_STATUS_CODE } = tracing::field::Empty,
        { URL_PATH } = %path,
        { URL_QUERY } = tracing::field::Empty,
        { URL_SCHEME } = scheme,
        { USER_AGENT_ORIGINAL } = tracing::field::Empty,
    );

    if let Some(ref request_id) = request_id {
        span.record("arkret_request_id", request_id.as_str());
        span.record("request_id", request_id.as_str());
    }

    if let Some(ref q) = query {
        span.record(URL_QUERY, q.as_str());
    }

    if let Some(ref ua) = user_agent {
        span.record(USER_AGENT_ORIGINAL, ua.as_str());
    }

    // Extract the parent span context from the request headers
    if !span.is_disabled() {
        let parent_context = opentelemetry::global::get_text_map_propagator(|propagator| {
            let extractor = HeaderExtractor(req.headers());
            let context = opentelemetry::Context::new();
            propagator.extract_with_context(&context, &extractor)
        });

        if let Err(err) = span.set_parent(parent_context) {
            tracing::error!(
                error = &err as &dyn std::error::Error,
                "Failed to set parent context on span"
            );
        }
    }

    ctrl.call_next(req, depot, res)
        .instrument(span.clone())
        .await;

    let status_code = res.status_code.unwrap_or(StatusCode::OK);
    span.record(HTTP_RESPONSE_STATUS_CODE, status_code.as_u16());
    span.record("otel.status_code", "OK");
}

/// Middleware for Sentry integration
#[handler]
pub async fn sentry_middleware(
    req: &mut Request,
    depot: &mut Depot,
    res: &mut Response,
    ctrl: &mut FlowCtrl,
) {
    let path = telemetry_path(req.uri().path()).to_owned();
    let method = otel_http_method(req.method());
    let request_id = request_id_from_depot(depot)
        .or_else(|| request_id_from_response(res))
        .map(ToOwned::to_owned);

    sentry::configure_scope(|scope| {
        scope.set_transaction(Some(&format!("{method} {path}")));
        if let Some(ref request_id) = request_id {
            scope.set_tag("arkret_request_id", request_id);
            scope.set_tag("request_id", request_id);
        }
    });

    ctrl.call_next(req, depot, res).await;
}

/// Cache control middleware for static files
#[handler]
pub async fn cache_control_middleware(
    req: &mut Request,
    depot: &mut Depot,
    res: &mut Response,
    ctrl: &mut FlowCtrl,
) {
    ctrl.call_next(req, depot, res).await;

    let status_code = res.status_code.unwrap_or(StatusCode::OK);
    let cache_control = if status_code == StatusCode::NOT_FOUND {
        // Cache 404s for 5 minutes
        CacheControl::new()
            .with_public()
            .with_max_age(Duration::from_mins(5))
    } else {
        // Frontend filenames are stable. Revalidate the complete JS/WASM/CSS
        // bundle instead of combining modules from different deployments.
        CacheControl::new().with_no_cache()
    };
    res.headers_mut().typed_insert(cache_control);
}

#[cfg(test)]
mod frontend_cache_tests {
    use salvo::prelude::*;
    use salvo::test::TestClient;

    #[handler]
    async fn asset(res: &mut Response) {
        res.render(Text::Plain("frontend asset"));
    }

    #[tokio::test]
    async fn stable_frontend_modules_revalidate_after_deployment() {
        let service = Service::new(
            Router::with_path("/assets/{**path}")
                .hoop(super::cache_control_middleware)
                .get(asset),
        );
        for path in ["bootstrap.js", "pkg/coauth_frontend_bg.wasm", "main.css"] {
            let response = TestClient::get(format!("http://localhost/assets/{path}"))
                .send(&service)
                .await;
            assert_eq!(response.status_code, Some(StatusCode::OK));
            let policy = response
                .headers()
                .get("cache-control")
                .unwrap()
                .to_str()
                .unwrap();
            assert!(policy.contains("no-cache"), "{path}: {policy}");
            assert!(!policy.contains("immutable"), "{path}: {policy}");
        }
    }
}

/// Cap the time a single request handler may run.
///
/// Materialised as a per-request middleware so it composes with cookies,
/// CORS, and auth, and so operators can disable it via
/// `http.request_timeout_seconds = 0`.
#[derive(Clone, Copy)]
pub(super) struct RequestTimeout {
    pub(super) duration: Duration,
}

#[salvo::async_trait]
impl Handler for RequestTimeout {
    async fn handle(
        &self,
        req: &mut Request,
        depot: &mut Depot,
        res: &mut Response,
        ctrl: &mut FlowCtrl,
    ) {
        let next = ctrl.call_next(req, depot, res);
        if tokio::time::timeout(self.duration, next).await.is_err() {
            *res = Response::new();
            res.status_code(StatusCode::SERVICE_UNAVAILABLE);
            res.render(Text::Plain("request timed out"));
            ctrl.skip_rest();
        }
    }
}

/// Override the deployment-wide `Content-Security-Policy` for the
/// current response. Call this from a handler **before** the security
/// middleware runs its post-flight pass; the middleware uses
/// `entry().or_insert()`, so any value placed on the response wins
/// over the configured default.
///
/// Returns an error only if `value` is not a syntactically valid HTTP
/// header value (control bytes / non-ASCII).
pub fn override_response_csp(
    res: &mut Response,
    value: &str,
) -> Result<(), http::header::InvalidHeaderValue> {
    let header_value = HeaderValue::from_str(value)?;
    res.headers_mut()
        .insert("content-security-policy", header_value);
    Ok(())
}

/// Override the deployment-wide `X-Frame-Options` for the current
/// response. Pre-emptively sets the header so the security middleware's
/// `entry().or_insert()` no-ops. Useful for embed-friendly routes that
/// must allow `SAMEORIGIN` framing.
///
/// Returns an error only if `value` is not a syntactically valid HTTP
/// header value.
pub fn override_response_frame_options(
    res: &mut Response,
    value: &str,
) -> Result<(), http::header::InvalidHeaderValue> {
    let header_value = HeaderValue::from_str(value)?;
    res.headers_mut().insert("x-frame-options", header_value);
    Ok(())
}

/// Apply baseline browser security headers to every response.
///
/// `Strict-Transport-Security` is emitted only when `http.hsts` is set:
/// HSTS has long-lived caching semantics and can lock operators out of an
/// HTTP-only host if sent by mistake.
///
/// `Content-Security-Policy` is emitted only on HTML responses and only
/// when `http.csp_html` is configured (the default is a conservative
/// `'self'`-only policy). Non-HTML responses (JSON APIs, assets) are
/// left untouched so a JSON error envelope cannot accidentally fall
/// under a script-src directive.
///
/// **Per-route overrides** — handlers that need a different policy can
/// pre-set the header on the response before the middleware runs its
/// post-flight pass. The middleware uses `entry().or_insert()`, so any
/// header already on the response is preserved as-is. Use the
/// [`override_response_csp`] / [`override_response_frame_options`]
/// helpers to do this safely.
#[handler]
pub async fn security_headers_middleware(
    req: &mut Request,
    depot: &mut Depot,
    res: &mut Response,
    ctrl: &mut FlowCtrl,
) {
    let (hsts_header, csp_html_header) =
        depot
            .get::<AppState>("app_state")
            .ok()
            .map_or((None, None), |state| {
                (
                    state
                        .hsts_header
                        .as_deref()
                        .and_then(|value| HeaderValue::from_str(value).ok()),
                    state
                        .csp_html_header
                        .as_deref()
                        .and_then(|value| HeaderValue::from_str(value).ok()),
                )
            });

    ctrl.call_next(req, depot, res).await;

    let response_is_html = res
        .headers()
        .get(http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .trim_start()
                .to_ascii_lowercase()
                .starts_with("text/html")
        });

    let headers = res.headers_mut();
    headers
        .entry("x-content-type-options")
        .or_insert(HeaderValue::from_static("nosniff"));
    headers
        .entry("x-frame-options")
        .or_insert(HeaderValue::from_static("DENY"));
    headers
        .entry("referrer-policy")
        .or_insert(HeaderValue::from_static("strict-origin-when-cross-origin"));
    headers
        .entry("cross-origin-opener-policy")
        .or_insert(HeaderValue::from_static("same-origin"));
    if let Some(value) = hsts_header {
        headers.entry("strict-transport-security").or_insert(value);
    }
    if response_is_html && let Some(value) = csp_html_header {
        headers.entry("content-security-policy").or_insert(value);
    }
}

/// A Salvo handler that injects [`AppState`] into the depot for every request.
#[derive(Clone)]
pub(super) struct InjectAppState(pub(super) AppState);

#[salvo::async_trait]
impl Handler for InjectAppState {
    async fn handle(
        &self,
        req: &mut Request,
        depot: &mut Depot,
        res: &mut Response,
        ctrl: &mut FlowCtrl,
    ) {
        let source = crate::handlers::common::infer_client_ip(req, &self.0.trusted_proxies);
        req.extensions_mut()
            .insert(crate::handlers::common::ObservedIp(source));
        let names: Vec<_> = req
            .headers()
            .keys()
            .filter(|name| {
                matches!(name.as_str(), "forwarded" | "x-real-ip")
                    || name.as_str().starts_with("x-forwarded-")
            })
            .cloned()
            .collect();
        for name in names {
            req.headers_mut().remove(name);
        }
        depot.insert("app_state", self.0.clone());
        ctrl.call_next(req, depot, res).await;
    }
}

/// Keep Coauth's business surface closed until its owning Station has been
/// verified, while still exposing the two public documents a fresh Station
/// needs in order to finish provisioning.
#[derive(Clone)]
pub(super) struct StationTrustGate(pub(super) AppState);

fn is_station_trust_bootstrap_path(path: &str) -> bool {
    [
        "/.well-known/openid-configuration",
        "/oauth/keys.json",
        "/health",
        "/healthz",
        "/livez",
        "/readyz",
    ]
    .contains(&path)
}

#[salvo::async_trait]
impl Handler for StationTrustGate {
    async fn handle(
        &self,
        req: &mut Request,
        depot: &mut Depot,
        res: &mut Response,
        ctrl: &mut FlowCtrl,
    ) {
        if station_trust::is_ready(&self.0.arkret_config)
            || is_station_trust_bootstrap_path(deployment_relative_path(req, depot))
        {
            ctrl.call_next(req, depot, res).await;
            return;
        }

        res.status_code(StatusCode::SERVICE_UNAVAILABLE);
        res.headers_mut()
            .insert("retry-after", HeaderValue::from_static("5"));
        res.render(Json(serde_json::json!({
            "ok": false,
            "errcode": "station_trust_unavailable",
            "error": "owning Station trust is not ready",
            "retry_after_seconds": 5,
        })));
        ctrl.skip_rest();
    }
}

#[cfg(test)]
mod station_trust_gate_tests {
    use super::is_station_trust_bootstrap_path;

    #[test]
    fn permits_only_cold_start_and_health_paths() {
        assert!(is_station_trust_bootstrap_path(
            "/.well-known/openid-configuration"
        ));
        assert!(is_station_trust_bootstrap_path("/oauth/keys.json"));
        assert!(!is_station_trust_bootstrap_path("/prefix/readyz"));
        assert!(!is_station_trust_bootstrap_path("/oauth/token"));
        assert!(!is_station_trust_bootstrap_path("/_arkret/gate/account"));
    }
}

#[cfg(feature = "openapi")]
#[derive(Clone)]
pub(super) struct OpenApiYaml {
    yaml: String,
}

#[cfg(feature = "openapi")]
impl OpenApiYaml {
    pub(super) fn from_doc<T: serde::Serialize>(doc: &T) -> Self {
        Self {
            yaml: serde_saphyr::to_string(doc).expect("OpenAPI document should serialize"),
        }
    }
}

#[cfg(feature = "openapi")]
#[salvo::async_trait]
impl Handler for OpenApiYaml {
    async fn handle(
        &self,
        _req: &mut Request,
        _depot: &mut Depot,
        res: &mut Response,
        _ctrl: &mut FlowCtrl,
    ) {
        res.headers_mut().insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/yaml; charset=utf-8"),
        );
        res.render(Text::Plain(self.yaml.clone()));
    }
}

pub(super) fn public_oidc_browser_cors() -> impl Handler {
    Cors::new()
        .allow_origin(Any)
        .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
        .allow_headers([
            ACCEPT,
            AUTHORIZATION,
            CONTENT_TYPE,
            HeaderName::from_static("dpop"),
            HeaderName::from_static("idempotency-key"),
        ])
        .into_handler()
}

#[handler]
pub(super) async fn oidc_preflight_handler() -> StatusCode {
    StatusCode::NO_CONTENT
}

const INLINE_FAVICON_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="14" fill="#1f7a4f"/><text x="32" y="41" text-anchor="middle" font-size="34" font-family="Arial,sans-serif" font-weight="700" fill="white">C</text></svg>"##;

#[handler]
pub(super) async fn favicon_handler(res: &mut Response) {
    res.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("image/svg+xml; charset=utf-8"),
    );
    res.render(Text::Plain(INLINE_FAVICON_SVG));
}

#[cfg(test)]
mod tests {
    use salvo::test::TestClient;

    use super::*;

    #[handler]
    async fn echo_authenticated_uri(req: &Request) -> String {
        req.uri().to_string()
    }

    #[tokio::test]
    async fn account_selector_rejects_retired_or_mixed_headers_before_dispatch() {
        use salvo::test::ResponseExt as _;
        let service = Service::new(
            Router::with_path("/_arkret/gate/account/logout")
                .hoop(DeploymentPrefix(String::new()))
                .hoop(arkret_operation_binding_middleware)
                .post(echo_authenticated_uri),
        );
        for name in [
            "Arkret-Realm-Actor-Control",
            "X-Arkret-Unknown",
            "Source-Service-ID",
            "Arkret-Managed-Device",
        ] {
            let mut response = TestClient::post("https://example.com/_arkret/gate/account/logout")
                .add_header("authorization", "DPoP test", true)
                .add_header("dpop", "proof", true)
                .add_header(name, "extra", true)
                .send(&service)
                .await;
            assert_eq!(response.status_code, Some(StatusCode::UNAUTHORIZED));
            let problem: serde_json::Value = response.take_json().await.unwrap();
            assert_eq!(
                problem["type"],
                "https://arkret.org/problems/unauthenticated"
            );
            assert!(problem.get("reason_code").is_none());
        }
    }

    #[tokio::test]
    async fn deployment_prefix_is_exact_and_preserves_the_authenticated_uri() {
        use salvo::test::ResponseExt as _;

        for prefix in ["", "/auth", "/tenant/auth"] {
            let service = Service::new(
                Router::with_path(format!("{prefix}/_arkret/gate/account/logout"))
                    .hoop(DeploymentPrefix(prefix.to_owned()))
                    .hoop(arkret_operation_binding_middleware)
                    .post(echo_authenticated_uri),
            );
            let uri = format!("https://example.com{prefix}/_arkret/gate/account/logout?next=%2F");
            let mut response = TestClient::post(&uri)
                .add_header("authorization", "DPoP test", true)
                .add_header("dpop", "proof", true)
                .send(&service)
                .await;
            assert_eq!(response.status_code, Some(StatusCode::OK));
            assert!(!response.headers().contains_key("arkret-operation"));
            assert_eq!(response.take_string().await.unwrap(), uri);
        }

        for path in [
            "/authentication/_arkret/gate/account/logout",
            "/auth/auth/_arkret/gate/account/logout",
        ] {
            let service = Service::new(
                Router::with_path(path)
                    .hoop(DeploymentPrefix("/auth".to_owned()))
                    .hoop(arkret_operation_binding_middleware)
                    .post(echo_authenticated_uri),
            );
            let response = TestClient::post(format!("https://example.com{path}"))
                .send(&service)
                .await;
            assert_eq!(response.status_code, Some(StatusCode::NOT_FOUND));
        }
    }
}

use coauth_data::UrlBuilder;
use coauth_templates::Templates;
use salvo::prelude::*;

#[cfg(feature = "openapi")]
use super::middleware::OpenApiYaml;
use super::middleware::{oidc_preflight_handler, public_oidc_browser_cors};
use crate::handlers::arkret;
use crate::listener::ConnectionInfo;

pub(crate) fn build_human_router(router: Router, _templates: Templates) -> Router {
    use crate::handlers::oauth::authorization;
    use crate::handlers::{email_webhooks, spa, upstream_oauth};

    router
        .push(Router::with_path("/webhooks/email/{provider}").post(email_webhooks::post))
        // ── OAuth protocol endpoints (server-side redirects) ──
        .push(
            Router::with_path("/authorize")
                .get(authorization::authorize)
                .post(authorization::authorize),
        )
        // ── Upstream OAuth (server-side redirect & callback) ──
        .push(
            Router::with_path("/upstream/authorize/{provider_id}")
                .get(upstream_oauth::authorize::get),
        )
        .push(
            Router::with_path("/upstream/callback/{provider_id}")
                .get(upstream_oauth::callback::handler)
                .post(upstream_oauth::callback::handler),
        )
        .push(Router::with_path("/upstream/link/{link_id}").get(spa::get))
        .push(
            Router::with_path("/upstream/backchannel-logout/{provider_id}")
                .post(upstream_oauth::backchannel_logout::post),
        )
        // ── Well-known redirect ──
        .push(
            Router::with_path("/.well-known/change-password").get(change_password_redirect_handler),
        )
        // ── SPA shell ──
        // Root & auth pages
        .push(Router::with_path("/").get(spa::get))
        .push(Router::with_path("/login").get(spa::get))
        .push(Router::with_path("/register").get(spa::get))
        .push(Router::with_path("/register/{**rest}").get(spa::get))
        .push(Router::with_path("/recover").get(spa::get))
        .push(Router::with_path("/recover/{**rest}").get(spa::get))
        .push(Router::with_path("/oauth/approval/{**rest}").get(spa::get))
        .push(Router::with_path("/link").get(spa::get))
        .push(Router::with_path("/device/{**rest}").get(spa::get))
        // Account pages (root-level frontend routes)
        .push(Router::with_path("/settings").get(spa::get))
        .push(Router::with_path("/sessions").get(spa::get))
        .push(Router::with_path("/sessions/{**rest}").get(spa::get))
        .push(Router::with_path("/security").get(spa::get))
        .push(Router::with_path("/notifications").get(spa::get))
        .push(Router::with_path("/identities").get(spa::get))
        .push(Router::with_path("/contacts").get(spa::get))
        .push(Router::with_path("/workflows").get(spa::get))
        .push(Router::with_path("/plan").get(spa::get))
        // Standalone pages
        .push(Router::with_path("/password/{**rest}").get(spa::get))
        .push(Router::with_path("/emails/{**rest}").get(spa::get))
        .push(Router::with_path("/clients/{**rest}").get(spa::get))
        .push(Router::with_path("/devices/{**rest}").get(spa::get))
}

pub(crate) fn build_oauth_router(router: Router) -> Router {
    use crate::handlers::oauth::{
        device, introspection, keys, registration, revoke, token, userinfo,
    };

    let cors = || public_oidc_browser_cors();

    router
        .push(
            Router::with_path("/oauth/keys.json")
                .hoop(cors())
                .get(keys::get),
        )
        .push(
            Router::with_path("/oauth/userinfo")
                .hoop(cors())
                .options(oidc_preflight_handler)
                .get(userinfo::get)
                .post(userinfo::get),
        )
        .push(
            Router::with_path("/oauth/introspect")
                .hoop(cors())
                .options(oidc_preflight_handler)
                .post(introspection::post),
        )
        .push(
            Router::with_path("/oauth/revoke")
                .hoop(cors())
                .options(oidc_preflight_handler)
                .post(revoke::post),
        )
        .push(
            Router::with_path("/oauth/token")
                .hoop(cors())
                .options(oidc_preflight_handler)
                .post(token::post),
        )
        .push(
            Router::with_path("/oauth/registration")
                .hoop(cors())
                .options(oidc_preflight_handler)
                .post(registration::post),
        )
        .push(
            Router::with_path("/oauth/device")
                .hoop(cors())
                .options(oidc_preflight_handler)
                .post(device::authorize::post),
        )
}
/// Mount the account/protocol API routes without the generated OpenAPI
/// documents. `build_account_api_router` layers the documents on top; the
/// in-process test harness mounts the same routes through this entry point so
/// the route table can never drift from production.
#[cfg(test)]
pub(crate) fn build_account_api_routes(router: Router) -> Router {
    let (arkret_router, coauth_router) = account_api_subrouters();
    router.push(arkret_router).push(coauth_router)
}

pub(super) fn build_account_api_router(router: Router) -> Router {
    let (arkret_router, coauth_router) = account_api_subrouters();
    #[cfg(feature = "openapi")]
    let router = {
        let account_docs = crate::handlers::account::openapi::build_openapi_router(&coauth_router);
        // Describe only the live protocol subrouter, never account or admin routes.
        let protocol_doc =
            salvo::oapi::OpenApi::new("Arkret Protocol API", env!("CARGO_PKG_VERSION"))
                .merge_router(&arkret_router);
        router.push(account_docs).push(
            Router::with_path("/.well-known/arkret/openapi.yaml")
                .get(OpenApiYaml::from_doc(&protocol_doc)),
        )
    };
    router.push(arkret_router).push(coauth_router)
}

pub(super) fn account_api_subrouters() -> (Router, Router) {
    use crate::handlers::account::{
        approval, auth, avatar, bootstrap_admin_status, emails, journey, linked_accounts,
        notification_prefs, oauth_clients, password, recovery, register, sessions, site_config,
        upstream_oauth, users, viewer,
    };
    use crate::handlers::arkret;

    let arkret_router = Router::with_path("/_arkret")
        .hoop(public_oidc_browser_cors())
        // Account Authority is a Station capability. This deployment-private
        // process does not publish a role-local Describe or service-resolution
        // endpoint; the owning Station advertises the Account Authority URL.
        .push(Router::with_path("root/identity/resolve").post(arkret::identity_resolve))
        .push(Router::with_path("root/identity/documents/resolve").get(arkret::identity_document))
        // Protocol surface for DPoP-bound session-grant rotation. The grant is
        // the (minutes-to-hours) refresh credential; an authorized device
        // proves possession of the key bound into the grant's `cnf.jkt` and
        // rotates onto a fresh grant without re-running OIDC — this is what
        // lets a device session live for days while access bearers stay short.
        // It is a spec operation (service-http-binding session-grants surface),
        // so it is exposed under `/_arkret` (not the product-private `/_coauth`)
        // and clients reach it as a protocol path.
        .push(
            Router::with_path("gate/account/authentication-handoffs")
                .options(oidc_preflight_handler)
                .post(arkret::create_account_handoff),
        )
        .push(
            Router::with_path("gate/account/device-pairings")
                .options(oidc_preflight_handler)
                .post(arkret::create_device_pairing),
        )
        .push(
            Router::with_path("gate/account/device-pairings/propose")
                .options(oidc_preflight_handler)
                .post(arkret::propose_device_pairing),
        )
        .push(
            Router::with_path("gate/account/device-pairings/confirm")
                .options(oidc_preflight_handler)
                .post(arkret::confirm_device_pairing),
        )
        .push(
            Router::with_path("gate/account/device-pairings/approve")
                .options(oidc_preflight_handler)
                .post(arkret::pair_device),
        )
        .push(
            Router::with_path("gate/account/device-pairings/claim-code")
                .options(oidc_preflight_handler)
                .post(arkret::claim_device_pairing_code),
        )
        .push(
            Router::with_path("gate/account/onboarding")
                .options(oidc_preflight_handler)
                .get(arkret::account_onboarding_state),
        )
        .push(
            Router::with_path("gate/account/identity-creations/abandon")
                .options(oidc_preflight_handler)
                .post(arkret::abandon_identity_creation),
        )
        .push(
            Router::with_path("gate/account/register")
                .options(oidc_preflight_handler)
                .post(arkret::account_register_endpoint),
        )
        .push(
            Router::with_path("gate/account/logout")
                .options(oidc_preflight_handler)
                .post(arkret::logout_account),
        )
        .push(
            Router::with_path("gate/account/session-grants/refresh")
                .options(oidc_preflight_handler)
                .post(arkret::refresh_session_grant),
        )
        .push(
            Router::with_path("gate/account/recovery-policy-approvals")
                .options(oidc_preflight_handler)
                .post(arkret::issue_recovery_policy_approval),
        )
        .push(
            Router::with_path("gate/account/security-rotation-approvals")
                .options(oidc_preflight_handler)
                .post(arkret::issue_security_rotation_approval),
        )
        .push(
            Router::with_path("gate/account/session-grants/revoke")
                .options(oidc_preflight_handler)
                .post(arkret::revoke_session_grant_endpoint),
        )
        // Canonical Account Authority session-grant issuance. Human issuance
        // consumes a holder-bound AccountHandoff plus accepted-device PoP;
        // Agent issuance uses its separate scoped proof variant. OIDC codes
        // are consumed only while creating the AccountHandoff.
        .push(
            Router::with_path("gate/account/session-grants")
                .options(oidc_preflight_handler)
                .post(arkret::issue_session_grant_endpoint),
        )
        .push(
            Router::with_path("gate/account/recovery-completion-grants/issue")
                .options(oidc_preflight_handler)
                .post(arkret::issue_recovery_completion_grant_endpoint),
        )
        // Self-service account erasure entry point
        // (`ak.gate.account.erasure_request.command.create.v1`, account-lifecycle.md
        // §8.1). Accepted directly by the Account Authority on the gate
        // surface: high-risk fresh-authentication gate, durable intent
        // record, and the existing `erasure_pending` issuance flow all live
        // inside this service.
        .push(
            Router::with_path("gate/account/erasure-requests")
                .options(oidc_preflight_handler)
                .post(arkret::request_account_erasure),
        )
        .push(
            Router::with_path("peer/account-status/resolve").post(arkret::resolve_account_status),
        );
    let arkret_router = finish_arkret_routes(arkret_router);

    let coauth_router = Router::with_path("/_coauth")
        .hoop(public_oidc_browser_cors())
        // Product-private surface only. Protocol-standard Arkret endpoints
        // are served solely under `/_arkret` above — clients speaking the
        // protocol must use `/_arkret`, never a `/_coauth` path.
        .push(
            // Same-Station TCB adapters are product-private implementation
            // APIs. They deliberately do not pass through the Arkret
            // operation-selector middleware and are absent from protocol
            // OpenAPI/Describe.
            Router::with_path("internal/controller-gate-attestations")
                .post(arkret::issue_controller_gate_attestation),
        )
        .push(
            Router::with_path("internal/device-pairing/resolutions")
                .post(arkret::private_resolve_device_pairing_adapter),
        )
        .push(
            Router::with_path("internal/device-pairing/status-queries")
                .post(arkret::private_device_pairing_status_adapter),
        )
        .push(
            Router::with_path("internal/session-budgets/check").post(arkret::check_session_budget),
        )
        .push(Router::with_path("internal/auth-sessions/logout").post(arkret::logout_auth_session))
        .push(
            Router::with_path("internal/session-grants/introspect")
                .post(arkret::introspect_session_grant),
        )
        .push(
            // `account/identity/primary-handle` is a coauth product-private
            // path (not a spec operation). It deliberately avoids the protocol
            // trust-surface classifier `root/identity/` (reserved for the
            // canonical `/_arkret/root/identity/{describe,resolve,document}`
            // Station identity-root operations), mirroring how
            // `account/session-grants` below avoids the `gate/` classifier.
            Router::with_path("account/identity/primary-handle")
                .patch(crate::handlers::account::primary_handle::patch_primary_handle_preference),
        )
        .push(
            // Product-private account-management UI surface: `list` and
            // `{id}/revoke`. Deployment-private introspection/logout adapters
            // live under `/_coauth/internal`; DPoP-bound public refresh/revoke
            // operations remain under `/_arkret`.
            //
            // Product-private paths deliberately avoid the protocol
            // trust-surface classifier `gate/`; they live under
            // `/_coauth/account/*` so the `gate/account/*` vocabulary stays
            // reserved for the canonical `/_arkret` operations.
            Router::with_path("account/session-grants")
                .get(crate::handlers::account::session_grants::list_session_grants)
                .push(
                    Router::with_path("{id}/revoke")
                        .post(crate::handlers::account::session_grants::revoke_session_grant),
                ),
        )
        // Viewer
        .push(
            Router::with_path("self/viewer")
                .get(viewer::get_viewer)
                .push(Router::with_path("overview").get(viewer::get_viewer_overview))
                .push(Router::with_path("security").get(viewer::get_security_summary))
                .push(Router::with_path("password").post(password::set_password))
                .push(Router::with_path("profile").patch(users::patch_profile))
                .push(Router::with_path("avatar").post(avatar::upload_avatar))
                .push(Router::with_path("avatar/{user_id}").get(avatar::get_avatar))
                .push(Router::with_path("deactivate").post(users::deactivate_user))
                .push(
                    Router::with_path("preferences")
                        .get(notification_prefs::get_notification_preferences)
                        .patch(notification_prefs::patch_notification_preferences),
                ),
        )
        .push(Router::with_path("self/bootstrap-admin-status").get(bootstrap_admin_status::get))
        .push(
            Router::with_path("self/passkeys")
                .get(auth::passkey::list)
                .push(Router::with_path("{id}").patch(auth::passkey::rename))
                .push(Router::with_path("{id}/revoke").post(auth::passkey::revoke)),
        )
        // Site config
        .push(Router::with_path("self/site-config").get(site_config::get))
        // Sessions
        .push(Router::with_path("self/sessions/{id}").get(sessions::get_session))
        .push(Router::with_path("self/browser-sessions/{id}").delete(sessions::end_browser_session))
        .push(Router::with_path("self/oauth-sessions").get(sessions::list_oauth_sessions))
        .push(
            Router::with_path("self/oauth-sessions/{id}")
                .delete(sessions::end_oauth_session)
                .push(Router::with_path("name").put(sessions::set_oauth_session_name)),
        )
        // OAuth clients
        .push(Router::with_path("self/oauth-clients/{id}").get(oauth_clients::get_client))
        // Password recovery
        .push(
            Router::with_path("account/password-recovery")
                .push(Router::with_path("{ticket}").get(password::get_recovery_ticket_status))
                .push(Router::with_path("set").post(password::set_password_by_recovery))
                .push(Router::with_path("resend").post(password::resend_recovery_email)),
        )
        // Email authentication
        .push(
            Router::with_path("account/email-auth")
                .push(Router::with_path("start").post(emails::start_email_auth))
                .push(
                    Router::with_path("{id}")
                        .get(emails::get_email_auth)
                        .push(Router::with_path("complete").post(emails::complete_email_auth))
                        .push(Router::with_path("resend").post(emails::resend_email_auth_code)),
                ),
        )
        // User emails
        .push(Router::with_path("self/user-emails/{id}").delete(emails::remove_email))
        .push(Router::with_path("account/integration/describe").get(auth::integration_describe))
        // Auth (login, logout, providers, registration, recovery)
        //
        // The product-private OIDC bridge endpoints (`bridge/describe`,
        // `oidc/browser-bridge/session`, `oidc/exchange/describe`,
        // `oidc/exchange`) were removed (account-lifecycle §4.1,
        // service-surface.md §2.5.1). Clients now run standard OIDC discovery
        // + authorize against the issuer and exchange the code only through
        // `POST /_arkret/gate/account/authentication-handoffs`. Passkey + standard OIDC
        // (`/authorize`, `/oauth/token`, `/.well-known/openid-configuration`)
        // are unchanged.
        .push(
            Router::with_path("account/auth")
                .push(Router::with_path("login").post(auth::login))
                .push(
                    Router::with_path("passkey")
                        .push(
                            Router::with_path("register/start").post(auth::passkey::register_start),
                        )
                        .push(
                            Router::with_path("register/finish")
                                .post(auth::passkey::register_finish),
                        )
                        .push(Router::with_path("auth/start").post(auth::passkey::auth_start))
                        .push(Router::with_path("auth/finish").post(auth::passkey::auth_finish)),
                )
                .push(Router::with_path("logout").post(auth::logout))
                .push(Router::with_path("providers").get(auth::providers))
                // Registration
                .push(
                    Router::with_path("register")
                        .post(register::post_register)
                        .push(
                            Router::with_path("{id}")
                                .get(register::get_registration)
                                .push(
                                    Router::with_path("verify-email")
                                        .post(register::post_verify_email),
                                )
                                .push(
                                    Router::with_path("verify-phone")
                                        .post(register::post_verify_phone),
                                )
                                .push(
                                    Router::with_path("resend-verification")
                                        .post(register::post_resend_verification),
                                )
                                .push(
                                    Router::with_path("change-email")
                                        .post(register::post_change_email),
                                )
                                .push(
                                    Router::with_path("display-name")
                                        .post(register::post_display_name),
                                )
                                .push(Router::with_path("finish").post(register::post_finish)),
                        ),
                )
                // Account recovery
                .push(
                    Router::with_path("recovery")
                        .push(Router::with_path("start").post(recovery::post_recovery_start))
                        .push(Router::with_path("{id}").get(recovery::get_recovery).push(
                            Router::with_path("resend").post(recovery::post_recovery_resend),
                        )),
                ),
        )
        // OAuth approval
        .push(
            Router::with_path("self/oauth/authorization-grants/{grant_id}/decision")
                .get(approval::oauth_approval_get)
                .post(approval::oauth_approval_post),
        )
        // Device code link & approval
        .push(Router::with_path("self/device-link").get(approval::device_link_get))
        .push(
            Router::with_path("self/device-grants/{id}/decision")
                .get(approval::device_approval_get)
                .post(approval::device_approval_post),
        )
        // Linked accounts
        .push(
            Router::with_path("self/linked-accounts")
                .get(linked_accounts::list_linked_accounts)
                .push(Router::with_path("{id}").delete(linked_accounts::unlink_account)),
        )
        // Upstream OAuth link
        .push(
            Router::with_path("self/upstream-oauth/link/{id}")
                .get(upstream_oauth::get_link)
                .post(upstream_oauth::post_link),
        )
        // Journey engine
        .push(
            Router::with_path("self/journey")
                .push(Router::with_path("{slug}/start").post(journey::start_journey))
                .push(
                    Router::with_path("session/{id}")
                        .get(journey::get_journey_session)
                        .push(Router::with_path("respond").post(journey::respond_journey)),
                ),
        );

    #[cfg(debug_assertions)]
    let coauth_router = if arkret::test_endpoints_enabled() {
        coauth_router.push(
            Router::with_path("account/test/debug/issue-dpop-grant")
                .post(arkret::debug_issue_dpop_grant),
        )
    } else {
        coauth_router
    };

    (arkret_router, coauth_router)
}

#[handler]
async fn arkret_not_found(res: &mut Response) {
    render_arkret_route_miss(res, None);
}

/// Derive method failures from the same routes that dispatch the handlers.
/// Only a matched method validates the operation binding; unknown paths and wrong
/// methods keep their protocol errors without a second path/method registry.
pub(super) fn finish_arkret_routes(mut router: Router) -> Router {
    use std::sync::Arc;

    use salvo::routing::FilterInfo;

    for endpoint in router.routers_mut() {
        let mut methods = Vec::new();
        for method_route in endpoint.routers_mut() {
            for filter in method_route.filters() {
                if let FilterInfo::Method(method) = filter.info() {
                    methods.push(method);
                }
            }
            method_route
                .hoops_mut()
                .push(Arc::new(crate::server::arkret_operation_binding_middleware));
        }
        methods.sort_unstable_by(|a, b| a.as_str().cmp(b.as_str()));
        methods.dedup();
        let allow = methods
            .iter()
            .map(http::Method::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        endpoint.goal = Some(Arc::new(ArkretMethodNotAllowed { allow }));
    }
    router.push(Router::with_path("{**rest}").goal(arkret_not_found))
}

struct ArkretMethodNotAllowed {
    allow: String,
}

#[salvo::async_trait]
impl Handler for ArkretMethodNotAllowed {
    async fn handle(
        &self,
        _req: &mut Request,
        _depot: &mut Depot,
        res: &mut Response,
        ctrl: &mut FlowCtrl,
    ) {
        render_arkret_route_miss(res, Some(&self.allow));
        ctrl.skip_rest();
    }
}

fn render_arkret_route_miss(res: &mut Response, allowed: Option<&str>) {
    let request_id = res
        .headers()
        .get(crate::server::ARKRET_REQUEST_ID_HEADER)
        .and_then(|value| value.to_str().ok())
        .map_or_else(
            || format!("ak:request:{}", uuid::Uuid::now_v7()),
            ToOwned::to_owned,
        );
    if let Some(allowed) = allowed {
        if let Ok(value) = http::HeaderValue::from_str(allowed) {
            res.headers_mut().insert(http::header::ALLOW, value);
        }
        arkret::render_problem(
            res,
            StatusCode::METHOD_NOT_ALLOWED,
            arkret_wire::Problem::from_code(
                arkret_wire::ErrorCode::METHOD_NOT_ALLOWED,
                "method not allowed",
            )
            .with_instance(&request_id),
        );
    } else {
        arkret::render_problem(
            res,
            StatusCode::NOT_FOUND,
            arkret_wire::Problem::from_code(
                arkret_wire::ErrorCode::UNRECOGNIZED_ENDPOINT,
                "unrecognized Arkret endpoint",
            )
            .with_instance(&request_id),
        );
    }
}

#[cfg(test)]
mod private_tcb_surface_tests {
    #[test]
    fn removed_account_authority_self_calls_are_not_protocol_routes() {
        let source = include_str!("routers.rs");
        let production = source
            .split_once("mod private_tcb_surface_tests")
            .unwrap()
            .0;
        for removed in [
            "gate/account/device-pairing/stages",
            "internal/device-pairing/stages",
            "internal/device-pairing/confirmations",
            "gate/account/device-pairing/finalizations",
            "gate/account/device-pairing/resolutions",
            "gate/account/device-pairing/status-queries",
            "gate/account/controller-gate-attestations",
            "gate/account/auth-sessions/logout",
            "gate/account/session-grants/introspect",
            "gate/account/session-grants/applet-inventory",
        ] {
            assert!(
                !production.contains(removed),
                "stale canonical route: {removed}"
            );
        }
        for private in [
            "internal/controller-gate-attestations",
            "internal/auth-sessions/logout",
            "internal/session-grants/introspect",
            "internal/device-pairing/resolutions",
            "internal/device-pairing/status-queries",
        ] {
            assert!(
                production.contains(private),
                "missing private adapter: {private}"
            );
        }
    }
}

#[cfg(test)]
mod method_boundary_tests {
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
            "https://arkret.org/problems/method_not_allowed"
        );
    }
}

#[cfg(all(test, feature = "openapi"))]
fn join_route_path(prefix: &str, segment: &str) -> String {
    let trimmed = segment.trim_matches('/');
    if trimmed.is_empty() {
        prefix.to_owned()
    } else if prefix.is_empty() {
        format!("/{trimmed}")
    } else {
        format!("{prefix}/{trimmed}")
    }
}

#[cfg(all(test, feature = "openapi"))]
pub(super) fn collect_arkret_protocol_routes(
    arkret_router: &Router,
) -> anyhow::Result<Vec<(String, String)>> {
    let mut routes = Vec::new();
    collect_arkret_routes_node(arkret_router, "", &[], &mut routes)?;
    if routes.is_empty() {
        anyhow::bail!("Arkret protocol router contains no mounted HTTP operations");
    }
    Ok(routes)
}

#[cfg(all(test, feature = "openapi"))]
fn collect_arkret_routes_node(
    router: &Router,
    current_path: &str,
    inherited_methods: &[http::Method],
    routes: &mut Vec<(String, String)>,
) -> anyhow::Result<()> {
    use salvo::routing::FilterInfo;

    let mut next_path = current_path.to_owned();
    let mut node_methods = Vec::new();
    for filter in router.filters() {
        match filter.info() {
            FilterInfo::Path(segment) => {
                next_path = join_route_path(&next_path, &segment);
            }
            FilterInfo::Method(method) => {
                node_methods.push(method);
            }
            FilterInfo::Scheme(_)
            | FilterInfo::Host(_)
            | FilterInfo::Port(_)
            | FilterInfo::Other(_) => {
                anyhow::bail!("unsupported route filter on Arkret protocol router at {next_path}");
            }
        }
    }

    if !inherited_methods.is_empty() && !node_methods.is_empty() {
        anyhow::bail!("nested HTTP method filters on Arkret protocol route at {next_path}");
    }

    let effective_methods: Vec<http::Method> = if node_methods.is_empty() {
        inherited_methods.to_vec()
    } else {
        node_methods
    };

    if next_path.contains('*') {
        let is_canonical_catch_all = next_path == "/_arkret/{**rest}"
            && effective_methods.is_empty()
            && router.routers().is_empty()
            && router
                .goal
                .as_ref()
                .is_some_and(|goal| goal.type_id() == std::any::TypeId::of::<arkret_not_found>());
        if is_canonical_catch_all {
            return Ok(());
        }
        anyhow::bail!("illegal wildcard in Arkret protocol route: {next_path}");
    }

    if let Some(goal) = &router.goal {
        if effective_methods.is_empty() {
            let is_method_not_allowed_wrapper = goal.type_id()
                == std::any::TypeId::of::<ArkretMethodNotAllowed>()
                && !router.routers().is_empty();
            if !is_method_not_allowed_wrapper {
                anyhow::bail!(
                    "unbound handler without HTTP method filter on Arkret route: {next_path}"
                );
            }
        } else {
            for method in &effective_methods {
                if *method == http::Method::OPTIONS {
                    continue;
                }
                if !next_path.starts_with("/_arkret/") {
                    anyhow::bail!(
                        "non-Arkret route mounted in protocol router: {} {next_path}",
                        method.as_str()
                    );
                }
                routes.push((method.as_str().to_owned(), next_path.clone()));
            }
        }
    } else if router.routers().is_empty() {
        anyhow::bail!("empty Arkret route node without handler or children at {next_path}");
    }

    for child in router.routers() {
        collect_arkret_routes_node(child, &next_path, &effective_methods, routes)?;
    }

    Ok(())
}

/// Mount the admin API routes without the generated OpenAPI document and the
/// Swagger UI. `build_admin_router` layers those on top; the in-process test
/// harness mounts the same routes through this entry point so the route table
/// can never drift from production.
#[cfg(test)]
pub(crate) fn build_admin_routes(router: Router) -> Router {
    router.push(admin_subrouter())
}

pub(super) fn build_admin_router(router: Router) -> Router {
    let admin_router = admin_subrouter();

    #[cfg(feature = "openapi")]
    let router = {
        let admin_doc = build_admin_openapi_doc(&admin_router);
        let admin_doc_yaml = OpenApiYaml::from_doc(&admin_doc);
        router
            .push(admin_doc.into_router("/api-doc/admin/openapi.json"))
            .push(Router::with_path("/_coauth/admin/openapi.yaml").get(admin_doc_yaml))
            .push(
                salvo::oapi::swagger_ui::SwaggerUi::new("/api-doc/admin/openapi.json")
                    .into_router("admin-swagger-ui"),
            )
    };
    router.push(admin_router)
}

fn admin_subrouter() -> Router {
    use crate::handlers::admin::v1::{
        account_dids, accounts, admin_invite_review, audit_feed, claims,
        collaboration_capabilities, connector_health, devices, notification_channels,
        notification_templates, oauth_clients, oauth_clients_i18n, oauth_clients_register,
        oauth_sessions, organizations, personal_sessions, policy_data, site_config,
        upstream_oauth_links, upstream_oauth_providers, user_emails, user_registration_tokens,
        user_sessions, version,
    };

    Router::with_path("/_coauth/admin")
        // Version
        .push(Router::with_path("version").get(version::handler))
        // Site config
        .push(Router::with_path("site-config").get(site_config::handler))
        // Operational health
        .push(Router::with_path("connector-health").get(connector_health::handler))
        .push(Router::with_path("notification-channels").get(notification_channels::handler))
        // Notification templates
        .push(
            Router::with_path("notification-templates")
                .get(notification_templates::list_handler)
                .push(Router::with_path("publish").post(notification_templates::publish_handler)),
        )
        // Audit feed
        .push(Router::with_path("audit-feed").get(audit_feed::handler))
        // Registry templates only; accepted grant review belongs to the Station.
        .push(
            Router::with_path("collaboration/capabilities/templates")
                .get(collaboration_capabilities::templates_handler),
        )
        // COA-ORG: organization principal control + delegation management.
        // Wire shapes are in coauth-admin-types::organization_admin + the SDK
        // ak.realm.organization payload; persistence is durable.
        .push(
            Router::with_path("organizations")
                .push(Router::with_path("bootstrap").post(organizations::bootstrap_handler))
                .push(
                    Router::with_path("{organization_id}")
                        .get(organizations::get_handler)
                        .push(
                            Router::with_path("rotate-controller")
                                .post(organizations::rotate_controller_handler),
                        )
                        .push(
                            Router::with_path("statements")
                                .post(organizations::issue_statement_handler),
                        )
                        .push(
                            Router::with_path("delegations")
                                .get(organizations::list_delegations_handler)
                                .post(organizations::record_delegation_handler)
                                .push(
                                    Router::with_path("{delegation_ref}")
                                        .push(
                                            Router::with_path("revoke")
                                                .post(organizations::revoke_delegation_handler),
                                        )
                                        .push(
                                            Router::with_path("renew")
                                                .post(organizations::renew_delegation_handler),
                                        ),
                                ),
                        ),
                ),
        )
        // Issuing deployment administrator invite review outbox
        .push(
            Router::with_path("invite-reviews")
                .get(admin_invite_review::list_admin_invite_review)
                .push(
                    Router::with_path("{id}/resolve")
                        .post(admin_invite_review::resolve_admin_invite_review),
                ),
        )
        // Arkret accounts
        .push(Router::with_path("bridge/describe").get(accounts::admin_bridge_describe))
        .push(
            Router::with_path("accounts")
                .get(accounts::list_accounts)
                .post(accounts::create::add_account)
                .push(
                    Router::with_path("by-username/{username}")
                        .get(accounts::get_account_by_username),
                )
                .push(Router::with_path("batch-invite").post(accounts::create::batch_invite))
                .push(
                    Router::with_path("{id}")
                        .get(accounts::get_account)
                        .patch(accounts::update::update_account)
                        .push(
                            Router::with_path("set-password")
                                .post(accounts::security::set_password),
                        )
                        .push(Router::with_path("claims").get(accounts::list_account_claims))
                        .push(
                            Router::with_path("risk-action/history")
                                .get(accounts::risk_action::list_history),
                        )
                        .push(
                            Router::with_path("risk-action/current")
                                .get(accounts::risk_action::get_current),
                        )
                        .push(Router::with_path("risk-action").post(accounts::risk_action::propose))
                        .push(
                            Router::with_path("risk-action/{proposal_id}/approve")
                                .post(accounts::risk_action::approve),
                        )
                        .push(
                            Router::with_path("risk-action/{proposal_id}/execute")
                                .post(accounts::risk_action::execute),
                        )
                        .push(Router::with_path("lock").post(accounts::lock_account))
                        .push(Router::with_path("disable").post(accounts::disable_account))
                        .push(Router::with_path("erase").post(accounts::erase_account))
                        .push(Router::with_path("reset-recovery").post(accounts::reset_recovery))
                        .push(
                            Router::with_path("dids")
                                .get(account_dids::list_account_dids)
                                .post(account_dids::add_account_did)
                                .push(
                                    Router::with_path("{did_id}")
                                        .delete(account_dids::remove_account_did),
                                ),
                        )
                        .push(
                            Router::with_path("devices")
                                .get(devices::list_account_devices)
                                .push(
                                    Router::with_path("{device_id}/revoke")
                                        .post(devices::revoke_account_device),
                                ),
                        ),
                ),
        )
        // The former `/_coauth/admin/users/*` tree is gone: accounts (above)
        // is the single admin resource tree over the users table, and the
        // unaccountable immediate risk-action executor was replaced by the
        // accounts propose -> approve -> execute workflow.
        // User emails
        .push(
            Router::with_path("user-emails")
                .get(user_emails::list_emails)
                .post(user_emails::add_email)
                .push(
                    Router::with_path("{id}")
                        .get(user_emails::get_email)
                        .patch(user_emails::update_email)
                        .delete(user_emails::delete_email),
                ),
        )
        // User sessions
        .push(
            Router::with_path("user-sessions")
                .get(user_sessions::list_sessions)
                .push(
                    Router::with_path("{id}")
                        .get(user_sessions::get_session)
                        .push(Router::with_path("finish").post(user_sessions::finish_session)),
                ),
        )
        // OAuth sessions
        .push(
            Router::with_path("oauth-sessions")
                .get(oauth_sessions::list_sessions)
                .push(
                    Router::with_path("{id}")
                        .get(oauth_sessions::get_session)
                        .push(Router::with_path("finish").post(oauth_sessions::finish_session)),
                ),
        )
        // OAuth client localised metadata
        .push(
            Router::with_path("oauth-clients").push(
                Router::with_path("{id}").push(
                    Router::with_path("localized-metadata")
                        .get(oauth_clients::get_localized_metadata)
                        .put(oauth_clients::replace_localized_metadata),
                ),
            ),
        )
        // RFC 7591 admin dynamic client registration
        .push(Router::with_path("oauth/clients/register").post(oauth_clients_register::register))
        // Admin-curated OAuth client display name + description per locale.
        .push(
            Router::with_path("oauth/clients/{id}/i18n")
                .get(oauth_clients_i18n::get_i18n)
                .post(oauth_clients_i18n::upsert_i18n),
        )
        // Personal sessions
        .push(
            Router::with_path("personal-sessions")
                .get(personal_sessions::list_sessions)
                .post(personal_sessions::add_session)
                .push(
                    Router::with_path("{id}")
                        .get(personal_sessions::get_session)
                        .push(
                            Router::with_path("regenerate")
                                .post(personal_sessions::regenerate_session),
                        )
                        .push(Router::with_path("revoke").post(personal_sessions::revoke_session)),
                ),
        )
        // Arkret devices
        .push(
            Router::with_path("devices")
                .get(devices::list_devices)
                .push(Router::with_path("{id}/revoke").post(devices::revoke_device)),
        )
        // User registration tokens
        .push(
            Router::with_path("user-registration-tokens")
                .get(user_registration_tokens::list_tokens)
                .post(user_registration_tokens::add_token)
                .push(
                    Router::with_path("{id}")
                        .get(user_registration_tokens::get_token)
                        .put(user_registration_tokens::update_token)
                        .push(
                            Router::with_path("revoke")
                                .post(user_registration_tokens::revoke_token),
                        )
                        .push(
                            Router::with_path("unrevoke")
                                .post(user_registration_tokens::unrevoke_token),
                        ),
                ),
        )
        // Upstream OAuth providers
        .push(
            Router::with_path("upstream-oauth-providers")
                .get(upstream_oauth_providers::list_providers)
                .post(upstream_oauth_providers::add_provider)
                .push(
                    Router::with_path("{id}")
                        .get(upstream_oauth_providers::get_provider)
                        .patch(upstream_oauth_providers::update_provider)
                        .delete(upstream_oauth_providers::delete_provider)
                        .push(
                            Router::with_path("disable")
                                .post(upstream_oauth_providers::disable_provider),
                        )
                        .push(
                            Router::with_path("enable")
                                .post(upstream_oauth_providers::enable_provider),
                        ),
                ),
        )
        // Upstream OAuth links
        .push(
            Router::with_path("upstream-oauth-links")
                .get(upstream_oauth_links::list_links)
                .post(upstream_oauth_links::add_link)
                .push(
                    Router::with_path("{id}")
                        .get(upstream_oauth_links::get_link)
                        .patch(upstream_oauth_links::update_link)
                        .delete(upstream_oauth_links::delete_link),
                ),
        )
        // Policy data
        .push(
            Router::with_path("policy-data")
                .push(Router::with_path("latest").get(policy_data::get_latest))
                .push(Router::with_path("{id}").get(policy_data::get_by_id))
                .put(policy_data::set_data),
        )
        // Arkret claims and policy checks
        .push(
            Router::with_path("claims")
                .post(claims::issue_claim)
                .push(Router::with_path("status").get(claims::list_claim_status))
                .push(Router::with_path("{id}/revoke").post(claims::revoke_claim)),
        )
}

#[cfg(feature = "openapi")]
pub(super) fn build_admin_openapi_doc(admin_router: &Router) -> salvo::oapi::OpenApi {
    salvo::oapi::OpenApi::new("coauth Admin API", env!("CARGO_PKG_VERSION"))
        .merge_router(admin_router)
}

#[handler]
pub(super) async fn change_password_redirect_handler(depot: &Depot) -> impl Writer + use<> {
    use crate::app_state::DepotExt;

    let url_builder = depot.get_url_builder().cloned();
    Redirect::found(absolute_redirect_location(
        url_builder.as_ref(),
        "/password/change",
    ))
}

pub(super) fn absolute_redirect_location(url_builder: Option<&UrlBuilder>, path: &str) -> String {
    url_builder.map_or_else(
        || path.to_owned(),
        |url_builder| url_builder.absolute_url(path).to_string(),
    )
}

#[handler]
pub(super) async fn connection_info_handler(req: &Request) -> String {
    if let Some(conn_info) = req.extensions().get::<ConnectionInfo>() {
        format!("{conn_info:?}")
    } else {
        "No connection info available".to_owned()
    }
}

#[cfg(all(test, feature = "openapi"))]
mod collaboration_capability_route_tests {
    use super::*;

    #[test]
    fn registry_template_route_is_documented() {
        let router = build_admin_router(Router::new());
        let spec = serde_json::to_value(build_admin_openapi_doc(&router)).unwrap();
        let paths = spec["paths"].as_object().unwrap();
        assert!(
            paths
                .keys()
                .any(|path| path.ends_with("/collaboration/capabilities/templates"))
        );
    }
}

use coauth_account_types::DeviceType;

use crate::api::types::*;
use crate::api::{self};
use crate::ui::{self, *};
use crate::utils::{format_date, format_last_active};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pagination {
    pub before: Vec<String>,
    pub include_ended: bool,
    pub limit: i32,
}
impl Default for Pagination {
    fn default() -> Self {
        Self {
            before: Vec::new(),
            include_ended: false,
            limit: 6,
        }
    }
}
pub fn query(prefix: &str, page: &Pagination) -> String {
    let mut value = format!("?session_limit={}", page.limit);
    if let Some(cursor) = page.before.last() {
        value.push_str(&format!("&{prefix}_before={}", encode(cursor)));
    }
    if page.include_ended {
        value.push_str("&include_ended=true");
    }
    value
}
fn bound_path(path: &str) -> String {
    match get_query("principal_id") {
        Some(principal) => {
            let separator = if path.contains('?') { '&' } else { '?' };
            format!("{path}{separator}principal_id={}", encode(&principal))
        }
        None => path.to_owned(),
    }
}

pub fn list(scope: &Scope, browser: bool) -> View {
    let pagination = scope.cage(Pagination::default());
    let source = ui::resource(scope, move || {
        let page = pagination.get();
        let path = format!(
            "/self/viewer{}",
            query(if browser { "browser" } else { "app" }, &page)
        );
        async move { api::api_get::<ViewerOutcome>(&bound_path(&path)).await }
    });
    let filter = button(
        crate::translations::t("ui-toggle-ended-sessions"),
        "filter-toggle",
        move || {
            pagination.revise(|page| {
                page.include_ended = !page.include_ended;
                page.before.clear();
            });
        },
    );
    let sign_in = ui::reactive(source.data, |_, result| {
        if get_query("principal_id").is_some()
            && matches!(result, Some(Err(ref message)) if message == &crate::translations::t("ui-session-account-mismatch"))
        {
            return link(
                crate::translations::t("ui-sign-in"),
                bound_path("/login?manage_app_sessions=1"),
                "btn btn-primary",
            );
        }
        block("", vec![])
    });
    let body = ui::resource_body(source, move |scope, response| {
        let Some(user) = response.viewer.as_user() else {
            return stack(vec![
                alert(crate::translations::t("ui-not-authenticated"), false),
                link(
                    crate::translations::t("ui-sign-in"),
                    bound_path("/login?manage_app_sessions=1"),
                    "btn btn-primary",
                ),
            ]);
        };
        let expected = get_query("principal_id");
        if expected
            .as_deref()
            .is_some_and(|id| user.principal_id.as_deref() != Some(id))
        {
            return alert(crate::translations::t("ui-session-account-mismatch"), false);
        }
        let current = response
            .viewer_session
            .as_browser_session()
            .map(|s| s.id.as_str());
        let mut body = vec![];
        let info = if browser {
            if let Some(connection) = &user.browser_sessions {
                for edge in connection.edges.iter().rev() {
                    body.push(browser_card(
                        edge.node.clone(),
                        current == Some(&edge.node.id),
                    ));
                }
                Some(connection.page_info.clone())
            } else {
                None
            }
        } else {
            if expected.is_none() {
                body.push(block(
                    "session-card compact browser-sessions-overview",
                    vec![
                        link(
                            crate::translations::t("ui-browser-sessions"),
                            "/sessions/browsers",
                            "session-name",
                        ),
                        copy(
                            "text-sm text-secondary",
                            crate::translations::t_count(
                                "ui-session-count",
                                user.browser_sessions.as_ref().map_or(0, |s| s.total_count) as u64,
                            ),
                        ),
                    ],
                ));
                body.push(separator());
            } else {
                body.push(copy("text-secondary", user.handle.clone()));
            }
            if let Some(connection) = &user.app_sessions {
                if connection.edges.is_empty() {
                    body.push(empty(
                        crate::translations::t("ui-no-sessions"),
                        crate::translations::t("ui-there-are-no-matching-sessions-to-display"),
                    ));
                }
                for edge in connection.edges.iter().rev() {
                    match &edge.node {
                        AppSession::OAuthSession(session) => body.push(oauth_card(session.clone())),
                    }
                }
                Some(connection.page_info.clone())
            } else {
                None
            }
        };
        if body.is_empty() {
            body.push(empty(
                crate::translations::t("ui-no-sessions"),
                crate::translations::t("ui-there-are-no-matching-sessions-to-display"),
            ));
        }
        let can_return = !pagination.get_untracked().before.is_empty();
        if let Some(info) = info
            && (info.has_previous_page || can_return)
        {
            let older = info.start_cursor;
            body.push(block(
                "pagination-controls",
                vec![
                    Box::new(
                        sapid::button()
                            .unstyled()
                            .class("btn btn-secondary btn-sm")
                            .label(crate::translations::t("ui-previous"))
                            .enabled(can_return)
                            .on_press(move || {
                                pagination.revise(|page| {
                                    page.before.pop();
                                });
                            }),
                    ),
                    Box::new(
                        sapid::button()
                            .unstyled()
                            .class("btn btn-secondary btn-sm")
                            .label(crate::translations::t("ui-next"))
                            .enabled(info.has_previous_page)
                            .on_press(move || {
                                if let Some(cursor) = &older {
                                    pagination.revise(|page| page.before.push(cursor.clone()));
                                }
                            }),
                    ),
                ],
            ));
        }
        let _ = scope;
        stack(body)
    });
    stack(vec![
        heading(
            1,
            "heading-xs",
            if browser {
                crate::translations::t("ui-browser-sessions")
            } else {
                crate::translations::t("ui-sessions")
            },
        ),
        filter,
        body,
        sign_in,
    ])
}
fn browser_name(session: &BrowserSession) -> String {
    session.display_name.clone().unwrap_or_else(|| {
        session
            .user_agent
            .as_ref()
            .map(|ua| {
                [ua.name.clone(), ua.model.clone()]
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>()
                    .join(" - ")
            })
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| crate::translations::t("ui-unknown-session"))
    })
}
fn browser_card(session: BrowserSession, current: bool) -> View {
    let name = browser_name(&session);
    let icon = session
        .user_agent
        .as_ref()
        .map_or("❓", |agent| match agent.device_type {
            DeviceType::Pc => "🖥",
            DeviceType::Mobile => "📱",
            DeviceType::Unknown => "❓",
        });
    let mut fields = vec![];
    if current {
        fields.push((
            crate::translations::t("ui-status"),
            crate::translations::t("ui-current-session"),
        ));
    }
    if let Some(active) = session.last_active_at {
        fields.push((
            crate::translations::t("ui-last-active"),
            format_last_active(&active),
        ));
    }
    if let Some(ip) = session.last_active_ip {
        fields.push((crate::translations::t("ui-ip-address"), ip));
    }
    block(
        "session-card",
        vec![
            block(
                "card-header",
                vec![
                    copy("device-icon", icon),
                    block(
                        "content",
                        vec![link(
                            name,
                            format!("/sessions/{}", encode(&session.id)),
                            "session-name",
                        )],
                    ),
                    copy(
                        "text-sm text-secondary",
                        session
                            .user_agent
                            .as_ref()
                            .and_then(|ua| ua.os.clone())
                            .unwrap_or_default(),
                    ),
                ],
            ),
            ui::details(fields),
        ],
    )
}
fn oauth_status_fields(session: &OAuthSession) -> Vec<(String, String)> {
    let mut fields = Vec::new();
    if let Some(current) = session.authorized_from_current_browser {
        fields.push((
            crate::translations::t("ui-authorizing-browser"),
            crate::translations::t(if current {
                "ui-this-browser-login"
            } else {
                "ui-another-browser-login"
            }),
        ));
    }
    if let Some(ended) = &session.finished_at {
        fields.push((
            crate::translations::t("ui-session-ended-at"),
            format_date(ended),
        ));
    }
    fields
}

fn oauth_card(session: OAuthSession) -> View {
    let client = session.client.clone();
    let icon = session
        .user_agent
        .as_ref()
        .map_or("❓", |agent| match agent.device_type {
            DeviceType::Pc => "🖥",
            DeviceType::Mobile => "📱",
            DeviceType::Unknown => "❓",
        });
    let name = session
        .display_name
        .clone()
        .or_else(|| {
            session
                .client
                .as_ref()
                .and_then(|client| client.client_name.clone())
        })
        .unwrap_or_else(|| crate::translations::t("ui-unknown-application"));
    let mut fields = oauth_status_fields(&session);
    if let Some(active) = session.last_active_at {
        fields.push((
            crate::translations::t("ui-last-active"),
            format_last_active(&active),
        ));
    }
    if let Some(ip) = session.last_active_ip {
        fields.push((crate::translations::t("ui-ip-address"), ip));
    }
    let mut title = vec![link(
        name,
        bound_path(&format!("/sessions/{}", encode(&session.id))),
        "session-name",
    )];
    if let Some(client) = client {
        let name = client.client_name.unwrap_or(client.client_id);
        let avatar = match client.logo_uri {
            Some(uri) => Box::new(image().source(uri).alt(name.clone())) as View,
            None => plain(
                name.chars()
                    .next()
                    .map_or("?".into(), |value| value.to_uppercase().to_string()),
            ),
        };
        title.push(block(
            "session-client",
            vec![block("client-avatar", vec![avatar]), plain(name)],
        ));
    }
    block(
        "session-card",
        vec![
            block(
                "card-header",
                vec![copy("device-icon", icon), block("content", title)],
            ),
            ui::details(fields),
        ],
    )
}
pub fn detail(scope: &Scope, encoded_id: String) -> View {
    let source = ui::resource(scope, move || {
        // The browser route supplies an already percent-encoded path segment.
        let path = bound_path(&format!("/self/sessions/{encoded_id}"));
        async move { api::api_get::<Session>(&path).await }
    });
    ui::resource_body(source, move |scope, session| {
        let state = Action::new(scope);
        let mut fields = vec![];
        let ended = matches!(&session, Session::OAuthSession(app) if app.finished_at.is_some());
        let (title, prefix, id) = match session {
            Session::BrowserSession(session) => {
                let name = browser_name(&session);
                if let Some(created) = session.created_at {
                    fields.push((crate::translations::t("ui-created"), format_date(&created)));
                }
                if let Some(active) = session.last_active_at {
                    fields.push((
                        crate::translations::t("ui-last-active"),
                        format_last_active(&active),
                    ));
                }
                if let Some(ip) = session.last_active_ip {
                    fields.push((crate::translations::t("ui-ip-address"), ip));
                }
                if let Some(agent) = session.user_agent {
                    if let Some(os) = agent.os {
                        fields.push(("OS".into(), os));
                    }
                    if let Some(browser) = agent.name {
                        fields.push((crate::translations::t("ui-browser"), browser));
                    }
                }
                if let Some(auth) = session.last_authentication {
                    fields.push((
                        crate::translations::t("ui-last-authenticated"),
                        format_date(&auth.created_at),
                    ));
                }
                (name, "browser-sessions", session.id)
            }
            Session::OAuthSession(session) => {
                fields.extend(oauth_status_fields(&session));
                let name = session
                    .display_name
                    .clone()
                    .or_else(|| session.client.as_ref().and_then(|v| v.client_name.clone()))
                    .unwrap_or_else(|| crate::translations::t("ui-unknown-application"));
                if let Some(created) = session.created_at {
                    fields.push((crate::translations::t("ui-created"), format_date(&created)));
                }
                if let Some(active) = session.last_active_at {
                    fields.push((
                        crate::translations::t("ui-last-active"),
                        format_last_active(&active),
                    ));
                }
                if let Some(ip) = session.last_active_ip {
                    fields.push((crate::translations::t("ui-ip-address"), ip));
                }
                if let Some(scope) = session.scope {
                    fields.push(("Scope".into(), scope));
                }
                if let Some(client) = session.client {
                    fields.push((
                        "Client".into(),
                        client.client_name.unwrap_or(client.client_id),
                    ));
                }
                (name, "oauth-sessions", session.id)
            }
        };
        let mut body = vec![
            link(
                crate::translations::t("ui-back-to-sessions"),
                bound_path("/sessions"),
                "link",
            ),
            heading(1, "heading-xs", title.clone()),
            ui::details(fields),
            state.messages(),
        ];
        if ended {
            body.push(copy("session-id", id));
            return stack(body);
        }
        if prefix == "oauth-sessions" {
            body.push(copy(
                "text-secondary",
                crate::translations::t("ui-selected-app-session-effect"),
            ));
            body.push(copy("session-id", id.clone()));
            let request = id.clone();
            let open = scope.cage(false);
            let form = ui::form(
                scope,
                "rename-session",
                vec![Field::new(
                    scope,
                    crate::translations::t("ui-display-name"),
                    title,
                )],
                crate::translations::t("ui-save"),
                "btn btn-primary",
                Action::new(scope),
                move |values| {
                    let path =
                        bound_path(&format!("/self/oauth-sessions/{}/name", encode(&request)));
                    async move {
                        let response = api::api_put::<serde_json::Value>(&path, serde_json::json!({
                            "human_name": (!values[0].trim().is_empty()).then(|| values[0].trim().to_owned())
                        })).await?;
                        if response["status"] != "UPDATED" {
                            return Err(crate::translations::t("ui-session-rename-failed"));
                        }
                        go(&bound_path("/sessions"))?;
                        Ok(None)
                    }
                },
            );
            body.push(ui::dialog(
                scope,
                "rename-session",
                crate::translations::t("ui-edit-display-name"),
                "btn btn-secondary",
                form,
                open,
            ));
        }
        body.push(ui::action(
            scope,
            crate::translations::t("ui-end-session"),
            "btn btn-destructive",
            state,
            move || {
                let path = bound_path(&format!("/self/{prefix}/{}", encode(&id)));
                async move {
                    let result = api::api_delete::<EndSessionPayload>(&path).await?;
                    if result.status != EndSessionStatus::Ended {
                        return Err(crate::translations::t("ui-session-could-not-be-ended"));
                    }
                    go(&bound_path("/sessions"))?;
                    Ok(None)
                }
            },
        ));
        stack(body)
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cursor_query_keeps_connection_and_ended_filter() {
        let page = Pagination {
            before: vec!["app:cursor 1".into()],
            include_ended: true,
            limit: 6,
        };
        assert_eq!(
            query("app", &page),
            "?session_limit=6&app_before=app%3Acursor%201&include_ended=true"
        );
    }
}

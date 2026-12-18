//! Cedar policy provider.
//!
//! This module implements policy evaluation using [Amazon Cedar](https://www.cedarpolicy.com/),
//! a language for defining permissions as policies. Cedar is natively written
//! in Rust, making it a high-performance choice for policy evaluation in this
//! project.
//!
//! ## Policy Structure
//!
//! Cedar evaluates authorization requests of the form
//! `(principal, action, resource, context)`. This adapter maps evaluations as:
//!
//! - **Principal**: `Requester::"anonymous"` (or user-specific if available)
//! - **Action**: `Action::"register"`, `Action::"add_email"`, `Action::"register_client"`,
//!   `Action::"authorize"`
//! - **Resource**: `Resource::"default"`
//! - **Context**: The serialized evaluation input data
//!
//! ## Example Cedar Policy
//!
//! ```cedar
//! // Block registration with short handles
//! forbid(
//!     principal,
//!     action == Action::"register",
//!     resource
//! ) when {
//!     context.handle.size() < 3
//! };
//!
//! // Block banned email domains
//! forbid(
//!     principal,
//!     action == Action::"add_email",
//!     resource
//! ) when {
//!     context.email like "*@banned-domain.com"
//! };
//! ```

use std::collections::BTreeSet;
use std::sync::{Arc, OnceLock};

use arc_swap::ArcSwap;
use arkret_canonical::Timestamp;
use async_trait::async_trait;
use cedar_policy::{Authorizer, Context, Decision, Entities, EntityUid, PolicySet, Request};
use coauth_data::{Clock, PolicyData, SystemClock};

use crate::policy::model::{
    AuthorizationGrantInput, ClientRegistrationInput, EmailInput, EvaluationResult, RegisterInput,
    Violation,
};
use crate::policy::provider::{PolicyEvaluator, PolicyProviderFactory};
use crate::policy::{EvaluationError, InstantiateError, LoadError};

#[derive(Debug, Default, Clone)]
struct DynamicDataRequirements {
    requires_data_object: bool,
    required_keys: BTreeSet<String>,
}

fn collect_dynamic_data_requirements(
    policy_set: &PolicySet,
) -> Result<DynamicDataRequirements, LoadError> {
    let mut requirements = DynamicDataRequirements::default();
    for policy in policy_set.policies() {
        let ast = policy.to_json().map_err(|e| {
            LoadError::Compilation(anyhow::anyhow!("Failed to inspect Cedar policy AST: {e}"))
        })?;
        inspect_est_node(&ast, &mut requirements);
    }
    Ok(requirements)
}

fn is_context_var(value: &serde_json::Value) -> bool {
    value
        .as_object()
        .and_then(|obj| obj.get("Var"))
        .and_then(|v| v.as_str())
        == Some("context")
}

fn is_context_data_access(value: &serde_json::Value) -> bool {
    value
        .as_object()
        .and_then(|obj| obj.get("."))
        .and_then(|dot| dot.as_object())
        .is_some_and(|dot| {
            dot.get("attr").and_then(|v| v.as_str()) == Some("data")
                && dot.get("left").is_some_and(is_context_var)
        })
}

fn inspect_est_node(value: &serde_json::Value, requirements: &mut DynamicDataRequirements) {
    match value {
        serde_json::Value::Object(map) => {
            if let Some(dot) = map.get(".").and_then(|v| v.as_object())
                && let Some(left) = dot.get("left")
                && let Some(attr) = dot.get("attr").and_then(|v| v.as_str())
            {
                if is_context_var(left) && attr == "data" {
                    requirements.requires_data_object = true;
                } else if is_context_data_access(left) {
                    requirements.requires_data_object = true;
                    requirements.required_keys.insert(attr.to_owned());
                }
            }
            for v in map.values() {
                inspect_est_node(v, requirements);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                inspect_est_node(item, requirements);
            }
        }
        _ => {}
    }
}

/// Cedar policy provider factory.
///
/// Manages a set of Cedar policies and creates [`CedarEvaluator`] instances
/// for per-request evaluation.
pub struct CedarProviderFactory {
    policy_set: Arc<PolicySet>,
    entities: Arc<Entities>,
    dynamic_data: Arc<ArcSwap<Option<PolicyData>>>,
    dynamic_data_requirements: Arc<DynamicDataRequirements>,
}

impl CedarProviderFactory {
    /// Create a new Cedar provider factory from policy source text.
    ///
    /// The `policy_src` should contain one or more Cedar policy statements.
    ///
    /// # Errors
    ///
    /// Returns an error if the Cedar policies cannot be parsed.
    pub fn new(policy_src: &str) -> Result<Self, LoadError> {
        let policy_set: PolicySet = policy_src.parse().map_err(|e| {
            LoadError::Compilation(anyhow::anyhow!("Failed to parse Cedar policies: {e}"))
        })?;
        let dynamic_data_requirements = collect_dynamic_data_requirements(&policy_set)?;

        let entities = Entities::empty();

        Ok(Self {
            policy_set: Arc::new(policy_set),
            entities: Arc::new(entities),
            dynamic_data: Arc::new(ArcSwap::from_pointee(None)),
            dynamic_data_requirements: Arc::new(dynamic_data_requirements),
        })
    }

    /// Create a new Cedar provider factory from a policy file.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be read or the policies cannot be
    /// parsed.
    pub async fn from_file(path: &str) -> Result<Self, LoadError> {
        let policy_src = tokio::fs::read_to_string(path)
            .await
            .map_err(LoadError::Read)?;
        Self::new(&policy_src)
    }
}

#[async_trait]
impl PolicyProviderFactory for CedarProviderFactory {
    async fn instantiate(&self) -> Result<Box<dyn PolicyEvaluator>, InstantiateError> {
        Ok(Box::new(CedarEvaluator {
            authorizer: Authorizer::new(),
            policy_set: Arc::clone(&self.policy_set),
            entities: Arc::clone(&self.entities),
            dynamic_data: self.dynamic_data.load_full(),
            dynamic_data_requirements: Arc::clone(&self.dynamic_data_requirements),
        }))
    }

    async fn set_dynamic_data(&self, data: PolicyData) -> Result<bool, LoadError> {
        if !data.data.as_ref().is_object() {
            return Err(LoadError::Compilation(anyhow::anyhow!(
                "Policy dynamic data must be a JSON object"
            )));
        }

        let current = self.dynamic_data.load();
        if current
            .as_ref()
            .as_ref()
            .is_some_and(|existing| existing.id == data.id)
        {
            return Ok(false);
        }

        self.dynamic_data.store(Arc::new(Some(data)));
        Ok(true)
    }

    fn supports_dynamic_data(&self) -> bool {
        true
    }
}

/// Cedar policy evaluator instance.
///
/// Evaluates authorization requests against a Cedar policy set.
pub struct CedarEvaluator {
    authorizer: Authorizer,
    policy_set: Arc<PolicySet>,
    entities: Arc<Entities>,
    dynamic_data: Arc<Option<PolicyData>>,
    dynamic_data_requirements: Arc<DynamicDataRequirements>,
}

impl CedarEvaluator {
    fn validate_required_dynamic_data(&self, action_name: &str) -> Result<(), EvaluationError> {
        if !self.dynamic_data_requirements.requires_data_object
            && self.dynamic_data_requirements.required_keys.is_empty()
        {
            return Ok(());
        }

        let Some(policy_data) = self.dynamic_data.as_ref().as_ref() else {
            tracing::error!(
                action = action_name,
                "Cedar policy requires dynamic data, but none has been loaded"
            );
            return Err(EvaluationError::Evaluation(anyhow::anyhow!(
                "Policy evaluation failed"
            )));
        };

        let Some(data_obj) = policy_data.data.as_ref().as_object() else {
            tracing::error!(
                action = action_name,
                "Cedar dynamic policy data is not a JSON object"
            );
            return Err(EvaluationError::Evaluation(anyhow::anyhow!(
                "Policy evaluation failed"
            )));
        };

        for key in &self.dynamic_data_requirements.required_keys {
            if !data_obj.get(key).is_some_and(|value| !value.is_null()) {
                tracing::error!(
                    action = action_name,
                    missing_key = %key,
                    "Cedar policy requires missing dynamic policy data key"
                );
                return Err(EvaluationError::Evaluation(anyhow::anyhow!(
                    "Policy evaluation failed"
                )));
            }
        }

        Ok(())
    }

    /// Evaluate a Cedar authorization request for the given action.
    ///
    /// Serializes the input as the Cedar request context and maps the
    /// Cedar decision back to an [`EvaluationResult`].
    fn evaluate_action(
        &self,
        action_name: &str,
        input: &impl serde::Serialize,
    ) -> Result<EvaluationResult, EvaluationError> {
        self.evaluate_action_at(action_name, input, SystemClock::default().now())
    }

    fn evaluate_action_at(
        &self,
        action_name: &str,
        input: &impl serde::Serialize,
        now: Timestamp,
    ) -> Result<EvaluationResult, EvaluationError> {
        self.validate_required_dynamic_data(action_name)?;

        let mut context_json =
            serde_json::to_value(input).map_err(EvaluationError::Serialization)?;

        // Inject time context fields for time-based policy evaluation.
        let day_of_week = match now.utc_datetime().weekday() {
            jiff::civil::Weekday::Monday => "monday",
            jiff::civil::Weekday::Tuesday => "tuesday",
            jiff::civil::Weekday::Wednesday => "wednesday",
            jiff::civil::Weekday::Thursday => "thursday",
            jiff::civil::Weekday::Friday => "friday",
            jiff::civil::Weekday::Saturday => "saturday",
            jiff::civil::Weekday::Sunday => "sunday",
        };
        if let serde_json::Value::Object(ref mut map) = context_json {
            map.insert(
                "current_hour".to_owned(),
                serde_json::Value::from(now.utc_datetime().hour()),
            );
            map.insert(
                "current_day_of_week".to_owned(),
                serde_json::Value::from(day_of_week),
            );
            map.insert(
                "current_timestamp".to_owned(),
                serde_json::Value::from(now.as_second()),
            );
            if let Some(policy_data) = self.dynamic_data.as_ref().as_ref() {
                map.insert("data".to_owned(), policy_data.data.as_ref().clone());
            }
        }

        // The principal and resource EntityUids are constant; parse them once
        // and clone the cached value (cloning an `EntityUid` is cheap).
        static PRINCIPAL: OnceLock<EntityUid> = OnceLock::new();
        static RESOURCE: OnceLock<EntityUid> = OnceLock::new();
        let principal = PRINCIPAL
            .get_or_init(|| {
                r#"Requester::"anonymous""#
                    .parse()
                    .expect("constant principal EntityUid must parse")
            })
            .clone();
        let resource = RESOURCE
            .get_or_init(|| {
                r#"Resource::"default""#
                    .parse()
                    .expect("constant resource EntityUid must parse")
            })
            .clone();

        // The action is genuinely dynamic, so parse it per-call.
        let action: EntityUid = format!(r#"Action::"{action_name}""#).parse().map_err(|e| {
            tracing::error!(action = action_name, error = %e, "Failed to parse Cedar action");
            EvaluationError::Evaluation(anyhow::anyhow!("Policy evaluation failed"))
        })?;

        // Cedar does not support JSON null values; strip them before building
        // the context so that Optional fields serialised as null do not cause
        // a parse error.
        strip_json_nulls(&mut context_json);

        let context = Context::from_json_value(context_json, None).map_err(|e| {
            tracing::error!(
                action = action_name,
                error = %e,
                "Failed to build Cedar context"
            );
            EvaluationError::Evaluation(anyhow::anyhow!("Policy evaluation failed"))
        })?;

        let request = Request::new(principal, action, resource, context, None).map_err(|e| {
            tracing::error!(
                action = action_name,
                error = %e,
                "Failed to build Cedar request"
            );
            EvaluationError::Evaluation(anyhow::anyhow!("Policy evaluation failed"))
        })?;

        let response = self
            .authorizer
            .is_authorized(&request, &self.policy_set, &self.entities);

        let eval_errors: Vec<String> = response
            .diagnostics()
            .errors()
            .map(ToString::to_string)
            .collect();
        if !eval_errors.is_empty() {
            tracing::error!(
                action = action_name,
                error_count = eval_errors.len(),
                errors = ?eval_errors,
                "Cedar policy evaluation produced diagnostic errors"
            );
            return Err(EvaluationError::Evaluation(anyhow::anyhow!(
                "Policy evaluation failed"
            )));
        }

        let violations = match response.decision() {
            Decision::Allow => vec![],
            Decision::Deny => {
                let reasons: Vec<String> = response
                    .diagnostics()
                    .reason()
                    .map(ToString::to_string)
                    .collect();
                tracing::warn!(
                    action = action_name,
                    policy_ids = ?reasons,
                    "Request denied by Cedar policy"
                );
                vec![Violation {
                    msg: "Denied by policy".to_owned(),
                    redirect_uri: None,
                    field: None,
                    code: None,
                }]
            }
        };

        Ok(EvaluationResult { violations })
    }
}

#[async_trait]
impl PolicyEvaluator for CedarEvaluator {
    async fn evaluate_email(
        &mut self,
        input: EmailInput<'_>,
    ) -> Result<EvaluationResult, EvaluationError> {
        self.evaluate_action("add_email", &input)
    }

    async fn evaluate_register(
        &mut self,
        input: RegisterInput<'_>,
    ) -> Result<EvaluationResult, EvaluationError> {
        self.evaluate_action("register", &input)
    }

    async fn evaluate_client_registration(
        &mut self,
        input: ClientRegistrationInput<'_>,
    ) -> Result<EvaluationResult, EvaluationError> {
        self.evaluate_action("register_client", &input)
    }

    async fn evaluate_authorization_grant(
        &mut self,
        input: AuthorizationGrantInput<'_>,
    ) -> Result<EvaluationResult, EvaluationError> {
        self.evaluate_action("authorize", &input)
    }
}

/// Recursively remove JSON `null` values from objects so they do not trip
/// Cedar's context parser, which rejects `null`.
fn strip_json_nulls(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            map.retain(|_, v| !v.is_null());
            for v in map.values_mut() {
                strip_json_nulls(v);
            }
        }
        serde_json::Value::Array(arr) => {
            for v in arr.iter_mut() {
                strip_json_nulls(v);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use coauth_data::{Client, LocalizedClientMetadata, PolicyData};
    use coauth_oauth_types::scope::{OPENID, Scope};
    use ulid::Ulid;

    use super::*;
    use crate::policy::model::{GrantType, RegistrationMethod, Requester, SessionCounts};

    fn make_policy_data(value: serde_json::Value) -> PolicyData {
        PolicyData {
            id: Ulid::generate(),
            created_at: arkret_canonical::Timestamp::now(),
            data: value.into(),
        }
    }

    fn sample_register_input(ip: Option<IpAddr>) -> RegisterInput<'static> {
        RegisterInput {
            registration_method: RegistrationMethod::Password,
            handle: "alice",
            email: Some("alice@example.com"),
            requester: Requester {
                ip_address: ip,
                user_agent: Some("test-agent".to_owned()),
                country_code: None,
            },
        }
    }

    fn sample_client() -> Client {
        Client {
            id: Ulid::generate(),
            client_id: "client-1".to_owned(),
            metadata_digest: None,
            encrypted_client_secret: None,
            application_type: None,
            redirect_uris: vec!["https://client.example/cb".parse().unwrap()],
            grant_types: vec![coauth_oauth_types::requests::GrantType::AuthorizationCode],
            client_name: Some("Test Client".to_owned()),
            logo_uri: None,
            client_uri: None,
            policy_uri: None,
            tos_uri: None,
            localized_metadata: LocalizedClientMetadata::default(),
            jwks: None,
            id_token_signed_response_alg: None,
            userinfo_signed_response_alg: None,
            token_endpoint_auth_method: None,
            token_endpoint_auth_signing_alg: None,
            initiate_login_uri: None,
        }
    }

    #[tokio::test]
    async fn supports_dynamic_data_and_validates_json_object_shape() {
        let factory =
            CedarProviderFactory::new(include_str!("../../../../policies/cedar/default.cedar"))
                .expect("default.cedar parses");
        assert!(factory.supports_dynamic_data());

        for non_object in [
            serde_json::json!(null),
            serde_json::json!(true),
            serde_json::json!(42),
            serde_json::json!("not-an-object"),
            serde_json::json!(["a", "b"]),
        ] {
            let err = factory
                .set_dynamic_data(make_policy_data(non_object))
                .await
                .unwrap_err();
            assert!(matches!(err, LoadError::Compilation(_)));
        }

        let data = make_policy_data(serde_json::json!({"blocked_ips": ["192.0.2.1"]}));
        assert!(factory.set_dynamic_data(data.clone()).await.unwrap());
        assert!(!factory.set_dynamic_data(data).await.unwrap());
    }

    #[tokio::test]
    async fn allow_with_diagnostic_errors_fails_closed() {
        let src = r#"
            permit(principal, action, resource);
            forbid(principal, action, resource)
            when { context.missing_field == "x" };
        "#;
        let factory = CedarProviderFactory::new(src).unwrap();
        let mut evaluator = factory.instantiate().await.unwrap();
        let err = evaluator
            .evaluate_register(sample_register_input(None))
            .await
            .unwrap_err();
        assert!(matches!(err, EvaluationError::Evaluation(_)));
        assert_eq!(err.to_string(), "failed to evaluate policy");
    }

    #[tokio::test]
    async fn deny_violation_message_does_not_leak_internal_policy_id() {
        let src = r#"
            permit(principal, action, resource);
            forbid(principal, action == Action::"register", resource)
            when { context.handle == "alice" };
        "#;
        let factory = CedarProviderFactory::new(src).unwrap();
        let mut evaluator = factory.instantiate().await.unwrap();
        let result = evaluator
            .evaluate_register(sample_register_input(None))
            .await
            .unwrap();
        assert!(!result.valid());
        assert_eq!(result.violations.len(), 1);
        assert_eq!(result.violations[0].msg, "Denied by policy");
        assert!(!result.violations[0].msg.contains("policy0"));
        assert!(!result.violations[0].msg.contains("policy1"));
    }

    #[tokio::test]
    async fn shipped_default_policy_allows_requests() {
        let factory =
            CedarProviderFactory::new(include_str!("../../../../policies/cedar/default.cedar"))
                .unwrap();
        let mut evaluator = factory.instantiate().await.unwrap();
        let res = evaluator
            .evaluate_register(sample_register_input(None))
            .await
            .unwrap();
        assert!(res.valid());
    }

    #[tokio::test]
    async fn shipped_time_based_access_policy_enforces_utc_hours() {
        let factory = CedarProviderFactory::new(include_str!(
            "../../../../policies/cedar/time_based_access.cedar"
        ))
        .unwrap();
        let evaluator = CedarEvaluator {
            authorizer: Authorizer::new(),
            policy_set: Arc::clone(&factory.policy_set),
            entities: Arc::clone(&factory.entities),
            dynamic_data: factory.dynamic_data.load_full(),
            dynamic_data_requirements: Arc::clone(&factory.dynamic_data_requirements),
        };
        let input = sample_register_input(None);

        let allowed_time =
            arkret_canonical::Timestamp::from_utc_calendar(2026, 12, 11, 12, 0, 0).unwrap();
        assert!(
            evaluator
                .evaluate_action_at("register", &input, allowed_time)
                .unwrap()
                .valid()
        );

        for hour in [2, 22] {
            let denied_time =
                arkret_canonical::Timestamp::from_utc_calendar(2026, 12, 11, hour, 0, 0).unwrap();
            let res = evaluator
                .evaluate_action_at("register", &input, denied_time)
                .unwrap();
            assert!(!res.valid(), "hour {hour} should be denied");
            assert_eq!(res.violations[0].msg, "Denied by policy");
        }
    }

    #[tokio::test]
    async fn shipped_device_limit_policy_enforces_session_counts_and_handles_missing_counts() {
        let factory = CedarProviderFactory::new(include_str!(
            "../../../../policies/cedar/device_limit.cedar"
        ))
        .unwrap();
        let mut evaluator = factory.instantiate().await.unwrap();
        let client = sample_client();
        let scope = Scope::from_iter([OPENID]);

        let under_limit = AuthorizationGrantInput {
            user: None,
            session_counts: Some(SessionCounts {
                total: 10,
                oauth: 8,
                personal: 2,
            }),
            client: &client,
            scope: &scope,
            grant_type: GrantType::AuthorizationCode,
            requester: Requester::default(),
        };
        assert!(
            evaluator
                .evaluate_authorization_grant(under_limit)
                .await
                .unwrap()
                .valid()
        );

        let over_limit = AuthorizationGrantInput {
            user: None,
            session_counts: Some(SessionCounts {
                total: 11,
                oauth: 9,
                personal: 2,
            }),
            client: &client,
            scope: &scope,
            grant_type: GrantType::AuthorizationCode,
            requester: Requester::default(),
        };
        let denied = evaluator
            .evaluate_authorization_grant(over_limit)
            .await
            .unwrap();
        assert!(!denied.valid());
        assert_eq!(denied.violations[0].msg, "Denied by policy");

        let client_credentials = AuthorizationGrantInput {
            user: None,
            session_counts: None,
            client: &client,
            scope: &scope,
            grant_type: GrantType::ClientCredentials,
            requester: Requester::default(),
        };
        assert!(
            evaluator
                .evaluate_authorization_grant(client_credentials)
                .await
                .unwrap()
                .valid()
        );
    }

    #[tokio::test]
    async fn shipped_ip_blacklist_policy_allows_blocks_and_fails_closed_when_data_missing() {
        let factory = CedarProviderFactory::new(include_str!(
            "../../../../policies/cedar/ip_blacklist.cedar"
        ))
        .unwrap();

        // Missing dynamic data completely must fail closed even if requester has no IP.
        let mut missing_data_eval = factory.instantiate().await.unwrap();
        assert!(
            missing_data_eval
                .evaluate_register(sample_register_input(None))
                .await
                .is_err()
        );

        // Dynamic data missing the required `blocked_ips` key must fail closed.
        factory
            .set_dynamic_data(make_policy_data(serde_json::json!({"other": []})))
            .await
            .unwrap();
        let mut missing_key_eval = factory.instantiate().await.unwrap();
        assert!(
            missing_key_eval
                .evaluate_register(sample_register_input(Some(IpAddr::V4(Ipv4Addr::new(
                    192, 0, 2, 1
                )))))
                .await
                .is_err()
        );

        // Configured `blocked_ips`: blocked IP is denied, others and missing IP are allowed.
        factory
            .set_dynamic_data(make_policy_data(
                serde_json::json!({"blocked_ips": ["192.0.2.1"]}),
            ))
            .await
            .unwrap();
        let mut evaluator = factory.instantiate().await.unwrap();

        let blocked = evaluator
            .evaluate_register(sample_register_input(Some(IpAddr::V4(Ipv4Addr::new(
                192, 0, 2, 1,
            )))))
            .await
            .unwrap();
        assert!(!blocked.valid());
        assert_eq!(blocked.violations[0].msg, "Denied by policy");

        let allowed = evaluator
            .evaluate_register(sample_register_input(Some(IpAddr::V4(Ipv4Addr::new(
                192, 0, 2, 2,
            )))))
            .await
            .unwrap();
        assert!(allowed.valid());

        let no_ip = evaluator
            .evaluate_register(sample_register_input(None))
            .await
            .unwrap();
        assert!(no_ip.valid());
    }

    #[tokio::test]
    async fn shipped_ip_whitelist_policy_allows_blocks_and_fails_closed_when_data_missing() {
        let factory = CedarProviderFactory::new(include_str!(
            "../../../../policies/cedar/ip_whitelist.cedar"
        ))
        .unwrap();

        // Missing dynamic data completely must fail closed.
        let mut missing_data_eval = factory.instantiate().await.unwrap();
        assert!(
            missing_data_eval
                .evaluate_register(sample_register_input(None))
                .await
                .is_err()
        );

        // Dynamic data missing `allowed_ips` key must fail closed.
        factory
            .set_dynamic_data(make_policy_data(serde_json::json!({"other": []})))
            .await
            .unwrap();
        let mut missing_key_eval = factory.instantiate().await.unwrap();
        assert!(
            missing_key_eval
                .evaluate_register(sample_register_input(Some(IpAddr::V4(Ipv4Addr::new(
                    192, 0, 2, 1
                )))))
                .await
                .is_err()
        );

        // Configured `allowed_ips`: allowed IP passes, other IPs and missing IP are denied.
        factory
            .set_dynamic_data(make_policy_data(
                serde_json::json!({"allowed_ips": ["192.0.2.1"]}),
            ))
            .await
            .unwrap();
        let mut evaluator = factory.instantiate().await.unwrap();

        let allowed = evaluator
            .evaluate_register(sample_register_input(Some(IpAddr::V4(Ipv4Addr::new(
                192, 0, 2, 1,
            )))))
            .await
            .unwrap();
        assert!(allowed.valid());

        let denied = evaluator
            .evaluate_register(sample_register_input(Some(IpAddr::V4(Ipv4Addr::new(
                192, 0, 2, 2,
            )))))
            .await
            .unwrap();
        assert!(!denied.valid());
        assert_eq!(denied.violations[0].msg, "Denied by policy");

        let no_ip = evaluator
            .evaluate_register(sample_register_input(None))
            .await
            .unwrap();
        assert!(!no_ip.valid());
        assert_eq!(no_ip.violations[0].msg, "Denied by policy");
    }
}

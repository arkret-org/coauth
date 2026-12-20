use std::net::IpAddr;

use coauth_data::CaptchaConfig;
use coauth_data::journey::{
    JourneyDefinition, JourneySession, JourneyStageBinding, StageChallenge, StageKind,
    StageOutcome, StageSubmission, StageValidationError,
};
use serde_json::Value;
use thiserror::Error;
use tracing::warn;

#[derive(Debug, Error)]
pub enum JourneyPlannerError {
    #[error("journey not found: {0}")]
    JourneyNotFound(String),

    #[error("journey session expired")]
    SessionExpired,

    #[error("journey session already completed")]
    AlreadyCompleted,

    #[error("no more stages in journey")]
    NoMoreStages,

    #[error(transparent)]
    Repository(#[from] coauth_data::RepositoryError),
}

/// A planned journey — the ordered list of stage bindings to execute.
pub struct JourneyPlan {
    pub journey: JourneyDefinition,
    pub stages: Vec<JourneyStageBinding>,
}

/// The journey executor manages progression through a journey's stages.
pub struct JourneyExecutor;

impl JourneyExecutor {
    /// Plan a journey: determine which stages should run based on context.
    /// For now, all stages in the journey are included (no policy evaluation).
    #[must_use]
    pub fn plan(journey: JourneyDefinition, bindings: Vec<JourneyStageBinding>) -> JourneyPlan {
        let mut stages = bindings;
        stages.sort_by_key(|b| b.order);
        JourneyPlan { journey, stages }
    }

    /// Get the challenge for the current stage of a journey session.
    ///
    /// Before returning the challenge, this advances past any stages whose
    /// requirements are already satisfied by the session context (auto-skip).
    pub fn current_challenge(
        plan: &JourneyPlan,
        session: &mut JourneySession,
    ) -> Result<StageChallenge, JourneyPlannerError> {
        if session.status.is_terminal() {
            return Err(JourneyPlannerError::AlreadyCompleted);
        }

        // Auto-skip stages that are already satisfied by the context.
        while session.current_stage_index < plan.stages.len() {
            let binding = &plan.stages[session.current_stage_index];
            if is_stage_satisfied(&binding.stage, &session.context) {
                session.current_stage_index += 1;
                continue;
            }
            break;
        }

        let binding = plan
            .stages
            .get(session.current_stage_index)
            .ok_or(JourneyPlannerError::NoMoreStages)?;

        Ok(challenge_for_stage(&binding.stage, &session.context))
    }

    /// Process a response for the current stage and determine the outcome.
    /// Returns the outcome and the updated context.
    pub async fn process_response(
        plan: &JourneyPlan,
        session: &JourneySession,
        response: StageSubmission,
        captcha_ctx: Option<&dyn CaptchaVerifier>,
    ) -> Result<(StageOutcome, Value), JourneyPlannerError> {
        if session.status.is_terminal() {
            return Err(JourneyPlannerError::AlreadyCompleted);
        }

        let binding = plan
            .stages
            .get(session.current_stage_index)
            .ok_or(JourneyPlannerError::NoMoreStages)?;

        let mut context = session.context.clone();
        let outcome = validate_response(&binding.stage, &response, &mut context, captcha_ctx).await;

        Ok((outcome, context))
    }

    /// Check if the journey has more stages after the current one.
    #[must_use]
    pub fn has_next_stage(plan: &JourneyPlan, session: &JourneySession) -> bool {
        session.current_stage_index + 1 < plan.stages.len()
    }
}

/// Generate a challenge from a stage kind and current context.
fn challenge_for_stage(stage: &StageKind, context: &Value) -> StageChallenge {
    match stage {
        StageKind::Identification {
            user_fields,
            password_stage,
        } => StageChallenge::Identification {
            user_fields: user_fields.clone(),
            password_stage: *password_stage,
        },
        StageKind::EmailVerification { purpose, .. } => {
            let email = context
                .get("email")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_owned();
            StageChallenge::EmailVerification {
                email,
                purpose: purpose.clone(),
            }
        }
        StageKind::PasswordWrite { require_current } => StageChallenge::PasswordWrite {
            require_current: *require_current,
        },
        StageKind::UserWrite { .. } => {
            let suggested = context
                .get("handle")
                .and_then(|v| v.as_str())
                .map(std::borrow::ToOwned::to_owned);
            StageChallenge::UserWrite {
                suggested_handle: suggested,
            }
        }
        StageKind::Captcha => StageChallenge::Captcha {
            site_key: context
                .get("captcha_site_key")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_owned(),
        },
        StageKind::Consent => StageChallenge::Consent {
            scope: context
                .get("scope")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_owned(),
            client_name: context
                .get("client_name")
                .and_then(|v| v.as_str())
                .map(std::borrow::ToOwned::to_owned),
        },
        StageKind::Prompt { fields } => StageChallenge::Prompt {
            fields: fields.clone(),
        },
        StageKind::EnrollmentToken { required } => StageChallenge::EnrollmentToken {
            required: *required,
        },
    }
}

/// Context needed for server-side CAPTCHA verification.
pub struct CaptchaVerifyContext<'a> {
    pub http_client: &'a reqwest::Client,
    pub captcha_config: Option<&'a CaptchaConfig>,
    pub site_hostname: &'a str,
    pub remote_ip: Option<IpAddr>,
}

/// Challenge validation is independent of the transport and provider configuration.
#[async_trait::async_trait]
pub trait CaptchaVerifier: Send + Sync {
    async fn verify(&self, token: &str) -> Result<(), crate::services::captcha::Error>;
}

#[async_trait::async_trait]
impl CaptchaVerifier for CaptchaVerifyContext<'_> {
    async fn verify(&self, token: &str) -> Result<(), crate::services::captcha::Error> {
        crate::services::captcha::verify_token(
            self.remote_ip,
            self.http_client,
            self.site_hostname,
            self.captcha_config,
            Some(token),
        )
        .await
    }
}

/// Validate a stage response and produce an outcome.
async fn validate_response(
    stage: &StageKind,
    response: &StageSubmission,
    context: &mut Value,
    captcha_ctx: Option<&dyn CaptchaVerifier>,
) -> StageOutcome {
    match (stage, response) {
        (
            StageKind::Identification { .. },
            StageSubmission::Identification {
                uid_field,
                password,
            },
        ) => {
            // Collect the supplied identifier; this does not authenticate a user.
            if let Some(ctx) = context.as_object_mut() {
                ctx.insert("uid_field".into(), Value::String(uid_field.clone()));
                if let Some(pw) = password {
                    ctx.insert("password_provided".into(), Value::Bool(true));
                    // Don't store password in context for security
                    let _ = pw;
                }
            }
            StageOutcome::Continue
        }
        (StageKind::EmailVerification { .. }, StageSubmission::EmailVerification { code }) => {
            // Shape validation only. No email verifier is wired to this executor.
            if code.is_empty() {
                StageOutcome::Retry {
                    errors: vec![StageValidationError {
                        field: Some("code".into()),
                        message: "Verification code is required".into(),
                        code: "required".into(),
                    }],
                }
            } else {
                StageOutcome::Continue
            }
        }
        (
            StageKind::PasswordWrite { require_current },
            StageSubmission::PasswordWrite {
                current_password,
                new_password,
            },
        ) => {
            let mut errors = vec![];
            if *require_current && current_password.is_none() {
                errors.push(StageValidationError {
                    field: Some("current_password".into()),
                    message: "Current password is required".into(),
                    code: "required".into(),
                });
            }
            if new_password.is_empty() {
                errors.push(StageValidationError {
                    field: Some("new_password".into()),
                    message: "New password is required".into(),
                    code: "required".into(),
                });
            }
            if errors.is_empty() {
                StageOutcome::Continue
            } else {
                StageOutcome::Retry { errors }
            }
        }
        (
            StageKind::UserWrite { .. },
            StageSubmission::UserWrite {
                handle,
                display_name,
            },
        ) => {
            if let Some(ctx) = context.as_object_mut() {
                ctx.insert("handle".into(), Value::String(handle.clone()));
                if let Some(dn) = display_name {
                    ctx.insert("display_name".into(), Value::String(dn.clone()));
                }
            }
            StageOutcome::Continue
        }
        (StageKind::Consent, StageSubmission::Consent { granted }) => {
            if *granted {
                StageOutcome::Continue
            } else {
                StageOutcome::Done { redirect_to: None }
            }
        }
        (StageKind::Captcha, StageSubmission::Captcha { token }) => {
            if token.is_empty() {
                return StageOutcome::Retry {
                    errors: vec![StageValidationError {
                        field: Some("token".into()),
                        message: "CAPTCHA token is required".into(),
                        code: "required".into(),
                    }],
                };
            }

            // Server-side verification. Delegate to the single shared
            // `captcha::verify_token` entry point so the journey path enforces the
            // same hostname binding and fail-closed semantics as the REST
            // paths (hostname mismatch is a hard failure, not a warning; a
            // supplied token with no configured provider is rejected).
            let Some(ctx) = captcha_ctx else {
                // No verification context wired in — cannot validate the token,
                // so fail closed rather than silently accepting it.
                return StageOutcome::Retry {
                    errors: vec![StageValidationError {
                        field: Some("token".into()),
                        message: "CAPTCHA verification is unavailable".into(),
                        code: "captcha_error".into(),
                    }],
                };
            };

            match ctx.verify(token).await {
                Ok(()) => {
                    if let Some(fields) = context.as_object_mut() {
                        fields.insert("captcha_verified".into(), Value::Bool(true));
                    }
                    StageOutcome::Continue
                }
                Err(
                    err @ (crate::services::captcha::Error::InvalidCaptcha(_)
                    | crate::services::captcha::Error::HostnameMismatch { .. }
                    | crate::services::captcha::Error::NoCaptchaConfigured
                    | crate::services::captcha::Error::MissingCaptchaResponse),
                ) => {
                    warn!(error = %err, "CAPTCHA verification rejected");
                    StageOutcome::Retry {
                        errors: vec![StageValidationError {
                            field: Some("token".into()),
                            message: "CAPTCHA verification failed".into(),
                            code: "captcha_failed".into(),
                        }],
                    }
                }
                Err(err) => {
                    warn!(error = %err, "CAPTCHA verification error");
                    StageOutcome::Retry {
                        errors: vec![StageValidationError {
                            field: Some("token".into()),
                            message: "CAPTCHA verification error".into(),
                            code: "captcha_error".into(),
                        }],
                    }
                }
            }
        }
        (StageKind::Prompt { fields }, StageSubmission::Prompt { data }) => {
            let mut errors = vec![];
            for field in fields {
                if field.required {
                    let value = data.get(&field.field_key);
                    let is_missing = match value {
                        None | Some(Value::Null) => true,
                        Some(Value::String(s)) if s.is_empty() => true,
                        _ => false,
                    };
                    if is_missing {
                        errors.push(StageValidationError {
                            field: Some(field.field_key.clone()),
                            message: format!("{} is required", field.label),
                            code: "required".into(),
                        });
                    }
                }
            }
            if errors.is_empty() {
                if let Some(ctx) = context.as_object_mut() {
                    ctx.insert("prompt_data".into(), data.clone());
                }
                StageOutcome::Continue
            } else {
                StageOutcome::Retry { errors }
            }
        }
        (StageKind::EnrollmentToken { required }, StageSubmission::EnrollmentToken { token }) => {
            if token.is_empty() && *required {
                StageOutcome::Retry {
                    errors: vec![StageValidationError {
                        field: Some("token".into()),
                        message: "Enrollment token is required".into(),
                        code: "required".into(),
                    }],
                }
            } else {
                // Shape validation only. No enrollment token consumer is wired here.
                StageOutcome::Continue
            }
        }
        _ => {
            // Mismatched stage/response types
            StageOutcome::Retry {
                errors: vec![StageValidationError {
                    field: None,
                    message: "Invalid response for this stage".into(),
                    code: "response_invalid".into(),
                }],
            }
        }
    }
}

/// Check whether a stage's requirements are already satisfied by the
/// current session context, allowing the executor to auto-skip it.
fn is_stage_satisfied(stage: &StageKind, context: &Value) -> bool {
    match stage {
        StageKind::Identification { .. } => context.get("user_id").is_some(),
        StageKind::EmailVerification { .. } => {
            context.get("email_verified") == Some(&Value::Bool(true))
        }
        StageKind::PasswordWrite { .. } => context.get("password_set") == Some(&Value::Bool(true)),
        StageKind::UserWrite { .. } => context.get("user_created") == Some(&Value::Bool(true)),
        StageKind::Captcha => context.get("captcha_verified") == Some(&Value::Bool(true)),
        StageKind::EnrollmentToken { .. } => context.get("enrollment_token_id").is_some(),
        _ => false,
    }
}

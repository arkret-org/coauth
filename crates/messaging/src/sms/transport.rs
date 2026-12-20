//! SMS transport backends.
//!
//! The messaging crate stays transport-generic and therefore does not
//! depend on `coauth-backend::outbound_http`. Server callers should use
//! the `*_with_client` constructors and pass the backend guarded client.
#![allow(clippy::disallowed_methods)]

use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use reqwest::{Client, Method};
use thiserror::Error;
use url::Url;

use super::aliyun::AliyunSmsTransport;
use super::tencent::TencentSmsTransport;
use crate::crypto::{paloud_internal_nonce, sign_paloud_internal_request};

/// Errors that can occur when sending an SMS
#[derive(Debug, Error)]
pub enum SmsTransportError {
    /// An error occurred in the HTTP client
    #[error("HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),

    /// The SMS provider returned a non-success status
    #[error("SMS provider returned non-success status {status}")]
    ProviderError {
        /// HTTP status code
        status: u16,
        /// Response body
        body: String,
    },

    /// The request payload could not be serialized
    #[error("failed to serialize SMS request payload: {0}")]
    Serialization(#[from] serde_json::Error),
}

/// Per-request timeout applied to every outbound SMS provider HTTP call.
///
/// Bounds each individual `send()` so a stalled provider connection cannot
/// hang the request indefinitely, independent of any client-wide default.
const SMS_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// A wrapper around multiple SMS transport backends
#[derive(Clone)]
pub struct SmsTransport {
    inner: Arc<dyn SmsProvider>,
}

/// Delivers a verification challenge without exposing template details to callers.
#[async_trait::async_trait]
pub trait SmsProvider: Send + Sync {
    /// Stable provider identifier for challenge routing.
    fn binding_key(&self) -> &'static str;
    /// Deliver a code using the provider template or the rendered text.
    async fn deliver(&self, to: &str, code: &str, text: &str) -> Result<(), SmsTransportError>;
}

struct Blackhole;
struct Twilio {
    client: Client,
    account_sid: String,
    auth_token: String,
    from_number: String,
}
struct HttpWebhook {
    client: Client,
    url: Url,
    api_key: Option<String>,
    from_number: String,
}
struct PaloudInternal {
    client: Client,
    url: Url,
    key_id: String,
    secret: String,
    workspace: Option<String>,
}
impl Default for SmsTransport {
    fn default() -> Self {
        Self::blackhole()
    }
}

impl SmsTransport {
    /// Bind an SMS provider to the shared transport.
    pub fn new(inner: impl SmsProvider + 'static) -> Self {
        let inner = Arc::new(inner);
        Self { inner }
    }

    /// Construct a blackhole transport that discards all messages
    #[must_use]
    pub fn blackhole() -> Self {
        Self::new(Blackhole)
    }

    /// Construct a Twilio transport
    #[must_use]
    pub fn twilio(account_sid: String, auth_token: String, from_number: String) -> Self {
        Self::twilio_with_client(Client::new(), account_sid, auth_token, from_number)
    }

    /// Construct a Twilio transport with a caller-supplied HTTP client.
    #[must_use]
    pub fn twilio_with_client(
        client: Client,
        account_sid: String,
        auth_token: String,
        from_number: String,
    ) -> Self {
        Self::new(Twilio {
            client,
            account_sid,
            auth_token,
            from_number,
        })
    }

    /// Construct an HTTP webhook transport
    #[must_use]
    pub fn http_webhook(url: Url, api_key: Option<String>, from_number: String) -> Self {
        Self::http_webhook_with_client(Client::new(), url, api_key, from_number)
    }

    /// Construct an HTTP webhook transport with a caller-supplied HTTP client.
    #[must_use]
    pub fn http_webhook_with_client(
        client: Client,
        url: Url,
        api_key: Option<String>,
        from_number: String,
    ) -> Self {
        Self::new(HttpWebhook {
            client,
            url,
            api_key,
            from_number,
        })
    }

    /// Construct a Paloud internal notification API transport
    #[must_use]
    pub fn paloud_internal(
        url: Url,
        key_id: String,
        secret: String,
        workspace: Option<String>,
    ) -> Self {
        Self::paloud_internal_with_client(Client::new(), url, key_id, secret, workspace)
    }

    /// Construct a Paloud internal notification API transport with a
    /// caller-supplied HTTP client.
    #[must_use]
    pub fn paloud_internal_with_client(
        client: Client,
        url: Url,
        key_id: String,
        secret: String,
        workspace: Option<String>,
    ) -> Self {
        Self::new(PaloudInternal {
            client,
            url,
            key_id,
            secret,
            workspace,
        })
    }

    /// Construct an Aliyun SMS transport with a caller-supplied HTTP client.
    #[must_use]
    pub fn aliyun_with_client(
        client: Client,
        access_key_id: String,
        access_key_secret: String,
        sign_name: String,
        template_code: String,
    ) -> Self {
        Self::new(AliyunSmsTransport {
            client,
            access_key_id,
            access_key_secret,
            sign_name,
            template_code,
        })
    }

    /// Construct a Tencent Cloud SMS transport with a caller-supplied HTTP
    /// client.
    #[must_use]
    pub fn tencent_cloud_with_client(
        client: Client,
        secret_id: String,
        secret_key: String,
        sdk_app_id: String,
        sign_name: String,
        template_id: String,
    ) -> Self {
        Self::new(TencentSmsTransport {
            client,
            secret_id,
            secret_key,
            sdk_app_id,
            sign_name,
            template_id,
        })
    }

    /// Return the configured provider identifier.
    pub fn binding_key(&self) -> &'static str {
        self.inner.binding_key()
    }
    pub(super) async fn deliver(
        &self,
        to: &str,
        code: &str,
        text: &str,
    ) -> Result<(), SmsTransportError> {
        self.inner.deliver(to, code, text).await
    }
}
#[async_trait::async_trait]
impl SmsProvider for Blackhole {
    fn binding_key(&self) -> &'static str {
        "sms.blackhole"
    }
    async fn deliver(&self, _to: &str, _code: &str, _body: &str) -> Result<(), SmsTransportError> {
        tracing::warn!("An SMS was supposed to be sent but no SMS backend is configured");
        Ok(())
    }
}
#[async_trait::async_trait]
impl SmsProvider for Twilio {
    fn binding_key(&self) -> &'static str {
        "sms.twilio"
    }
    async fn deliver(&self, to: &str, _code: &str, body: &str) -> Result<(), SmsTransportError> {
        let Self {
            client,
            account_sid,
            auth_token,
            from_number,
        } = self;
        tracing::debug!(sms.transport = "sms.twilio", "Sending SMS through provider");
        let url = format!("https://api.twilio.com/2010-04-01/Accounts/{account_sid}/Messages.json");
        let credentials = BASE64.encode(format!("{account_sid}:{auth_token}"));

        let response = client
            .post(&url)
            .header("Authorization", format!("Basic {credentials}"))
            .form(&[("To", to), ("From", from_number.as_str()), ("Body", body)])
            .timeout(SMS_REQUEST_TIMEOUT)
            .send()
            .await?;

        let status = response.status();
        if !status.is_success() {
            let provider_body = response.text().await.unwrap_or_default();
            tracing::warn!(
                sms.transport = "sms.twilio",
                http.status = status.as_u16(),
                "SMS provider rejected message"
            );
            return Err(SmsTransportError::ProviderError {
                status: status.as_u16(),
                body: provider_body,
            });
        }
        tracing::debug!(sms.transport = "sms.twilio", "SMS accepted by provider");
        Ok(())
    }
}
#[async_trait::async_trait]
impl SmsProvider for HttpWebhook {
    fn binding_key(&self) -> &'static str {
        "sms.http_webhook"
    }
    async fn deliver(&self, to: &str, _code: &str, body: &str) -> Result<(), SmsTransportError> {
        let Self {
            client,
            url,
            api_key,
            from_number,
        } = self;
        tracing::debug!(
            sms.transport = "sms.http_webhook",
            "Sending SMS through provider"
        );
        let payload = serde_json::json!({
            "to": to,
            "from": from_number,
            "body": body,
        });

        let mut request = client.post(url.as_str()).json(&payload);

        if let Some(api_key) = api_key {
            request = request.header("Authorization", format!("Bearer {api_key}"));
        }

        let response = request.timeout(SMS_REQUEST_TIMEOUT).send().await?;

        let status = response.status();
        if !status.is_success() {
            let provider_body = response.text().await.unwrap_or_default();
            tracing::warn!(
                sms.transport = "sms.http_webhook",
                http.status = status.as_u16(),
                "SMS provider rejected message"
            );
            return Err(SmsTransportError::ProviderError {
                status: status.as_u16(),
                body: provider_body,
            });
        }
        tracing::debug!(
            sms.transport = "sms.http_webhook",
            "SMS accepted by provider"
        );
        Ok(())
    }
}
#[async_trait::async_trait]
impl SmsProvider for PaloudInternal {
    fn binding_key(&self) -> &'static str {
        "sms.paloud_internal"
    }
    async fn deliver(&self, to: &str, _code: &str, body: &str) -> Result<(), SmsTransportError> {
        let Self {
            client,
            url,
            key_id,
            secret,
            workspace,
        } = self;
        tracing::debug!(
            sms.transport = "sms.paloud_internal",
            "Sending SMS through provider"
        );
        let payload = serde_json::json!({
            "workspace": workspace.as_deref().filter(|value| !value.trim().is_empty()),
            "recipient": to,
            "body": body,
        });
        let body = serde_json::to_vec(&payload)?;
        let timestamp = arkret_canonical::Timestamp::now().as_second();
        let nonce = paloud_internal_nonce(timestamp);
        let signature = sign_paloud_internal_request(
            secret,
            Method::POST.as_str(),
            url.path(),
            timestamp,
            &nonce,
            &body,
        );

        let response = client
            .post(url.clone())
            .header("X-Paloud-Key-Id", key_id)
            .header("X-Paloud-Timestamp", timestamp.to_string())
            .header("X-Paloud-Nonce", nonce)
            .header("X-Paloud-Signature", signature)
            .header("Content-Type", "application/json")
            .body(body)
            .timeout(SMS_REQUEST_TIMEOUT)
            .send()
            .await?;

        let status = response.status();
        if !status.is_success() {
            let provider_body = response.text().await.unwrap_or_default();
            tracing::warn!(
                sms.transport = "sms.paloud_internal",
                http.status = status.as_u16(),
                "SMS provider rejected message"
            );
            return Err(SmsTransportError::ProviderError {
                status: status.as_u16(),
                body: provider_body,
            });
        }
        tracing::debug!(
            sms.transport = "sms.paloud_internal",
            "SMS accepted by provider"
        );
        Ok(())
    }
}
#[async_trait::async_trait]
impl SmsProvider for AliyunSmsTransport {
    fn binding_key(&self) -> &'static str {
        "sms.aliyun"
    }
    async fn deliver(&self, to: &str, code: &str, _body: &str) -> Result<(), SmsTransportError> {
        self.send(
            to,
            &std::collections::HashMap::from([("code".to_owned(), code.to_owned())]),
        )
        .await?;
        Ok(())
    }
}
#[async_trait::async_trait]
impl SmsProvider for TencentSmsTransport {
    fn binding_key(&self) -> &'static str {
        "sms.tencent_cloud"
    }
    async fn deliver(&self, to: &str, code: &str, _body: &str) -> Result<(), SmsTransportError> {
        self.send(to, &[code.to_owned()]).await?;
        Ok(())
    }
}
#[cfg(test)]
mod tests;

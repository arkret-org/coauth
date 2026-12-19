//! Synthetic canaries for the production notification failure reporting boundary.

use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, Write};
use std::sync::{Arc, Mutex};

use coauth_data::{NotificationDelivery, NotificationRequest};
use coauth_messaging::email::{EmailTransportError, MailerError, SendmailError};
use coauth_messaging::sms::SmsTransportError;
use serde_json::json;
use tracing::field::{Field, Visit};
use tracing::{Event, Subscriber};
use tracing_subscriber::layer::{Context, SubscriberExt as _};
use tracing_subscriber::{Layer, Registry};

use super::{NotificationError, record_delivery_failure};

const CODE: &str = "CODE_CANARY_732851";
const PROVIDER_BODY: &str = "PROVIDER_BODY_CANARY";
const DESTINATION: &str = "recipient-canary@example.test";

type Fields = BTreeMap<String, String>;

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<Fields>>>);

struct FieldVisitor(Fields);

impl Visit for FieldVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.0.insert(field.name().to_owned(), format!("{value:?}"));
    }

    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        let mut chain = format!("{value:?}: {value}");
        let mut source = value.source();
        while let Some(error) = source {
            chain.push_str(&format!("; {error:?}: {error}"));
            source = error.source();
        }
        self.0.insert(field.name().to_owned(), chain);
    }
}

impl<S: Subscriber> Layer<S> for Capture {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let mut visitor = FieldVisitor(BTreeMap::new());
        event.record(&mut visitor);
        self.0.lock().unwrap().push(visitor.0);
    }
}

#[derive(Clone, Default)]
struct TextWriter(Arc<Mutex<Vec<u8>>>);

impl Write for TextWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn assert_safe_failure(template: &str, error: NotificationError, code: &str, retryable: bool) {
    let channel = if template == super::TEMPLATE_SMS_VERIFICATION {
        "sms"
    } else {
        "email"
    };
    let request: NotificationRequest = serde_json::from_value(json!({
        "id": "01ARZ3NDEKTSV4RRFFQ69G5FAV",
        "template_key": template,
        "locale": "en",
        "source": {"type": "system", "source_key": "notification-canary"},
        "payload": {"code": CODE, "language": "en"},
        "status": "processing",
        "created_at": "2026-12-12T00:00:00.000Z",
        "scheduled_at": "2026-12-12T00:00:00.000Z"
    }))
    .unwrap();
    let delivery: NotificationDelivery = serde_json::from_value(json!({
        "id": "01ARZ3NDEKTSV4RRFFQ69G5FAW",
        "notification_request_id": request.id,
        "channel": channel,
        "destination": if channel == "sms" {
            json!({"type": "sms", "phone_number": DESTINATION})
        } else {
            json!({"type": "email", "email": DESTINATION})
        },
        "attempt_count": 1,
        "status": "sending",
        "created_at": "2026-12-12T00:00:00.000Z"
    }))
    .unwrap();
    let events = Capture::default();
    let text = TextWriter::default();
    let writer = text.clone();
    let subscriber = Registry::default().with(events.clone()).with(
        tracing_subscriber::fmt::layer()
            .with_ansi(false)
            .without_time()
            .with_writer(move || writer.clone()),
    );
    let failure = tracing::subscriber::with_default(subscriber, || {
        record_delivery_failure(&request, &delivery, &error)
    });

    assert_eq!(failure.code.as_deref(), Some(code));
    assert_eq!(failure.retryable, retryable);
    let events = events.0.lock().unwrap();
    assert_eq!(events.len(), 1);
    let event = &events[0];
    assert_eq!(event["notification_request.id"], request.id.to_string());
    assert_eq!(event["notification_delivery.id"], delivery.id.to_string());
    assert_eq!(event["failure.code"], format!("{code:?}"));
    assert_eq!(event["failure.retryable"], retryable.to_string());
    assert_eq!(
        event["notification_delivery.channel"],
        format!("{:?}", delivery.channel)
    );
    assert_eq!(
        event.keys().map(String::as_str).collect::<Vec<_>>(),
        vec![
            "failure.code",
            "failure.retryable",
            "message",
            "notification_delivery.channel",
            "notification_delivery.id",
            "notification_request.id",
        ]
    );
    let text = String::from_utf8(text.0.lock().unwrap().clone()).unwrap();
    assert!(text.contains("Failed to deliver notification"));
    assert!(text.contains(&request.id.to_string()));
    assert!(text.contains(&delivery.id.to_string()));
    assert!(text.contains(code));
    for output in [
        serde_json::to_string(&*events).unwrap(),
        text,
        serde_json::to_string(&failure).unwrap(),
    ] {
        for secret in [
            CODE,
            PROVIDER_BODY,
            DESTINATION,
            &request.payload.to_string(),
        ] {
            assert!(
                !output.contains(secret),
                "sensitive content in failure diagnostics"
            );
        }
    }
}

#[test]
fn verification_failures_keep_only_classification_and_correlation() {
    for status in [400, 429, 503] {
        let body = format!("{PROVIDER_BODY}: {CODE} {DESTINATION}");
        assert_safe_failure(
            super::TEMPLATE_EMAIL_VERIFICATION,
            NotificationError::Email(MailerError::Transport(EmailTransportError::ProviderError {
                status,
                code: Some(CODE.to_owned()),
                body: body.clone(),
                retryable: status != 400,
            })),
            &format!("email_provider_{status}"),
            status != 400,
        );
        assert_safe_failure(
            super::TEMPLATE_SMS_VERIFICATION,
            NotificationError::Sms(SmsTransportError::ProviderError { status, body }),
            &format!("sms_provider_{status}"),
            status != 400,
        );
    }
}

#[test]
fn nested_transport_error_is_not_exported_to_logs_or_failure_events() {
    let error = NotificationError::Email(MailerError::Transport(EmailTransportError::Sendmail(
        SendmailError::Io(io::Error::other(io::Error::other(format!(
            "{PROVIDER_BODY}: {CODE}"
        )))),
    )));
    assert_safe_failure(
        super::TEMPLATE_EMAIL_VERIFICATION,
        error,
        "email_sendmail",
        true,
    );
}

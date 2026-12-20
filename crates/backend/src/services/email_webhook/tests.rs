use super::*;

#[test]
fn parse_tracking_tag_with_equals() {
    let lookup = lookup_from_string_tags(
        &[format!("{DELIVERY_ID_TAG}=01J00000000000000000000000")],
        None,
    )
    .unwrap();

    assert!(matches!(lookup, DeliveryLookup::DeliveryId(_)));
}

#[test]
fn sendgrid_event_uses_custom_args() {
    let event = SendgridWebhookEvent {
        event_type: "delivered".to_owned(),
        sg_message_id: Some("sg_123".to_owned()),
        smtp_id: None,
        custom_args: BTreeMap::from([(
            DELIVERY_ID_TAG.to_owned(),
            "01J00000000000000000000000".to_owned(),
        )]),
        unique_args: BTreeMap::new(),
        extra: BTreeMap::new(),
    };

    let lookup = lookup_from_sendgrid_event(&event, event.provider_message_id()).unwrap();
    assert!(matches!(lookup, DeliveryLookup::DeliveryId(_)));
}

#[test]
fn brevo_event_uses_tracking_tag() {
    let lookup = lookup_from_string_tags(
        &[format!("{DELIVERY_ID_TAG}:01J00000000000000000000000")],
        Some("message-1".to_owned()),
    )
    .unwrap();

    assert!(matches!(lookup, DeliveryLookup::DeliveryId(_)));
}

#[test]
fn delivered_webhook_does_not_override_failed_delivery() {
    assert!(!should_apply_delivery_update(
        NotificationDeliveryStatus::Failed,
        Some(&webhook_failure(
            "bounce",
            "SendGrid reported that the email bounced"
        )),
        &DeliveryTerminalStatus::Delivered,
    ));
}

#[test]
fn sns_signing_cert_url_rejects_lookalike_host() {
    let error = validate_sns_signing_cert_url(
        "https://sns.evil.com/SimpleNotificationService-test.pem",
        &[String::from("https://sns.")],
    )
    .unwrap_err();

    assert!(matches!(error, Error::Unauthorized(_)));
}

#[test]
fn sns_signing_cert_url_accepts_aws_host() {
    validate_sns_signing_cert_url(
        "https://sns.us-east-1.amazonaws.com/SimpleNotificationService-test.pem",
        &[String::from("https://sns.")],
    )
    .unwrap();
}

use wiremock::matchers::{body_json, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::*;

#[tokio::test]
async fn authenticated_owner_read_replaces_observation_and_rejects_wrong_agent() {
    let server = MockServer::start().await;
    let endpoint = server.uri().parse().unwrap();
    let station = DidCoreId::new("ak:did_core:web:owner.example").unwrap();
    crate::services::station_trust::shared().insert_for_test(&endpoint, station.as_str());
    let config = ArkretConfig {
        stations: vec![coauth_config::StationConfig {
            name: "owner".into(),
            endpoint,
            internal_authority_shared_secret: Some(coauth_config::ClientSecret::Value(
                "owner-credential".into(),
            )),
            embedded_webvh_registration_bearer: None,
            trust_domain: Some("ak:trust_domain:owner.example".into()),
        }],
        ..ArkretConfig::default()
    };
    let agent = DidCoreId::new("ak:did_core:web:agent.example").unwrap();
    let controller = DidCoreId::new("ak:did_core:web:controller.example").unwrap();
    let accounts = (
        arkret_wire::AccountId::new(agent.clone(), station.clone()),
        arkret_wire::AccountId::new(controller.clone(), station),
    );
    Mock::given(method("POST"))
        .and(path("/_coland/account-authority/agent-participation/read"))
        .and(header("authorization", "Bearer owner-credential"))
        .and(body_json(&accounts))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            serde_json::json!({"agent_id":agent,"participation_entries":[],"has_more":false}),
        ))
        .expect(1)
        .mount(&server)
        .await;
    let client = reqwest::Client::new();
    assert_eq!(
        fetch_agent_participation_overlay(&client, &config, &agent, &controller)
            .await
            .unwrap(),
        serde_json::json!([])
    );
    server.reset().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            serde_json::json!({"agent_id":controller,"participation_entries":[],"has_more":false}),
        ))
        .expect(1)
        .mount(&server)
        .await;
    assert!(
        fetch_agent_participation_overlay(&client, &config, &agent, &controller)
            .await
            .is_err()
    );
    server.reset().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "agent_id": agent, "participation_entries": [], "has_more": true, "next_cursor": "another-page"
        })))
        .expect(1)
        .mount(&server)
        .await;
    assert!(
        fetch_agent_participation_overlay(&client, &config, &agent, &controller)
            .await
            .is_err()
    );
    let mut missing = config;
    missing.stations[0].internal_authority_shared_secret = None;
    assert!(
        fetch_agent_participation_overlay(&client, &missing, &agent, &controller)
            .await
            .is_err()
    );
}

use base64ct::{Base64UrlUnpadded, Encoding as _};
use rand_core::{CryptoRng, Error, RngCore};

use super::{
    mint_nonce, mint_pairing_code, parse_device_pairing_token, valid_stage_idempotency_key,
};

#[test]
fn private_pairing_uses_the_owning_stations_channel() {
    let mut config = super::super::tests::config_with_internal_authority_shared_secret("owner-key");
    let mut other = config.stations[0].clone();
    config.owning_station = Some(config.stations[0].name.clone());
    other.name = "pairing-other".to_owned();
    other.endpoint = "https://pairing-other.test/".parse().unwrap();
    other.internal_authority_shared_secret = Some("other-key".to_owned().into());
    crate::services::station_trust::shared()
        .insert_for_test(&other.endpoint, "ak:did_core:web:pairing-other.test");
    config.stations.push(other);
    let request = |token| {
        salvo::test::TestClient::get("http://localhost/")
            .add_header("authorization", format!("Bearer {token}"), true)
            .build()
    };
    assert_eq!(
        super::authenticated_pairing_station(&request("owner-key"), &config)
            .unwrap()
            .name,
        config.stations[0].name
    );
    assert!(super::authenticated_pairing_station(&request("other-key"), &config).is_err());
}

struct ZeroRng;

impl RngCore for ZeroRng {
    fn next_u32(&mut self) -> u32 {
        0
    }

    fn next_u64(&mut self) -> u64 {
        0
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        dest.fill(0);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for ZeroRng {}

#[test]
fn minted_pairing_material_uses_the_closed_wire_alphabets() {
    let mut rng = ZeroRng;
    assert_eq!(mint_pairing_code(&mut rng).as_str(), "AAAAAAAA");
    assert_eq!(
        mint_nonce(&mut rng).as_str(),
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    );
}

#[test]
fn pairing_token_accepts_only_canonical_closed_shape() {
    let canonical =
        br#"{"c":"ABCDEFGH","r":"ak:device_pairing_request:01999999-0000-7000-8000-00000000feed"}"#;
    let token = Base64UrlUnpadded::encode_string(canonical);
    let (request_id, code) = parse_device_pairing_token(&token).expect("canonical token");
    assert_eq!(
        request_id.as_str(),
        "ak:device_pairing_request:01999999-0000-7000-8000-00000000feed"
    );
    assert_eq!(code.as_str(), "ABCDEFGH");

    let noncanonical =
        br#"{"r":"ak:device_pairing_request:01999999-0000-7000-8000-00000000feed", "c":"ABCDEFGH"}"#;
    assert!(parse_device_pairing_token(&Base64UrlUnpadded::encode_string(noncanonical)).is_err());
    let extra = br#"{"c":"ABCDEFGH","r":"ak:device_pairing_request:01999999-0000-7000-8000-00000000feed","x":1}"#;
    assert!(parse_device_pairing_token(&Base64UrlUnpadded::encode_string(extra)).is_err());
}

#[test]
fn stage_idempotency_key_uses_the_registered_closed_alphabet() {
    assert!(valid_stage_idempotency_key("station:ingress_01.retry-2~x"));
    assert!(!valid_stage_idempotency_key(""));
    assert!(!valid_stage_idempotency_key("contains space"));
    assert!(!valid_stage_idempotency_key(&"a".repeat(129)));
}

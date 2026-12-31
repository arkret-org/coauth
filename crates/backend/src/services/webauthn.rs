//! Durable Passkey / WebAuthn registration and authentication.
//!
//! Ceremony state is server-side, single-use, and stored in PostgreSQL.  The
//! opaque ceremony id and a separate browser binding are both required at
//! finish time, so account hints never select the subject of a completed
//! ceremony.

use std::sync::Arc;

use arkret_canonical::Timestamp;
use coauth_storage_postgres::pool::PgPool;
use coauth_storage_postgres::webauthn::{
    CredentialRow, CredentialUpdate, NewCredential, PasskeyStore, PasskeyStoreError,
};
use jiff::SignedDuration;
use thiserror::Error;
use ulid::Ulid;
use uuid::Uuid;
use webauthn_rs::prelude::{
    CreationChallengeResponse, CredentialID, Passkey, PasskeyAuthentication, PasskeyRegistration,
    PublicKeyCredential, RegisterPublicKeyCredential, RequestChallengeResponse,
};
use webauthn_rs::{Webauthn, WebauthnBuilder};

pub type WebauthnServiceHandle = Arc<dyn WebauthnService>;

const CHALLENGE_TTL: SignedDuration = SignedDuration::from_mins(10);
const MAX_LABEL_CHARS: usize = 80;
const REGISTRATION_KIND: &str = "registration";
const AUTHENTICATION_KIND: &str = "authentication";

#[derive(Clone, Debug)]
pub struct WebauthnCredentialRecord {
    pub id: Ulid,
    pub account_id: Ulid,
    pub credential_id: Vec<u8>,
    pub public_key: Passkey,
    pub sign_count: u32,
    pub transports: Vec<String>,
    pub label: Option<String>,
    pub backup_eligible: bool,
    pub backup_state: bool,
    pub user_verified: bool,
    pub created_at: Timestamp,
    pub last_used_at: Option<Timestamp>,
    pub revoked_at: Option<Timestamp>,
}

#[derive(Clone, Debug)]
pub struct WebauthnAuthentication {
    pub account_id: Ulid,
    pub credential_record_id: Ulid,
    pub user_verified: bool,
    pub backup_eligible: bool,
    pub backup_state: bool,
}

#[derive(Debug)]
pub struct CeremonyStart<T> {
    pub id: Ulid,
    pub challenge: T,
}

#[derive(Debug, Error)]
pub enum WebauthnError {
    #[error("webauthn-rs core error: {0}")]
    Core(#[from] webauthn_rs::prelude::WebauthnError),

    #[error("storage error: {0}")]
    Storage(#[from] anyhow::Error),

    #[error("ceremony {0} is missing, expired, already consumed, or bound to another browser")]
    NoChallenge(Ulid),

    #[error("no passkeys registered for account {0}")]
    NoCredentials(Ulid),

    #[error("credential {0} not found")]
    CredentialNotFound(Ulid),

    #[error("passkey label must be at most {MAX_LABEL_CHARS} characters")]
    InvalidLabel,

    #[error("the last active passkey cannot be revoked")]
    LastCredential,

    #[error("the authenticator did not perform user verification")]
    UserVerificationRequired,

    #[error("the authenticator signature counter changed concurrently")]
    CounterConflict,

    #[error("invalid relying-party origin: {0}")]
    InvalidOrigin(String),

    #[error("credential serialisation failed: {0}")]
    Serde(#[from] serde_json::Error),
}

impl From<PasskeyStoreError> for WebauthnError {
    fn from(e: PasskeyStoreError) -> Self {
        match e {
            PasskeyStoreError::Storage(e) => Self::Storage(e),
            PasskeyStoreError::NoChallenge(id) => Self::NoChallenge(id),
            PasskeyStoreError::CredentialNotFound(id) => Self::CredentialNotFound(id),
            PasskeyStoreError::LastCredential => Self::LastCredential,
            PasskeyStoreError::CounterConflict => Self::CounterConflict,
            PasskeyStoreError::Serde(e) => Self::Serde(e),
        }
    }
}

#[async_trait::async_trait]
pub trait WebauthnService: Send + Sync {
    async fn register_start(
        &self,
        account_id: Ulid,
        username: &str,
        display_name: &str,
        binding_id: &str,
        now: Timestamp,
    ) -> Result<CeremonyStart<CreationChallengeResponse>, WebauthnError>;

    async fn register_finish(
        &self,
        ceremony_id: Ulid,
        account_id: Ulid,
        binding_id: &str,
        attestation: &RegisterPublicKeyCredential,
        label: Option<String>,
        now: Timestamp,
    ) -> Result<WebauthnCredentialRecord, WebauthnError>;

    async fn auth_start(
        &self,
        account_id: Ulid,
        binding_id: &str,
        now: Timestamp,
    ) -> Result<CeremonyStart<RequestChallengeResponse>, WebauthnError>;

    async fn auth_finish(
        &self,
        ceremony_id: Ulid,
        binding_id: &str,
        assertion: &PublicKeyCredential,
        now: Timestamp,
    ) -> Result<WebauthnAuthentication, WebauthnError>;

    async fn list(&self, account_id: Ulid) -> Result<Vec<WebauthnCredentialRecord>, WebauthnError>;

    async fn rename(
        &self,
        account_id: Ulid,
        credential_id: Ulid,
        label: Option<String>,
    ) -> Result<(), WebauthnError>;

    async fn revoke(
        &self,
        account_id: Ulid,
        credential_id: Ulid,
        now: Timestamp,
    ) -> Result<(), WebauthnError>;
}

pub struct PgWebauthnService {
    webauthn: Arc<Webauthn>,
    store: PasskeyStore,
}

impl PgWebauthnService {
    pub fn new(
        rp_id: &str,
        rp_origin: &url::Url,
        rp_name: &str,
        pool: PgPool,
    ) -> Result<Self, WebauthnError> {
        if !is_secure_webauthn_origin(rp_origin) {
            return Err(WebauthnError::InvalidOrigin(
                "WebAuthn requires HTTPS outside localhost development".to_owned(),
            ));
        }
        let builder = WebauthnBuilder::new(rp_id, rp_origin)
            .map_err(|e| WebauthnError::InvalidOrigin(e.to_string()))?
            .rp_name(rp_name);
        let webauthn = builder
            .build()
            .map_err(|e| WebauthnError::InvalidOrigin(e.to_string()))?;
        Ok(Self {
            webauthn: Arc::new(webauthn),
            store: PasskeyStore(pool),
        })
    }

    async fn load_passkeys(&self, account_id: Ulid) -> Result<Vec<Passkey>, WebauthnError> {
        self.store
            .load_credential_rows(account_id)
            .await?
            .into_iter()
            .map(|row| serde_json::from_value(row.public_key).map_err(WebauthnError::from))
            .collect()
    }

    async fn insert_ceremony<S: serde::Serialize + Sync>(
        &self,
        account_id: Ulid,
        kind: &str,
        binding_id: &str,
        state: &S,
        now: Timestamp,
    ) -> Result<Ulid, WebauthnError> {
        Ok(self
            .store
            .insert_ceremony(
                account_id,
                kind,
                binding_id,
                state,
                now,
                now + CHALLENGE_TTL,
            )
            .await?)
    }

    async fn consume_ceremony<S: serde::de::DeserializeOwned>(
        &self,
        ceremony_id: Ulid,
        kind: &str,
        binding_id: &str,
        now: Timestamp,
    ) -> Result<(Ulid, S), WebauthnError> {
        Ok(self
            .store
            .consume_ceremony(ceremony_id, kind, binding_id, now)
            .await?)
    }
}

impl TryFrom<CredentialRow> for WebauthnCredentialRecord {
    type Error = WebauthnError;
    fn try_from(row: CredentialRow) -> Result<Self, Self::Error> {
        let public_key = serde_json::from_value(row.public_key)?;
        let sign_count = u32::try_from(row.sign_count).map_err(|_| {
            WebauthnError::Storage(anyhow::anyhow!(
                "stored WebAuthn signature counter is outside the u32 range"
            ))
        })?;
        Ok(WebauthnCredentialRecord {
            id: Ulid::from(row.id),
            account_id: Ulid::from(row.account_id),
            credential_id: row.credential_id,
            public_key,
            sign_count,
            transports: row.transports,
            label: row.label,
            backup_eligible: row.backup_eligible,
            backup_state: row.backup_state,
            user_verified: row.user_verified,
            created_at: row.created_at,
            last_used_at: row.last_used_at,
            revoked_at: row.revoked_at,
        })
    }
}

fn passkey_metadata(
    public_key: &serde_json::Value,
) -> (i64, Vec<String>, Option<Uuid>, bool, bool, bool) {
    let credential = public_key.get("cred").unwrap_or(public_key);
    let counter = credential
        .get("counter")
        .and_then(serde_json::Value::as_u64)
        .and_then(|value| i64::try_from(value).ok())
        .unwrap_or_default();
    let transports = credential
        .get("transports")
        .and_then(serde_json::Value::as_array)
        .map_or_default(|values| {
            values
                .iter()
                .filter_map(serde_json::Value::as_str)
                .map(ToOwned::to_owned)
                .collect()
        });
    let backup_eligible = credential
        .get("backup_eligible")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let backup_state = credential
        .get("backup_state")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let user_verified = credential
        .get("user_verified")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let aaguid = credential
        .get("attestation")
        .and_then(|value| value.get("metadata"))
        .and_then(|value| value.get("Packed").or_else(|| value.get("Tpm")))
        .and_then(|value| value.get("aaguid"))
        .and_then(serde_json::Value::as_str)
        .and_then(|value| value.parse().ok());
    (
        counter,
        transports,
        aaguid,
        backup_eligible,
        backup_state,
        user_verified,
    )
}

fn normalize_label(label: Option<String>) -> Result<Option<String>, WebauthnError> {
    let label = label
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty());
    if label
        .as_ref()
        .is_some_and(|value| value.chars().count() > MAX_LABEL_CHARS)
    {
        return Err(WebauthnError::InvalidLabel);
    }
    Ok(label)
}

fn is_secure_webauthn_origin(origin: &url::Url) -> bool {
    origin.scheme() == "https"
        || (origin.scheme() == "http" && origin.host_str() == Some("localhost"))
}

fn counter_transition_is_valid(stored: u32, asserted: u32) -> bool {
    (stored == 0 && asserted == 0) || asserted > stored
}

#[async_trait::async_trait]
impl WebauthnService for PgWebauthnService {
    async fn register_start(
        &self,
        account_id: Ulid,
        username: &str,
        display_name: &str,
        binding_id: &str,
        now: Timestamp,
    ) -> Result<CeremonyStart<CreationChallengeResponse>, WebauthnError> {
        let existing = self.load_passkeys(account_id).await?;
        let exclude: Vec<CredentialID> = existing.iter().map(|pk| pk.cred_id().clone()).collect();
        let (challenge, state) = self.webauthn.start_passkey_registration(
            Uuid::from(account_id),
            username,
            display_name,
            (!exclude.is_empty()).then_some(exclude),
        )?;
        let id = self
            .insert_ceremony(account_id, REGISTRATION_KIND, binding_id, &state, now)
            .await?;
        Ok(CeremonyStart { id, challenge })
    }

    async fn register_finish(
        &self,
        ceremony_id: Ulid,
        account_id: Ulid,
        binding_id: &str,
        attestation: &RegisterPublicKeyCredential,
        label: Option<String>,
        now: Timestamp,
    ) -> Result<WebauthnCredentialRecord, WebauthnError> {
        let label = normalize_label(label)?;
        let (ceremony_account_id, state): (Ulid, PasskeyRegistration) = self
            .consume_ceremony(ceremony_id, REGISTRATION_KIND, binding_id, now)
            .await?;
        if ceremony_account_id != account_id {
            return Err(WebauthnError::NoChallenge(ceremony_id));
        }

        let passkey = self
            .webauthn
            .finish_passkey_registration(attestation, &state)?;

        let credential_id = passkey.cred_id().as_ref().to_vec();
        let public_key = serde_json::to_value(&passkey)?;
        let (sign_count, transports, aaguid, backup_eligible, backup_state, user_verified) =
            passkey_metadata(&public_key);
        let transports = attestation
            .response
            .transports
            .as_ref()
            .map(|values| {
                values
                    .iter()
                    .map(|value| value.as_ref().to_owned())
                    .collect()
            })
            .filter(|values: &Vec<String>| !values.is_empty())
            .unwrap_or(transports);

        self.store
            .register(NewCredential {
                account_id,
                credential_id,
                public_key,
                sign_count,
                transports,
                aaguid,
                backup_eligible,
                backup_state,
                user_verified,
                label,
                now,
            })
            .await?
            .try_into()
    }

    async fn auth_start(
        &self,
        account_id: Ulid,
        binding_id: &str,
        now: Timestamp,
    ) -> Result<CeremonyStart<RequestChallengeResponse>, WebauthnError> {
        let passkeys = self.load_passkeys(account_id).await?;
        if passkeys.is_empty() {
            return Err(WebauthnError::NoCredentials(account_id));
        }
        let (challenge, state) = self.webauthn.start_passkey_authentication(&passkeys)?;
        let id = self
            .insert_ceremony(account_id, AUTHENTICATION_KIND, binding_id, &state, now)
            .await?;
        Ok(CeremonyStart { id, challenge })
    }

    async fn auth_finish(
        &self,
        ceremony_id: Ulid,
        binding_id: &str,
        assertion: &PublicKeyCredential,
        now: Timestamp,
    ) -> Result<WebauthnAuthentication, WebauthnError> {
        let (account_id, state): (Ulid, PasskeyAuthentication) = self
            .consume_ceremony(ceremony_id, AUTHENTICATION_KIND, binding_id, now)
            .await?;
        let result = self
            .webauthn
            .finish_passkey_authentication(assertion, &state)?;
        if !result.user_verified() {
            return Err(WebauthnError::UserVerificationRequired);
        }
        let credential_id = result.cred_id().as_ref().to_vec();

        let row = self
            .store
            .authenticate(
                account_id,
                ceremony_id,
                credential_id,
                now,
                move |existing| {
                    let current_counter = u32::try_from(existing.sign_count).map_err(|_| {
                        PasskeyStoreError::Storage(anyhow::anyhow!(
                            "stored WebAuthn signature counter is outside the u32 range"
                        ))
                    })?;
                    if !counter_transition_is_valid(current_counter, result.counter()) {
                        return Err(PasskeyStoreError::CounterConflict);
                    }
                    let mut passkey: Passkey = serde_json::from_value(existing.public_key)?;
                    passkey.update_credential(&result);
                    let public_key = serde_json::to_value(&passkey)?;
                    let backup_eligible = existing.backup_eligible || result.backup_eligible();

                    Ok(CredentialUpdate {
                        public_key,
                        counter: result.counter(),
                        backup_eligible,
                        backup_state: result.backup_state(),
                        user_verified: result.user_verified(),
                    })
                },
            )
            .await?;
        Ok(WebauthnAuthentication {
            account_id,
            credential_record_id: Ulid::from(row.id),
            user_verified: row.user_verified,
            backup_eligible: row.backup_eligible,
            backup_state: row.backup_state,
        })
    }

    async fn list(&self, account_id: Ulid) -> Result<Vec<WebauthnCredentialRecord>, WebauthnError> {
        self.store
            .load_credential_rows(account_id)
            .await?
            .into_iter()
            .map(WebauthnCredentialRecord::try_from)
            .collect()
    }

    async fn rename(
        &self,
        account_id: Ulid,
        credential_id: Ulid,
        label: Option<String>,
    ) -> Result<(), WebauthnError> {
        let label = normalize_label(label)?;
        Ok(self.store.rename(account_id, credential_id, label).await?)
    }

    async fn revoke(
        &self,
        account_id: Ulid,
        credential_id: Ulid,
        now: Timestamp,
    ) -> Result<(), WebauthnError> {
        Ok(self.store.revoke(account_id, credential_id, now).await?)
    }
}

pub fn webauthn_service(
    rp_id: &str,
    rp_origin: &url::Url,
    rp_name: &str,
    pool: PgPool,
) -> Result<WebauthnServiceHandle, WebauthnError> {
    Ok(Arc::new(PgWebauthnService::new(
        rp_id, rp_origin, rp_name, pool,
    )?))
}

#[cfg(test)]
mod tests;

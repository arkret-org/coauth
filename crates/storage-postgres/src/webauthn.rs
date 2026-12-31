//! PostgreSQL ceremony consumption and atomic passkey mutations.
use arkret_canonical::Timestamp;
use diesel::QueryableByName;
use diesel::sql_types::{
    Array, BigInt, Bool, Bytea, Jsonb, Nullable, Text, Timestamptz, Uuid as DieselUuid,
};
use diesel_async::AsyncPgConnection;
use diesel_async::pooled_connection::deadpool::Pool as DieselPool;
use horme::{OptionalExtension as _, RunQueryDsl as _};
use thiserror::Error;
use ulid::Ulid;
use uuid::Uuid;

#[derive(Debug, Error)]
/// Failures during ceremony consumption or credential mutation.
pub enum PasskeyStoreError {
    #[error("passkey persistence failed")]
    /// Database operation failed.
    Storage(#[from] anyhow::Error),
    #[error("invalid ceremony")]
    /// The ceremony is absent, consumed or expired.
    NoChallenge(Ulid),
    #[error("unknown credential")]
    /// The requested credential is absent or revoked.
    CredentialNotFound(Ulid),
    #[error("last active credential")]
    /// Revocation would remove the last active credential.
    LastCredential,
    #[error("concurrent authentication")]
    /// The authenticator counter or credential state changed.
    CounterConflict,
    #[error("invalid stored credential")]
    /// Stored ceremony or credential data cannot be decoded.
    Serde(#[from] serde_json::Error),
}

/// Credential state after verification against the locked row.
pub struct CredentialUpdate {
    /// Serialized WebAuthn credential material.
    pub public_key: serde_json::Value,
    /// Updated signature counter.
    pub counter: u32,
    /// Whether the authenticator can back up this credential.
    pub backup_eligible: bool,
    /// Whether the credential is backed up.
    pub backup_state: bool,
    /// User verification flag from the assertion.
    pub user_verified: bool,
}

/// Registration material validated by the WebAuthn verifier.
pub struct NewCredential {
    /// Account owning this credential.
    pub account_id: Ulid,
    /// Opaque identifier assigned by the authenticator.
    pub credential_id: Vec<u8>,
    /// Serialized WebAuthn credential material.
    pub public_key: serde_json::Value,
    /// Last accepted signature counter.
    pub sign_count: i64,
    /// Authenticator transport hints.
    pub transports: Vec<String>,
    /// Authenticator model identifier.
    pub aaguid: Option<Uuid>,
    /// Whether the authenticator can back up this credential.
    pub backup_eligible: bool,
    /// Whether the credential is backed up.
    pub backup_state: bool,
    /// User verification flag from the assertion.
    pub user_verified: bool,
    /// Account-defined display name.
    pub label: Option<String>,
    /// Registration timestamp.
    pub now: Timestamp,
}
impl From<horme::Error> for PasskeyStoreError {
    fn from(error: horme::Error) -> Self {
        Self::Storage(anyhow::anyhow!(error))
    }
}

impl From<diesel::result::Error> for PasskeyStoreError {
    fn from(error: diesel::result::Error) -> Self {
        Self::Storage(anyhow::anyhow!(error))
    }
}

#[derive(Debug, QueryableByName)]
struct CeremonyRow {
    #[diesel(sql_type = DieselUuid)]
    account_id: Uuid,
    #[diesel(sql_type = Jsonb)]
    state: serde_json::Value,
}

#[derive(Debug, QueryableByName)]
/// Stored passkey and its authentication history.
pub struct CredentialRow {
    #[diesel(sql_type = DieselUuid)]
    /// Internal credential identifier.
    pub id: Uuid,
    #[diesel(sql_type = DieselUuid)]
    /// Account owning this credential.
    pub account_id: Uuid,
    #[diesel(sql_type = Bytea)]
    /// Opaque identifier assigned by the authenticator.
    pub credential_id: Vec<u8>,
    #[diesel(sql_type = Jsonb)]
    /// Serialized WebAuthn credential material.
    pub public_key: serde_json::Value,
    #[diesel(sql_type = BigInt)]
    /// Last accepted signature counter.
    pub sign_count: i64,
    #[diesel(sql_type = Array<Text>)]
    /// Authenticator transport hints.
    pub transports: Vec<String>,
    #[diesel(sql_type = Nullable<Text>)]
    /// Account-defined display name.
    pub label: Option<String>,
    #[diesel(sql_type = Bool)]
    /// Whether the authenticator can back up this credential.
    pub backup_eligible: bool,
    #[diesel(sql_type = Bool)]
    /// Whether the credential is backed up.
    pub backup_state: bool,
    #[diesel(sql_type = Bool)]
    /// User verification flag from the assertion.
    pub user_verified: bool,
    #[diesel(sql_type = Timestamptz)]
    /// Time of registration.
    pub created_at: Timestamp,
    #[diesel(sql_type = Nullable<Timestamptz>)]
    /// Last successful authentication.
    pub last_used_at: Option<Timestamp>,
    #[diesel(sql_type = Nullable<Timestamptz>)]
    /// Time of revocation.
    pub revoked_at: Option<Timestamp>,
}

#[derive(QueryableByName)]
struct CredentialCounts {
    #[diesel(sql_type = BigInt)]
    active_count: i64,
    #[diesel(sql_type = BigInt)]
    target_count: i64,
}

#[derive(QueryableByName)]
struct AdvisoryLockRow {
    #[diesel(sql_type = Text)]
    _locked: String,
}

/// PostgreSQL adapter for single-use ceremonies and passkeys.
pub struct PasskeyStore(
    /// Shared application connection pool.
    pub DieselPool<AsyncPgConnection>,
);
impl PasskeyStore {
    fn connection(&self) -> crate::pool::PgConnection {
        crate::pool::queries(&self.0)
    }

    /// Read credentials belonging to an account.
    pub async fn load_credential_rows(
        &self,
        account_id: Ulid,
    ) -> Result<Vec<CredentialRow>, PasskeyStoreError> {
        let mut conn = self.connection();
        diesel::sql_query(
            r"
            SELECT id, account_id, credential_id, public_key, sign_count,
                   transports, label, backup_eligible, backup_state, user_verified,
                   created_at, last_used_at, revoked_at
            FROM webauthn_credentials
            WHERE account_id = $1 AND revoked_at IS NULL
            ORDER BY created_at DESC
            ",
        )
        .bind::<DieselUuid, _>(Uuid::from(account_id))
        .get_results::<CredentialRow>(&mut conn)
        .await
        .map_err(|e| PasskeyStoreError::Storage(anyhow::anyhow!(e)))
    }

    /// Record a new expiring ceremony.
    pub async fn insert_ceremony<S: serde::Serialize + Sync>(
        &self,
        account_id: Ulid,
        kind: &str,
        binding_id: &str,
        state: &S,
        now: Timestamp,
        expires_at: Timestamp,
    ) -> Result<Ulid, PasskeyStoreError> {
        let id = Uuid::now_v7();

        let state = serde_json::to_value(state)?;
        let mut conn = self.connection();

        diesel::sql_query("DELETE FROM webauthn_ceremonies WHERE expires_at <= $1")
            .bind::<Timestamptz, _>(now)
            .execute(&mut conn)
            .await
            .map_err(|e| PasskeyStoreError::Storage(anyhow::anyhow!(e)))?;

        diesel::sql_query(
            r"
            INSERT INTO webauthn_ceremonies
                (id, account_id, kind, binding_id, state, created_at, expires_at)
            VALUES ($1, $2, $3, $4, $5, $6, $7)
            ",
        )
        .bind::<DieselUuid, _>(id)
        .bind::<DieselUuid, _>(Uuid::from(account_id))
        .bind::<Text, _>(kind)
        .bind::<Text, _>(binding_id)
        .bind::<Jsonb, _>(state)
        .bind::<Timestamptz, _>(now)
        .bind::<Timestamptz, _>(expires_at)
        .execute(&mut conn)
        .await
        .map_err(|e| PasskeyStoreError::Storage(anyhow::anyhow!(e)))?;

        Ok(Ulid::from(id))
    }

    /// Consume an active ceremony once, before proof verification.
    pub async fn consume_ceremony<S: serde::de::DeserializeOwned>(
        &self,
        ceremony_id: Ulid,
        kind: &str,
        binding_id: &str,
        now: Timestamp,
    ) -> Result<(Ulid, S), PasskeyStoreError> {
        let mut conn = self.connection();
        let row = diesel::sql_query(
            r"
            DELETE FROM webauthn_ceremonies
            WHERE id = $1
              AND kind = $2
              AND binding_id = $3
              AND expires_at > $4
            RETURNING account_id, state
            ",
        )
        .bind::<DieselUuid, _>(Uuid::from(ceremony_id))
        .bind::<Text, _>(kind)
        .bind::<Text, _>(binding_id)
        .bind::<Timestamptz, _>(now)
        .get_result::<CeremonyRow>(&mut conn)
        .await
        .optional()
        .map_err(|e| PasskeyStoreError::Storage(anyhow::anyhow!(e)))?
        .ok_or(PasskeyStoreError::NoChallenge(ceremony_id))?;

        Ok((
            Ulid::from(row.account_id),
            serde_json::from_value(row.state)?,
        ))
    }
    /// Persist an accepted registration.
    pub async fn register(
        &self,
        credential: NewCredential,
    ) -> Result<CredentialRow, PasskeyStoreError> {
        let NewCredential {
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
        } = credential;
        let id = Uuid::now_v7();
        let mut conn = self.connection();
        let row = diesel::sql_query(
            r"
            INSERT INTO webauthn_credentials (
                id, account_id, credential_id, public_key, sign_count,
                transports, aaguid, backup_eligible, backup_state,
                user_verified, label, created_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
            RETURNING id, account_id, credential_id, public_key, sign_count,
                      transports, label, backup_eligible, backup_state, user_verified,
                      created_at, last_used_at, revoked_at
            ",
        )
        .bind::<DieselUuid, _>(id)
        .bind::<DieselUuid, _>(Uuid::from(account_id))
        .bind::<Bytea, _>(credential_id)
        .bind::<Jsonb, _>(public_key)
        .bind::<BigInt, _>(sign_count)
        .bind::<Array<Text>, _>(transports)
        .bind::<Nullable<DieselUuid>, _>(aaguid)
        .bind::<Bool, _>(backup_eligible)
        .bind::<Bool, _>(backup_state)
        .bind::<Bool, _>(user_verified)
        .bind::<Nullable<Text>, _>(label)
        .bind::<Timestamptz, _>(now)
        .get_result::<CredentialRow>(&mut conn)
        .await
        .map_err(|e| PasskeyStoreError::Storage(anyhow::anyhow!(e)))?;

        Ok(row)
    }

    /// Lock the credential, validate its current state and atomically apply the assertion.
    pub async fn authenticate<F>(
        &self,
        account_id: Ulid,
        ceremony_id: Ulid,
        credential_id: Vec<u8>,
        now: Timestamp,
        update: F,
    ) -> Result<CredentialRow, PasskeyStoreError>
    where
        F: FnOnce(CredentialRow) -> Result<CredentialUpdate, PasskeyStoreError> + Send,
    {
        let mut conn = self.connection();
        horme::transaction(&mut conn, async move |conn| {
            // Lock the current credential projection before comparing the
            // authenticator counter. Ceremony state may be older than a
            // concurrently completed assertion, so verification against
            // ceremony state alone is insufficient to prevent rollback.
            let existing = diesel::sql_query(
                r"
                    SELECT id, account_id, credential_id, public_key, sign_count,
                           transports, label, backup_eligible, backup_state, user_verified,
                           created_at, last_used_at, revoked_at
                    FROM webauthn_credentials
                    WHERE account_id = $1
                      AND credential_id = $2
                      AND revoked_at IS NULL
                    FOR UPDATE
                    ",
            )
            .bind::<DieselUuid, _>(Uuid::from(account_id))
            .bind::<Bytea, _>(credential_id.clone())
            .get_result::<CredentialRow>(conn)
            .await
            .optional()
            .map_err(|e| PasskeyStoreError::Storage(anyhow::anyhow!(e)))?
            .ok_or(PasskeyStoreError::NoChallenge(ceremony_id))?;

            let previous = existing.sign_count;
            let CredentialUpdate {
                public_key,
                counter,
                backup_eligible,
                backup_state,
                user_verified,
            } = update(existing)?;
            let row = diesel::sql_query(
                r"
                    UPDATE webauthn_credentials
                    SET public_key = $3,
                        sign_count = $4,
                        backup_eligible = $5,
                        backup_state = $6,
                        user_verified = $7,
                        last_used_at = GREATEST(COALESCE(last_used_at, $8), $8)
                    WHERE account_id = $1
                      AND credential_id = $2
                      AND revoked_at IS NULL
                      AND sign_count = $9
                    RETURNING id, account_id, credential_id, public_key, sign_count,
                              transports, label, backup_eligible, backup_state, user_verified,
                              created_at, last_used_at, revoked_at
                    ",
            )
            .bind::<DieselUuid, _>(Uuid::from(account_id))
            .bind::<Bytea, _>(credential_id)
            .bind::<Jsonb, _>(public_key)
            .bind::<BigInt, _>(i64::from(counter))
            .bind::<Bool, _>(backup_eligible)
            .bind::<Bool, _>(backup_state)
            .bind::<Bool, _>(user_verified)
            .bind::<Timestamptz, _>(now)
            .bind::<BigInt, _>(previous)
            .get_result::<CredentialRow>(conn)
            .await
            .optional()
            .map_err(|e| PasskeyStoreError::Storage(anyhow::anyhow!(e)))?
            .ok_or(PasskeyStoreError::CounterConflict)?;

            Ok(row)
        })
        .await
    }
    /// Change the display label of an active credential.
    pub async fn rename(
        &self,
        account_id: Ulid,
        credential_id: Ulid,
        label: Option<String>,
    ) -> Result<(), PasskeyStoreError> {
        let mut conn = self.connection();
        let affected = diesel::sql_query(
            r"
            UPDATE webauthn_credentials
            SET label = $3
            WHERE account_id = $1 AND id = $2 AND revoked_at IS NULL
            ",
        )
        .bind::<DieselUuid, _>(Uuid::from(account_id))
        .bind::<DieselUuid, _>(Uuid::from(credential_id))
        .bind::<Nullable<Text>, _>(label)
        .execute(&mut conn)
        .await
        .map_err(|e| PasskeyStoreError::Storage(anyhow::anyhow!(e)))?;
        if affected == 0 {
            return Err(PasskeyStoreError::CredentialNotFound(credential_id));
        }
        Ok(())
    }

    /// Revoke a credential while retaining another active login method.
    pub async fn revoke(
        &self,
        account_id: Ulid,
        credential_id: Ulid,
        now: Timestamp,
    ) -> Result<(), PasskeyStoreError> {
        let mut conn = self.connection();
        horme::transaction(&mut conn, async move |conn| {
            diesel::sql_query(
                "SELECT pg_advisory_xact_lock(
                            hashtextextended(CAST($1 AS text), 0)
                         )::text AS _locked",
            )
            .bind::<DieselUuid, _>(Uuid::from(account_id))
            .get_result::<AdvisoryLockRow>(conn)
            .await
            .map_err(|e| PasskeyStoreError::Storage(anyhow::anyhow!(e)))?;

            let counts = diesel::sql_query(
                r"
                    SELECT COUNT(*) AS active_count,
                           COUNT(*) FILTER (WHERE id = $2) AS target_count
                    FROM webauthn_credentials
                    WHERE account_id = $1 AND revoked_at IS NULL
                    ",
            )
            .bind::<DieselUuid, _>(Uuid::from(account_id))
            .bind::<DieselUuid, _>(Uuid::from(credential_id))
            .get_result::<CredentialCounts>(conn)
            .await
            .map_err(|e| PasskeyStoreError::Storage(anyhow::anyhow!(e)))?;
            if counts.target_count == 0 {
                return Err(PasskeyStoreError::CredentialNotFound(credential_id));
            }
            if counts.active_count <= 1 {
                return Err(PasskeyStoreError::LastCredential);
            }

            diesel::sql_query(
                r"
                    UPDATE webauthn_credentials
                    SET revoked_at = $3
                    WHERE account_id = $1 AND id = $2 AND revoked_at IS NULL
                    ",
            )
            .bind::<DieselUuid, _>(Uuid::from(account_id))
            .bind::<DieselUuid, _>(Uuid::from(credential_id))
            .bind::<Timestamptz, _>(now)
            .execute(conn)
            .await
            .map_err(|e| PasskeyStoreError::Storage(anyhow::anyhow!(e)))?;
            Ok(())
        })
        .await
    }
}

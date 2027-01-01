//! What only clients keep: users' clients in `auth_clients`, and the assertions of their keys already
//! used in `auth_client_assertions`, which no other method's store reads.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::Row;
use sqlx::sqlite::SqliteRow;
use sqlx::types::Json as SqlJson;
use uuid::Uuid;

use super::audit::record;
use super::users::{is_there, user};
use super::{SqliteStore, at, at_or_never, failed, micros};
use crate::core::audit::AuditEntry;
use crate::core::error::StoreError;
use crate::core::model::User;
use crate::methods::clients::store::{Added, Assertion, Client, ClientStore, Credential, Found, NewClient};
use crate::store::trace;

macro_rules! columns {
    () => {
        "id, user_id, name, scope, public_key, issuer, subject, created_at, expires_at, revoked_at, used_at"
    };
}

fn client_of(row: &SqliteRow) -> Result<Client, sqlx::Error> {
    let public_key: Option<SqlJson<Value>> = row.try_get("public_key")?;
    let issued: (Option<String>, Option<String>) = (row.try_get("issuer")?, row.try_get("subject")?);
    let credential = match (public_key, issued) {
        (Some(SqlJson(jwk)), _) => Credential::Key(jwk),
        (None, (Some(issuer), Some(subject))) => Credential::Issued { issuer, subject },
        _ => return Err(sqlx::Error::Decode("a client proves itself by nothing".into())),
    };
    let scope: String = row.try_get("scope")?;
    Ok(Client {
        id: row.try_get("id")?,
        user_id: row.try_get("user_id")?,
        name: row.try_get("name")?,
        scope: scope
            .split(' ')
            .filter(|word| !word.is_empty())
            .map(str::to_owned)
            .collect(),
        credential,
        created_at: at(row, "created_at")?,
        expires_at: at_or_never(row, "expires_at")?,
        revoked_at: at_or_never(row, "revoked_at")?,
        used_at: at_or_never(row, "used_at")?,
    })
}

#[async_trait]
impl ClientStore for SqliteStore {
    async fn add_client(
        &self,
        user_id: Uuid,
        new: &NewClient,
        most: u32,
        now: DateTime<Utc>,
        entry: AuditEntry,
    ) -> Result<Added, StoreError> {
        let mut tx = self.write().await.map_err(failed)?;
        // Under the write lock, as the user's deletion is.
        if !is_there(&mut tx, user_id).await.map_err(failed)? {
            return Ok(Added::NoUser);
        }
        // Counted with the user's row held: of requests at once, none adds one more than `most`.
        let held: i64 =
            trace::query_scalar("SELECT count(*) FROM auth_clients WHERE user_id = $1 AND revoked_at IS NULL")
                .bind(user_id)
                .fetch_one(&mut *tx)
                .await
                .map_err(failed)?;
        if held >= i64::from(most) {
            return Ok(Added::Full);
        }
        let (public_key, issuer, subject) = match &new.credential {
            Credential::Key(jwk) => (Some(SqlJson(jwk)), None, None),
            Credential::Issued { issuer, subject } => (None, Some(issuer), Some(subject)),
        };
        let row = trace::query(concat!(
            "INSERT INTO auth_clients (id, user_id, name, scope, public_key, issuer, subject, created_at, \
             expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING ",
            columns!()
        ))
        .bind(new.id)
        .bind(user_id)
        .bind(&new.name)
        .bind(new.scope.join(" "))
        .bind(public_key)
        .bind(issuer)
        .bind(subject)
        .bind(micros(now))
        .bind(new.expires_at.map(micros))
        .fetch_one(&mut *tx)
        .await
        .map_err(failed)?;
        let client = client_of(&row).map_err(failed)?;
        record(&mut *tx, &entry).await.map_err(failed)?;
        tx.commit().await.map_err(failed)?;
        Ok(Added::Client(client))
    }

    async fn clients(&self, user_id: Uuid) -> Result<Vec<Client>, StoreError> {
        let rows = trace::query(concat!(
            "SELECT ",
            columns!(),
            " FROM auth_clients WHERE user_id = $1 AND revoked_at IS NULL ORDER BY created_at, id"
        ))
        .bind(user_id)
        .fetch_all(self.reads())
        .await
        .map_err(failed)?;
        rows.iter()
            .map(client_of)
            .collect::<Result<_, sqlx::Error>>()
            .map_err(failed)
    }

    async fn client(&self, id: Uuid) -> Result<Option<Found>, StoreError> {
        let mut reader = self.reader().await.map_err(failed)?;
        let row = trace::query(concat!("SELECT ", columns!(), " FROM auth_clients WHERE id = $1"))
            .bind(id)
            .fetch_optional(&mut reader)
            .await
            .map_err(failed)?;
        let client = row.as_ref().map(client_of).transpose().map_err(failed)?;
        // Of a client nobody has too, the user is asked for: a statement less would tell, by the time it
        // takes, that there is no such client.
        let owner = client.as_ref().map(|client| client.user_id).unwrap_or_default();
        let user = user(&mut reader, owner).await.map_err(failed)?;
        Ok(client.zip(user).map(|(client, user)| Found { client, user }))
    }

    async fn revoke_client(
        &self,
        user_id: Uuid,
        id: Uuid,
        now: DateTime<Utc>,
        entry: AuditEntry,
    ) -> Result<Option<Client>, StoreError> {
        let mut tx = self.write().await.map_err(failed)?;
        // Of two revocations at once, the second finds the client revoked.
        let row = trace::query(concat!(
            "UPDATE auth_clients SET revoked_at = $3 WHERE id = $2 AND user_id = $1 AND revoked_at IS NULL \
             RETURNING ",
            columns!()
        ))
        .bind(user_id)
        .bind(id)
        .bind(micros(now))
        .fetch_optional(&mut *tx)
        .await
        .map_err(failed)?;
        let Some(row) = row else { return Ok(None) };
        let client = client_of(&row).map_err(failed)?;
        record(&mut *tx, &entry).await.map_err(failed)?;
        tx.commit().await.map_err(failed)?;
        Ok(Some(client))
    }

    async fn use_client(
        &self,
        id: Uuid,
        assertion: Option<&Assertion>,
        now: DateTime<Utc>,
        stamp_before: DateTime<Utc>,
        entry: AuditEntry,
    ) -> Result<Option<User>, StoreError> {
        let mut tx = self.write().await.map_err(failed)?;
        // Under the write lock: a revocation at the same moment waits, or is seen. Whatever is found
        // gone below, the transaction is dropped, and nothing is used up.
        let owner: Option<Uuid> = trace::query_scalar(
            "SELECT user_id FROM auth_clients WHERE id = $1 AND revoked_at IS NULL \
             AND (expires_at IS NULL OR expires_at > $2)",
        )
        .bind(id)
        .bind(micros(now))
        .fetch_optional(&mut *tx)
        .await
        .map_err(failed)?;
        let Some(owner) = owner else { return Ok(None) };
        if let Some(assertion) = assertion {
            // The single use: of two requests with one assertion, the second finds its `jti` kept.
            let kept = trace::query(
                "INSERT INTO auth_client_assertions (client_id, jti_hash, expires_at) VALUES ($1, $2, $3) \
                 ON CONFLICT DO NOTHING",
            )
            .bind(id)
            .bind(assertion.jti_hash.expose())
            .bind(micros(assertion.expires_at))
            .execute(&mut *tx)
            .await
            .map_err(failed)?;
            if kept.rows_affected() == 0 {
                return Ok(None);
            }
        }
        trace::query("UPDATE auth_clients SET used_at = $2 WHERE id = $1 AND (used_at IS NULL OR used_at < $3)")
            .bind(id)
            .bind(micros(now))
            .bind(micros(stamp_before))
            .execute(&mut *tx)
            .await
            .map_err(failed)?;
        // A user banned since the proof was checked gets nothing, and nothing is used up.
        let used = user(&mut *tx, owner).await.map_err(failed)?;
        let Some(used) = used.filter(|user| !user.is_banned(now)) else {
            return Ok(None);
        };
        record(&mut *tx, &entry).await.map_err(failed)?;
        tx.commit().await.map_err(failed)?;
        Ok(Some(used))
    }

    async fn delete_expired_clients(&self, before: DateTime<Utc>, limit: u32) -> Result<u64, StoreError> {
        let turn = self.turn().await.map_err(failed)?;
        let deleted = trace::query(
            "DELETE FROM auth_clients WHERE id IN (SELECT id FROM auth_clients \
             WHERE revoked_at < $1 OR expires_at < $1 LIMIT $2)",
        )
        .bind(micros(before))
        .bind(i64::from(limit))
        .execute(&turn)
        .await;
        Ok(deleted.map_err(failed)?.rows_affected())
    }

    async fn delete_expired_assertions(&self, before: DateTime<Utc>, limit: u32) -> Result<u64, StoreError> {
        let turn = self.turn().await.map_err(failed)?;
        let deleted = trace::query(
            "DELETE FROM auth_client_assertions WHERE rowid IN (SELECT rowid FROM auth_client_assertions \
             WHERE expires_at < $1 LIMIT $2)",
        )
        .bind(micros(before))
        .bind(i64::from(limit))
        .execute(&turn)
        .await;
        Ok(deleted.map_err(failed)?.rows_affected())
    }
}

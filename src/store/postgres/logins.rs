//! The logins, in `users` with an e-mail identity each in `identities`.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use super::{INSTANCE, PgStore, failed};
use crate::core::error::StoreError;
use crate::core::model::{Identity, Json, User};
use crate::store::{Logins, NewUser, UserChange};

// A login's columns, with the ones the schema leaves nullable read as empty.
macro_rules! user_columns {
    () => {
        "id, COALESCE(aud, '') AS aud, COALESCE(role, '') AS role, COALESCE(email, '') AS email, \
         email_confirmed_at, invited_at, COALESCE(phone, '') AS phone, confirmation_sent_at, confirmed_at, \
         recovery_sent_at, last_sign_in_at, raw_app_meta_data, raw_user_meta_data, \
         COALESCE(created_at, 'epoch') AS created_at, COALESCE(updated_at, 'epoch') AS updated_at, banned_until, \
         is_anonymous"
    };
}

fn object(value: Option<Value>) -> Json {
    match value {
        Some(Value::Object(object)) => object,
        _ => Json::new(),
    }
}

fn user_of(row: &sqlx::postgres::PgRow) -> Result<User, sqlx::Error> {
    Ok(User {
        id: row.try_get("id")?,
        aud: row.try_get("aud")?,
        role: row.try_get("role")?,
        email: row.try_get("email")?,
        email_confirmed_at: row.try_get("email_confirmed_at")?,
        invited_at: row.try_get("invited_at")?,
        phone: row.try_get("phone")?,
        confirmation_sent_at: row.try_get("confirmation_sent_at")?,
        confirmed_at: row.try_get("confirmed_at")?,
        recovery_sent_at: row.try_get("recovery_sent_at")?,
        last_sign_in_at: row.try_get("last_sign_in_at")?,
        app_metadata: object(row.try_get("raw_app_meta_data")?),
        user_metadata: object(row.try_get("raw_user_meta_data")?),
        identities: None,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
        banned_until: row.try_get("banned_until")?,
        is_anonymous: row.try_get("is_anonymous")?,
    })
}
pub(super) async fn user(connection: &mut PgConnection, id: Uuid) -> Result<Option<User>, sqlx::Error> {
    let row = sqlx::query(concat!("SELECT ", user_columns!(), " FROM users WHERE id = $1"))
        .bind(id)
        .fetch_optional(&mut *connection)
        .await?;
    let Some(row) = row else { return Ok(None) };
    let mut user = user_of(&row)?;
    let rows = sqlx::query(
        "SELECT id, provider_id, user_id, identity_data, provider, last_sign_in_at, \
         COALESCE(created_at, 'epoch') AS created_at, COALESCE(updated_at, 'epoch') AS updated_at, email \
         FROM identities WHERE user_id = $1 ORDER BY created_at",
    )
    .bind(id)
    .fetch_all(&mut *connection)
    .await?;
    let identity = |row: &sqlx::postgres::PgRow| -> Result<Identity, sqlx::Error> {
        Ok(Identity {
            identity_id: row.try_get("id")?,
            id: row.try_get("provider_id")?,
            user_id: row.try_get("user_id")?,
            identity_data: object(row.try_get("identity_data")?),
            provider: row.try_get("provider")?,
            last_sign_in_at: row.try_get("last_sign_in_at")?,
            created_at: row.try_get("created_at")?,
            updated_at: row.try_get("updated_at")?,
            email: row.try_get("email")?,
        })
    };
    user.identities = Some(rows.iter().map(identity).collect::<Result<_, _>>()?);
    Ok(Some(user))
}

/// A login confirmed: the address confirmed, the metadata saying so, the pending tokens gone.
pub(super) async fn confirm(connection: &mut PgConnection, id: Uuid, now: DateTime<Utc>) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE users SET confirmation_token = '', email_confirmed_at = $2, updated_at = $2, \
         raw_user_meta_data = COALESCE(raw_user_meta_data, '{}'::jsonb) || '{\"email_verified\": true}'::jsonb \
         WHERE id = $1",
    )
    .bind(id)
    .bind(now)
    .execute(&mut *connection)
    .await?;
    sqlx::query("DELETE FROM one_time_tokens WHERE user_id = $1")
        .bind(id)
        .execute(&mut *connection)
        .await?;
    Ok(())
}

/// A metadata change as two parts: the keys to set, and the keys (sent as `null`) to remove.
fn split(patch: Json) -> (Value, Vec<String>) {
    let (remove, set): (Vec<_>, Vec<_>) = patch.into_iter().partition(|(_, value)| value.is_null());
    (
        Value::Object(set.into_iter().collect()),
        remove.into_iter().map(|(key, _)| key).collect(),
    )
}
#[async_trait]
impl Logins for PgStore {
    async fn user_by_id(&self, id: Uuid) -> Result<Option<User>, StoreError> {
        let mut connection = self.pool.acquire().await.map_err(failed)?;
        user(&mut connection, id).await.map_err(failed)
    }

    async fn user_by_email(&self, email: &str, aud: &str) -> Result<Option<User>, StoreError> {
        let mut connection = self.pool.acquire().await.map_err(failed)?;
        let id: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM users WHERE instance_id = $1 AND LOWER(email) = $2 AND aud = $3 AND is_sso_user = false",
        )
        .bind(INSTANCE)
        .bind(email)
        .bind(aud)
        .fetch_optional(&mut *connection)
        .await
        .map_err(failed)?;
        match id {
            Some(id) => user(&mut connection, id).await.map_err(failed),
            None => Ok(None),
        }
    }

    async fn list_users(&self, aud: &str, page: u64, per_page: u64) -> Result<Vec<User>, StoreError> {
        let (limit, offset) = (
            per_page.min(i64::MAX as u64) as i64,
            (page.saturating_sub(1)).saturating_mul(per_page),
        );
        let rows = sqlx::query(concat!(
            "SELECT ",
            user_columns!(),
            " FROM users WHERE instance_id = $1 AND aud = $2 ORDER BY created_at DESC LIMIT $3 OFFSET $4"
        ))
        .bind(INSTANCE)
        .bind(aud)
        .bind(limit)
        .bind(offset.min(i64::MAX as u64) as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(failed)?;
        rows.iter().map(user_of).collect::<Result<_, _>>().map_err(failed)
    }

    async fn create_user(&self, new: NewUser, now: DateTime<Utc>) -> Result<Option<User>, StoreError> {
        let mut tx = self.pool.begin().await.map_err(failed)?;
        let taken: Option<i32> = sqlx::query_scalar(
            "SELECT 1 FROM users WHERE LOWER(email) = $1 AND aud = $2 AND is_sso_user = false \
             UNION ALL SELECT 1 FROM identities i JOIN users u ON u.id = i.user_id WHERE i.email = $1 AND u.aud = $2 \
             LIMIT 1",
        )
        .bind(&new.email)
        .bind(&new.aud)
        .fetch_optional(&mut *tx)
        .await
        .map_err(failed)?;
        if taken.is_some() {
            return Ok(None);
        }
        // The token columns are written empty, not NULL.
        let inserted = sqlx::query(
            "INSERT INTO users (instance_id, id, aud, role, email, encrypted_password, confirmation_token, \
             recovery_token, email_change_token_new, email_change, raw_app_meta_data, raw_user_meta_data, \
             created_at, updated_at, banned_until) \
             VALUES ($1, $2, $3, $4, $5, '', '', '', '', '', $6, $7, $8, $8, $9)",
        )
        .bind(INSTANCE)
        .bind(new.id)
        .bind(&new.aud)
        .bind(new.role.trim())
        .bind(&new.email)
        .bind(Value::Object(new.app_metadata))
        .bind(Value::Object(new.user_metadata))
        .bind(now)
        .bind(new.banned_until)
        .execute(&mut *tx)
        .await;
        match inserted.map_err(failed) {
            // Two requests for one address at once: the unique index decides.
            Err(StoreError::Database(error)) if error.code == "23505" => return Ok(None),
            other => other?,
        };
        let identity_data =
            json!({"sub": new.id.to_string(), "email": new.email, "email_verified": false, "phone_verified": false});
        sqlx::query(
            "INSERT INTO identities (provider_id, user_id, identity_data, provider, last_sign_in_at, created_at, \
             updated_at) VALUES ($1, $2, $3, 'email', $4, $4, $4)",
        )
        .bind(new.id.to_string())
        .bind(new.id)
        .bind(identity_data)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(failed)?;
        if new.confirmed {
            confirm(&mut tx, new.id, now).await.map_err(failed)?;
        }
        let created = user(&mut tx, new.id).await.map_err(failed)?;
        tx.commit().await.map_err(failed)?;
        Ok(created)
    }

    async fn update_user(&self, id: Uuid, change: UserChange, now: DateTime<Utc>) -> Result<Option<User>, StoreError> {
        let mut tx = self.pool.begin().await.map_err(failed)?;
        let found: Option<Uuid> = sqlx::query_scalar("SELECT id FROM users WHERE id = $1 FOR UPDATE")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(failed)?;
        if found.is_none() {
            return Ok(None);
        }
        // Each part its own statement, naming only its column: a trigger on a column fires when that
        // column is written.
        if let Some(role) = change.role {
            sqlx::query("UPDATE users SET role = $2, updated_at = $3 WHERE id = $1")
                .bind(id)
                .bind(role.trim())
                .bind(now)
                .execute(&mut *tx)
                .await
                .map_err(failed)?;
        }
        if change.confirm {
            confirm(&mut tx, id, now).await.map_err(failed)?;
        }
        if let Some(patch) = change.app_metadata {
            let (set, remove) = split(patch);
            sqlx::query(
                "UPDATE users SET raw_app_meta_data = (COALESCE(raw_app_meta_data, '{}'::jsonb) || $2) - $3::text[], \
                 updated_at = $4 WHERE id = $1",
            )
            .bind(id)
            .bind(set)
            .bind(remove)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(failed)?;
        }
        if let Some(patch) = change.user_metadata {
            let (set, remove) = split(patch);
            sqlx::query(
                "UPDATE users SET raw_user_meta_data = (COALESCE(raw_user_meta_data, '{}'::jsonb) || $2) - $3::text[], \
                 updated_at = $4 WHERE id = $1",
            )
            .bind(id)
            .bind(set)
            .bind(remove)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(failed)?;
        }
        if let Some(banned_until) = change.banned_until {
            sqlx::query("UPDATE users SET banned_until = $2, updated_at = $3 WHERE id = $1")
                .bind(id)
                .bind(banned_until)
                .bind(now)
                .execute(&mut *tx)
                .await
                .map_err(failed)?;
        }
        let updated = user(&mut tx, id).await.map_err(failed)?;
        tx.commit().await.map_err(failed)?;
        Ok(updated)
    }

    async fn delete_user(&self, id: Uuid) -> Result<bool, StoreError> {
        let deleted = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await;
        Ok(deleted.map_err(failed)?.rows_affected() > 0)
    }
}

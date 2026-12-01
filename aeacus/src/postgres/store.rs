//! The store on the `auth` schema's tables. Every statement takes its parameters bound; none is built from a request's text.

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use serde_json::{Value, json};
use sqlx::postgres::PgDatabaseError;
use sqlx::{PgConnection, PgPool, Row};
use uuid::Uuid;

use crate::audit::AuditEntry;
use crate::error::{DatabaseError, StoreError};
use crate::model::{AmrEntry, Identity, Json, User};
use crate::ports::{
    AfterLink, CodeAttempt, Expired, FlowState, LinkKind, NewFlow, NewSession, NewUser, Redeemed, RefreshTokenOwner,
    Rotation, SignOutScope, Store, UserChange,
};
use crate::secret::Secret;

/// The one instance: the `instance_id` of every row it writes.
const INSTANCE: Uuid = Uuid::nil();

#[derive(Debug, Clone)]
pub struct PgStore {
    pool: PgPool,
}

impl PgStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn failed(error: sqlx::Error) -> StoreError {
    let Some(database) = error.as_database_error() else {
        return StoreError::Other(error.to_string());
    };
    let postgres = database.try_downcast_ref::<PgDatabaseError>();
    StoreError::Database(DatabaseError {
        code: database.code().unwrap_or_default().into_owned(),
        message: database.message().to_owned(),
        detail: postgres.and_then(PgDatabaseError::detail).map(str::to_owned),
        hint: postgres.and_then(PgDatabaseError::hint).map(str::to_owned),
    })
}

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

async fn user(connection: &mut PgConnection, id: Uuid) -> Result<Option<User>, sqlx::Error> {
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

fn token_type(kind: LinkKind) -> &'static str {
    match kind {
        LinkKind::Recovery => "recovery_token",
        LinkKind::Confirmation => "confirmation_token",
    }
}

/// A session with its first refresh token and how it was authenticated.
async fn create_session(
    connection: &mut PgConnection,
    new: &NewSession,
    now: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO sessions (id, user_id, created_at, updated_at, aal, account_role) \
         VALUES ($1, $2, $3, $3, 'aal1', $4)",
    )
    .bind(new.id)
    .bind(new.user_id)
    .bind(now)
    .bind(&new.account_role)
    .execute(&mut *connection)
    .await?;
    sqlx::query(
        "INSERT INTO refresh_tokens (instance_id, token, user_id, revoked, created_at, updated_at, session_id) \
         VALUES ($1, $2, $3, false, $4, $4, $5)",
    )
    .bind(INSTANCE)
    .bind(new.refresh_token.expose())
    .bind(new.user_id.to_string())
    .bind(now)
    .bind(new.id)
    .execute(&mut *connection)
    .await?;
    sqlx::query(
        "INSERT INTO mfa_amr_claims (id, session_id, created_at, updated_at, authentication_method) \
         VALUES ($1, $2, $3, $3, $4) \
         ON CONFLICT ON CONSTRAINT mfa_amr_claims_session_id_authentication_method_pkey DO UPDATE SET updated_at = $3",
    )
    .bind(Uuid::new_v4())
    .bind(new.id)
    .bind(now)
    .bind(&new.method)
    .execute(&mut *connection)
    .await?;
    sqlx::query("UPDATE users SET last_sign_in_at = $2, updated_at = $2 WHERE id = $1")
        .bind(new.user_id)
        .bind(now)
        .execute(&mut *connection)
        .await?;
    Ok(())
}

/// A login confirmed: the address confirmed, the metadata saying so, the pending tokens gone.
async fn confirm(connection: &mut PgConnection, id: Uuid, now: DateTime<Utc>) -> Result<(), sqlx::Error> {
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
impl Store for PgStore {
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

    async fn save_link_token(
        &self,
        user: &User,
        kind: LinkKind,
        token_hash: &Secret<String>,
        flow: Option<NewFlow>,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await.map_err(failed)?;
        let update = match kind {
            LinkKind::Recovery => {
                "UPDATE users SET recovery_token = $2, recovery_sent_at = $3, updated_at = $3 WHERE id = $1"
            }
            LinkKind::Confirmation => {
                "UPDATE users SET confirmation_token = $2, confirmation_sent_at = $3, updated_at = $3 WHERE id = $1"
            }
        };
        sqlx::query(update)
            .bind(user.id)
            .bind(token_hash.expose())
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(failed)?;
        // One token of a kind to a login: the one before is gone.
        sqlx::query("DELETE FROM one_time_tokens WHERE user_id = $1 AND token_type = $2::one_time_token_type")
            .bind(user.id)
            .bind(token_type(kind))
            .execute(&mut *tx)
            .await
            .map_err(failed)?;
        sqlx::query(
            "INSERT INTO one_time_tokens (id, user_id, token_type, token_hash, relates_to, created_at, updated_at) \
             VALUES ($1, $2, $3::one_time_token_type, $4, $5, $6, $6)",
        )
        .bind(Uuid::new_v4())
        .bind(user.id)
        .bind(token_type(kind))
        .bind(token_hash.expose())
        .bind(user.email.to_lowercase())
        .bind(now.naive_utc())
        .execute(&mut *tx)
        .await
        .map_err(failed)?;
        if let Some(flow) = flow {
            sqlx::query(
                "INSERT INTO flow_state (id, user_id, auth_code, code_challenge_method, code_challenge, provider_type, \
                 provider_access_token, provider_refresh_token, created_at, updated_at, authentication_method) \
                 VALUES ($1, $2, $3, 's256', $4, $5, '', '', $6, $6, $5)",
            )
            .bind(flow.id)
            .bind(user.id)
            .bind(flow.auth_code.expose())
            .bind(flow.code_challenge.expose())
            .bind(&flow.authentication_method)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(failed)?;
        }
        tx.commit().await.map_err(failed)
    }

    async fn user_by_link_token(
        &self,
        kind: LinkKind,
        token_hash: &Secret<String>,
    ) -> Result<Option<User>, StoreError> {
        let mut connection = self.pool.acquire().await.map_err(failed)?;
        let id: Option<Uuid> = sqlx::query_scalar(
            "SELECT user_id FROM one_time_tokens WHERE token_type = $1::one_time_token_type AND token_hash = $2",
        )
        .bind(token_type(kind))
        .bind(token_hash.expose())
        .fetch_optional(&mut *connection)
        .await
        .map_err(failed)?;
        match id {
            Some(id) => user(&mut connection, id).await.map_err(failed),
            None => Ok(None),
        }
    }

    async fn code_attempt(
        &self,
        user_id: Uuid,
        kind: LinkKind,
        now: DateTime<Utc>,
    ) -> Result<Option<CodeAttempt>, StoreError> {
        // One statement: the try is counted as the hash is read, and two at once are counted as two.
        let row = sqlx::query(
            "UPDATE one_time_tokens SET attempts = LEAST(attempts + 1, 32767), updated_at = $3 \
             WHERE user_id = $1 AND token_type = $2::one_time_token_type AND token_hash LIKE 'code\\_%' \
             RETURNING token_hash, attempts",
        )
        .bind(user_id)
        .bind(token_type(kind))
        .bind(now.naive_utc())
        .fetch_optional(&self.pool)
        .await
        .map_err(failed)?;
        let Some(row) = row else { return Ok(None) };
        let attempts: i16 = row.try_get("attempts").map_err(failed)?;
        Ok(Some(CodeAttempt {
            token_hash: Secret::new(row.try_get("token_hash").map_err(failed)?),
            attempts: u32::try_from(attempts).unwrap_or(u32::MAX),
        }))
    }

    async fn redeem_link_token(
        &self,
        kind: LinkKind,
        token_hash: &Secret<String>,
        confirm_address: bool,
        then: AfterLink,
        now: DateTime<Utc>,
    ) -> Result<Option<Redeemed>, StoreError> {
        let mut tx = self.pool.begin().await.map_err(failed)?;
        // The single use: of two requests with one token, the second finds no row to delete.
        let id: Option<Uuid> = sqlx::query_scalar(
            "DELETE FROM one_time_tokens WHERE token_type = $1::one_time_token_type AND token_hash = $2 \
             RETURNING user_id",
        )
        .bind(token_type(kind))
        .bind(token_hash.expose())
        .fetch_optional(&mut *tx)
        .await
        .map_err(failed)?;
        let Some(id) = id else { return Ok(None) };
        let code = match &then {
            AfterLink::Session(_) => None,
            AfterLink::AuthCode { authentication_method } => {
                let code: Option<Option<String>> = sqlx::query_scalar(
                    "UPDATE flow_state SET auth_code_issued_at = $3, updated_at = $3 WHERE id = (SELECT id FROM \
                     flow_state WHERE user_id = $1 AND authentication_method = $2 ORDER BY created_at DESC LIMIT 1) \
                     RETURNING auth_code",
                )
                .bind(id)
                .bind(authentication_method)
                .bind(now)
                .fetch_optional(&mut *tx)
                .await
                .map_err(failed)?;
                // Dropping the transaction here leaves the token as it was.
                let Some(code) = code.flatten() else {
                    return Ok(Some(Redeemed::NoFlow));
                };
                Some(Secret::new(code))
            }
        };
        let clear = match kind {
            LinkKind::Recovery => "UPDATE users SET recovery_token = '', updated_at = $2 WHERE id = $1",
            LinkKind::Confirmation => "UPDATE users SET confirmation_token = '', updated_at = $2 WHERE id = $1",
        };
        sqlx::query(clear)
            .bind(id)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(failed)?;
        sqlx::query("DELETE FROM one_time_tokens WHERE user_id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(failed)?;
        if confirm_address {
            confirm(&mut tx, id, now).await.map_err(failed)?;
            if kind == LinkKind::Confirmation {
                sqlx::query(
                    "UPDATE identities SET identity_data = identity_data || '{\"email_verified\": true}'::jsonb, \
                     updated_at = $2 WHERE user_id = $1 AND provider = 'email'",
                )
                .bind(id)
                .bind(now)
                .execute(&mut *tx)
                .await
                .map_err(failed)?;
            }
        }
        let redeemed = match (then, code) {
            (AfterLink::Session(session), _) => {
                create_session(&mut tx, &session, now).await.map_err(failed)?;
                user(&mut tx, id)
                    .await
                    .map_err(failed)?
                    .map(|user| Redeemed::Session(Box::new(user)))
            }
            (AfterLink::AuthCode { .. }, Some(code)) => Some(Redeemed::AuthCode(code)),
            (AfterLink::AuthCode { .. }, None) => Some(Redeemed::NoFlow),
        };
        tx.commit().await.map_err(failed)?;
        Ok(redeemed)
    }

    async fn flow_by_auth_code(&self, auth_code: &Secret<String>) -> Result<Option<FlowState>, StoreError> {
        let row = sqlx::query(
            "SELECT user_id, code_challenge, authentication_method, auth_code_issued_at, \
             COALESCE(created_at, 'epoch') AS created_at FROM flow_state WHERE auth_code = $1",
        )
        .bind(auth_code.expose())
        .fetch_optional(&self.pool)
        .await
        .map_err(failed)?;
        let flow = |row: sqlx::postgres::PgRow| -> Result<FlowState, sqlx::Error> {
            Ok(FlowState {
                user_id: row.try_get("user_id")?,
                code_challenge: row.try_get::<Option<String>, _>("code_challenge")?.map(Secret::new),
                authentication_method: row.try_get("authentication_method")?,
                auth_code_issued_at: row.try_get("auth_code_issued_at")?,
                created_at: row.try_get("created_at")?,
            })
        };
        row.map(flow).transpose().map_err(failed)
    }

    async fn redeem_auth_code(
        &self,
        auth_code: &Secret<String>,
        session: NewSession,
        now: DateTime<Utc>,
    ) -> Result<Option<User>, StoreError> {
        let mut tx = self.pool.begin().await.map_err(failed)?;
        // The single use, as for a link's token.
        let deleted: Option<Option<Uuid>> =
            sqlx::query_scalar("DELETE FROM flow_state WHERE auth_code = $1 RETURNING user_id")
                .bind(auth_code.expose())
                .fetch_optional(&mut *tx)
                .await
                .map_err(failed)?;
        if deleted.flatten() != Some(session.user_id) {
            return Ok(None);
        }
        create_session(&mut tx, &session, now).await.map_err(failed)?;
        let signed_in = user(&mut tx, session.user_id).await.map_err(failed)?;
        tx.commit().await.map_err(failed)?;
        Ok(signed_in)
    }

    async fn session_amr(&self, session_id: Uuid) -> Result<Option<Vec<AmrEntry>>, StoreError> {
        let rows = sqlx::query(
            "SELECT c.authentication_method, c.updated_at FROM sessions s LEFT JOIN mfa_amr_claims c \
             ON c.session_id = s.id WHERE s.id = $1 ORDER BY c.updated_at DESC",
        )
        .bind(session_id)
        .fetch_all(&self.pool)
        .await
        .map_err(failed)?;
        if rows.is_empty() {
            return Ok(None);
        }
        let mut amr = Vec::new();
        for row in rows {
            let method: Option<String> = row.try_get("authentication_method").map_err(failed)?;
            let at: Option<DateTime<Utc>> = row.try_get("updated_at").map_err(failed)?;
            if let (Some(method), Some(at)) = (method, at) {
                amr.push(AmrEntry {
                    method,
                    timestamp: at.timestamp(),
                });
            }
        }
        Ok(Some(amr))
    }

    async fn refresh_token_owner(&self, token: &Secret<String>) -> Result<Option<RefreshTokenOwner>, StoreError> {
        let mut connection = self.pool.acquire().await.map_err(failed)?;
        let row = sqlx::query(
            "SELECT r.user_id, r.session_id, s.account_role FROM refresh_tokens r \
             LEFT JOIN sessions s ON s.id = r.session_id WHERE r.token = $1",
        )
        .bind(token.expose())
        .fetch_optional(&mut *connection)
        .await
        .map_err(failed)?;
        let Some(row) = row else { return Ok(None) };
        let user_id: Option<String> = row.try_get("user_id").map_err(failed)?;
        let session_id: Option<Uuid> = row.try_get("session_id").map_err(failed)?;
        let account_role: Option<String> = row.try_get("account_role").map_err(failed)?;
        let Some(user_id) = user_id.and_then(|id| id.parse().ok()) else {
            return Ok(None);
        };
        let owner = user(&mut connection, user_id).await.map_err(failed)?;
        Ok(owner.map(|user| RefreshTokenOwner {
            user,
            session_id,
            account_role,
        }))
    }

    /// The rotation of the refresh tokens kept in `auth.refresh_tokens`. A token is revoked as it is swapped for its
    /// successor. A revoked one sent again still renews when it is the parent of the session's current
    /// token (the client never got the answer: it is given the current token again), or within the reuse
    /// interval of its revocation (requests racing). Otherwise it is reuse: every token of the session is
    /// revoked, and that revocation commits though the request is refused.
    async fn rotate_refresh_token(
        &self,
        token: &Secret<String>,
        replacement: &Secret<String>,
        account_role: Option<&str>,
        reuse_interval: Duration,
        now: DateTime<Utc>,
    ) -> Result<Rotation, StoreError> {
        let mut tx = self.pool.begin().await.map_err(failed)?;
        // The token's row locked, then its session's: a session's renewals happen one at a time.
        let row = sqlx::query(
            "SELECT id, COALESCE(revoked, false) AS revoked, session_id, user_id, \
             COALESCE(updated_at, 'epoch') AS updated_at FROM refresh_tokens WHERE token = $1 FOR UPDATE",
        )
        .bind(token.expose())
        .fetch_optional(&mut *tx)
        .await
        .map_err(failed)?;
        let Some(row) = row else { return Ok(Rotation::NotFound) };
        let id: i64 = row.try_get("id").map_err(failed)?;
        let revoked: bool = row.try_get("revoked").map_err(failed)?;
        let session_id: Option<Uuid> = row.try_get("session_id").map_err(failed)?;
        let user_id: Option<String> = row.try_get("user_id").map_err(failed)?;
        let revoked_at: DateTime<Utc> = row.try_get("updated_at").map_err(failed)?;
        let Some(session_id) = session_id else {
            return Ok(Rotation::NotFound);
        };
        let locked: Option<Uuid> = sqlx::query_scalar("SELECT id FROM sessions WHERE id = $1 FOR UPDATE")
            .bind(session_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(failed)?;
        if locked.is_none() {
            return Ok(Rotation::NotFound);
        }

        let mut issued = None;
        if revoked {
            let current = sqlx::query(
                "SELECT token, parent FROM refresh_tokens WHERE session_id = $1 AND revoked IS FALSE \
                 ORDER BY id DESC LIMIT 1",
            )
            .bind(session_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(failed)?;
            let current = match current {
                Some(row) => Some((
                    row.try_get::<String, _>("token").map_err(failed)?,
                    row.try_get::<Option<String>, _>("parent").map_err(failed)?,
                )),
                None => None,
            };
            match current {
                Some((current, Some(parent))) if &parent == token.expose() => issued = Some(Secret::new(current)),
                _ if now > revoked_at + reuse_interval => {
                    sqlx::query(
                        "UPDATE refresh_tokens SET revoked = true, updated_at = $2 WHERE session_id = $1 AND \
                         revoked = false",
                    )
                    .bind(session_id)
                    .bind(now)
                    .execute(&mut *tx)
                    .await
                    .map_err(failed)?;
                    tx.commit().await.map_err(failed)?;
                    return Ok(Rotation::AlreadyUsed);
                }
                _ => {}
            }
        }
        let issued = match issued {
            Some(issued) => issued,
            None => {
                sqlx::query("UPDATE refresh_tokens SET revoked = true, updated_at = $2 WHERE id = $1")
                    .bind(id)
                    .bind(now)
                    .execute(&mut *tx)
                    .await
                    .map_err(failed)?;
                sqlx::query(
                    "INSERT INTO refresh_tokens (instance_id, token, user_id, revoked, created_at, updated_at, parent, \
                     session_id) VALUES ($1, $2, $3, false, $4, $4, $5, $6)",
                )
                .bind(INSTANCE)
                .bind(replacement.expose())
                .bind(user_id)
                .bind(now)
                .bind(token.expose())
                .bind(session_id)
                .execute(&mut *tx)
                .await
                .map_err(failed)?;
                replacement.clone()
            }
        };
        sqlx::query(
            "UPDATE sessions SET refreshed_at = $2, updated_at = $3, account_role = COALESCE($4, account_role) \
             WHERE id = $1",
        )
        .bind(session_id)
        .bind(now.naive_utc())
        .bind(now)
        .bind(account_role)
        .execute(&mut *tx)
        .await
        .map_err(failed)?;
        tx.commit().await.map_err(failed)?;
        Ok(Rotation::Issued(issued))
    }

    async fn sign_out(&self, user_id: Uuid, session_id: Uuid, scope: SignOutScope) -> Result<(), StoreError> {
        // A session's refresh tokens go with it (ON DELETE CASCADE).
        let statement = match scope {
            SignOutScope::Global => "DELETE FROM sessions WHERE user_id = $1 AND $2::uuid IS NOT NULL",
            SignOutScope::Local => "DELETE FROM sessions WHERE user_id = $1 AND id = $2",
            SignOutScope::Others => "DELETE FROM sessions WHERE user_id = $1 AND id <> $2",
        };
        sqlx::query(statement)
            .bind(user_id)
            .bind(session_id)
            .execute(&self.pool)
            .await
            .map_err(failed)?;
        Ok(())
    }

    /// Each batch is one statement (a link's tokens: one short transaction) that takes the rows it can
    /// lock at once and skips the others, so a request is never kept waiting by it.
    async fn delete_expired(&self, expired: Expired, limit: u32) -> Result<u64, StoreError> {
        let limit = i64::from(limit);
        let deleted = match expired {
            Expired::RevokedRefreshTokens { revoked_before } => {
                sqlx::query(
                    "DELETE FROM refresh_tokens WHERE id IN (SELECT id FROM refresh_tokens WHERE revoked IS TRUE \
                     AND updated_at < $1 ORDER BY updated_at LIMIT $2 FOR UPDATE SKIP LOCKED)",
                )
                .bind(revoked_before)
                .bind(limit)
                .execute(&self.pool)
                .await
            }
            // What went with it goes too (ON DELETE CASCADE): how it was authenticated.
            Expired::SessionsWithoutRefreshToken => {
                sqlx::query(
                    "DELETE FROM sessions WHERE id IN (SELECT s.id FROM sessions s WHERE NOT EXISTS \
                     (SELECT 1 FROM refresh_tokens r WHERE r.session_id = s.id) LIMIT $1 FOR UPDATE OF s SKIP LOCKED)",
                )
                .bind(limit)
                .execute(&self.pool)
                .await
            }
            Expired::Flows {
                unopened_before,
                code_issued_before,
            } => {
                sqlx::query(
                    "DELETE FROM flow_state WHERE id IN (SELECT id FROM flow_state WHERE \
                     (auth_code_issued_at IS NULL AND created_at < $1) OR auth_code_issued_at < $2 \
                     LIMIT $3 FOR UPDATE SKIP LOCKED)",
                )
                .bind(unopened_before)
                .bind(code_issued_before)
                .bind(limit)
                .execute(&self.pool)
                .await
            }
            Expired::LinkTokens { saved_before } => {
                return self.delete_link_tokens(saved_before, limit).await.map_err(failed);
            }
            Expired::AuditEntries { written_before } => {
                sqlx::query(
                    "DELETE FROM audit_log_entries WHERE id IN (SELECT id FROM audit_log_entries WHERE \
                     created_at < $1 LIMIT $2 FOR UPDATE SKIP LOCKED)",
                )
                .bind(written_before)
                .bind(limit)
                .execute(&self.pool)
                .await
            }
        };
        Ok(deleted.map_err(failed)?.rows_affected())
    }

    async fn record_audit(&self, entry: AuditEntry) -> Result<(), StoreError> {
        let address = entry.address.map(|address| address.to_string()).unwrap_or_default();
        sqlx::query(
            "INSERT INTO audit_log_entries (instance_id, id, payload, created_at, ip_address) \
             VALUES ($1, $2, $3::json, $4, $5)",
        )
        .bind(INSTANCE)
        .bind(Uuid::new_v4())
        .bind(entry.payload())
        .bind(entry.at)
        .bind(address)
        .execute(&self.pool)
        .await
        .map_err(failed)?;
        Ok(())
    }
}

impl PgStore {
    /// The tokens, and the copy of each a login's own row keeps.
    async fn delete_link_tokens(&self, saved_before: DateTime<Utc>, limit: i64) -> Result<u64, sqlx::Error> {
        let mut tx = self.pool.begin().await?;
        let gone = sqlx::query(
            "DELETE FROM one_time_tokens WHERE id IN (SELECT id FROM one_time_tokens WHERE created_at < $1 \
             LIMIT $2 FOR UPDATE SKIP LOCKED) RETURNING user_id, token_hash",
        )
        .bind(saved_before.naive_utc())
        .bind(limit)
        .fetch_all(&mut *tx)
        .await?;
        let mut users: Vec<Uuid> = Vec::with_capacity(gone.len());
        let mut hashes: Vec<String> = Vec::with_capacity(gone.len());
        for row in &gone {
            users.push(row.try_get("user_id")?);
            hashes.push(row.try_get("token_hash")?);
        }
        for column in ["recovery_token", "confirmation_token"] {
            // The column's name is one of the two above, never a request's text.
            let clear = format!("UPDATE users SET {column} = '' WHERE id = ANY($1) AND {column} = ANY($2)");
            sqlx::query(sqlx::AssertSqlSafe(clear))
                .bind(&users)
                .bind(&hashes)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(gone.len() as u64)
    }
}

//! Sessions, their refresh tokens and how each was authenticated: `sessions`, `refresh_tokens`,
//! `mfa_amr_claims`.

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use super::logins::user;
use super::{INSTANCE, PgStore, failed};
use crate::core::error::StoreError;
use crate::core::model::AmrEntry;
use crate::core::secret::Secret;
use crate::store::{NewSession, RefreshTokenOwner, Rotation, Sessions, SignOutScope};

/// A session with its first refresh token and how it was authenticated.
pub(super) async fn create_session(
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

#[async_trait]
impl Sessions for PgStore {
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
}

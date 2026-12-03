//! Sessions, how each was authenticated, and their refresh tokens: `sessions`, `refresh_tokens`.

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use sqlx::types::Json as SqlJson;
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use super::users::user;
use super::{PgStore, failed};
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
    let amr = [AmrEntry {
        method: new.method.clone(),
        timestamp: now.timestamp(),
    }];
    sqlx::query("INSERT INTO sessions (id, user_id, amr, account_role, created_at) VALUES ($1, $2, $3, $4, $5)")
        .bind(new.id)
        .bind(new.user_id)
        .bind(SqlJson(&amr))
        .bind(&new.account_role)
        .bind(now)
        .execute(&mut *connection)
        .await?;
    sqlx::query("INSERT INTO refresh_tokens (token_hash, session_id, created_at) VALUES ($1, $2, $3)")
        .bind(new.refresh_token_hash.expose())
        .bind(new.id)
        .bind(now)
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
        let amr: Option<SqlJson<Vec<AmrEntry>>> = sqlx::query_scalar("SELECT amr FROM sessions WHERE id = $1")
            .bind(session_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(failed)?;
        Ok(amr.map(|amr| amr.0))
    }

    async fn refresh_token_owner(&self, token_hash: &Secret<String>) -> Result<Option<RefreshTokenOwner>, StoreError> {
        let mut connection = self.pool.acquire().await.map_err(failed)?;
        let row = sqlx::query(
            "SELECT s.user_id, s.id AS session_id, s.account_role FROM refresh_tokens r \
             JOIN sessions s ON s.id = r.session_id WHERE r.token_hash = $1",
        )
        .bind(token_hash.expose())
        .fetch_optional(&mut *connection)
        .await
        .map_err(failed)?;
        let Some(row) = row else { return Ok(None) };
        let user_id: Uuid = row.try_get("user_id").map_err(failed)?;
        let session_id: Uuid = row.try_get("session_id").map_err(failed)?;
        let account_role: Option<String> = row.try_get("account_role").map_err(failed)?;
        let owner = user(&mut connection, user_id).await.map_err(failed)?;
        Ok(owner.map(|user| RefreshTokenOwner {
            user,
            session_id,
            account_role,
        }))
    }

    /// The rotation of the refresh tokens kept in `auth.refresh_tokens`, each by its hash. A token is
    /// revoked as it is swapped for its successor. A revoked one sent again still renews when it is the
    /// parent of the session's current token (the client never got the answer), or within the reuse
    /// interval of its revocation (requests racing): only hashes are kept, so the current token can't be
    /// given again, and a sibling of it is issued instead, nothing revoked, so every racer holds a live
    /// token. Otherwise it is reuse: every token of the session is revoked, siblings too, and that
    /// revocation commits though the request is refused.
    async fn rotate_refresh_token(
        &self,
        token_hash: &Secret<String>,
        replacement_hash: &Secret<String>,
        account_role: Option<&str>,
        reuse_interval: Duration,
        now: DateTime<Utc>,
    ) -> Result<Rotation, StoreError> {
        let mut tx = self.pool.begin().await.map_err(failed)?;
        // The token's row locked, then its session's: a session's renewals happen one at a time.
        let row = sqlx::query("SELECT id, session_id, revoked_at FROM refresh_tokens WHERE token_hash = $1 FOR UPDATE")
            .bind(token_hash.expose())
            .fetch_optional(&mut *tx)
            .await
            .map_err(failed)?;
        let Some(row) = row else { return Ok(Rotation::NotFound) };
        let id: i64 = row.try_get("id").map_err(failed)?;
        let session_id: Uuid = row.try_get("session_id").map_err(failed)?;
        let revoked_at: Option<DateTime<Utc>> = row.try_get("revoked_at").map_err(failed)?;
        let locked: Option<Uuid> = sqlx::query_scalar("SELECT id FROM sessions WHERE id = $1 FOR UPDATE")
            .bind(session_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(failed)?;
        if locked.is_none() {
            return Ok(Rotation::NotFound);
        }

        if let Some(revoked_at) = revoked_at {
            // The session's current token, and whether the one sent is its parent, compared by hash.
            let parent_of_current: Option<bool> = sqlx::query_scalar(
                "SELECT COALESCE(parent_hash = $2, false) FROM refresh_tokens \
                 WHERE session_id = $1 AND revoked_at IS NULL ORDER BY id DESC LIMIT 1",
            )
            .bind(session_id)
            .bind(token_hash.expose())
            .fetch_optional(&mut *tx)
            .await
            .map_err(failed)?;
            if parent_of_current != Some(true) && now > revoked_at + reuse_interval {
                sqlx::query("UPDATE refresh_tokens SET revoked_at = $2 WHERE session_id = $1 AND revoked_at IS NULL")
                    .bind(session_id)
                    .bind(now)
                    .execute(&mut *tx)
                    .await
                    .map_err(failed)?;
                tx.commit().await.map_err(failed)?;
                return Ok(Rotation::AlreadyUsed);
            }
        } else {
            sqlx::query("UPDATE refresh_tokens SET revoked_at = $2 WHERE id = $1")
                .bind(id)
                .bind(now)
                .execute(&mut *tx)
                .await
                .map_err(failed)?;
        }
        sqlx::query(
            "INSERT INTO refresh_tokens (token_hash, session_id, parent_hash, created_at) VALUES ($1, $2, $3, $4)",
        )
        .bind(replacement_hash.expose())
        .bind(session_id)
        .bind(token_hash.expose())
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(failed)?;
        sqlx::query("UPDATE sessions SET refreshed_at = $2, account_role = COALESCE($3, account_role) WHERE id = $1")
            .bind(session_id)
            .bind(now)
            .bind(account_role)
            .execute(&mut *tx)
            .await
            .map_err(failed)?;
        tx.commit().await.map_err(failed)?;
        Ok(Rotation::Issued)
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

//! What only the second step by an authenticator app keeps: `totp_secrets`, `totp_recovery_codes`.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use super::sessions::grant as make;
use super::users::{lock_user, user};
use super::{PgStore, failed};
use crate::core::error::StoreError;
use crate::core::model::User;
use crate::core::secret::Secret;
use crate::methods::totp::store::{Attempt, Code, TotpStore, Use};
use crate::store::Grant;

/// Uses a right try up, the user's row locked: false when it is no longer good.
async fn use_code(connection: &mut PgConnection, used: &Use, now: DateTime<Utc>) -> Result<bool, sqlx::Error> {
    let done = match &used.code {
        // The single use: of two requests with one code, the second finds the step no longer ahead.
        // Confirmed by this code, or already: never the other way round.
        Code::Step(step) => {
            sqlx::query(
                "UPDATE totp_secrets SET last_step = $3, attempts = 0, confirmed_at = COALESCE(confirmed_at, $4) \
                 WHERE user_id = $1 AND secret = $2 AND last_step < $3 AND (confirmed_at IS NULL) = $5",
            )
            .bind(used.user_id)
            .bind(&used.sealed)
            .bind(i64::try_from(*step).unwrap_or(i64::MAX))
            .bind(now)
            .bind(used.confirm.is_some())
            .execute(&mut *connection)
            .await?
        }
        // The single use: of two requests with one recovery code, the second finds no row to delete.
        Code::Recovery(hash) => {
            let deleted = sqlx::query(
                "DELETE FROM totp_recovery_codes WHERE user_id = $1 AND code_hash = $2 AND EXISTS \
                 (SELECT 1 FROM totp_secrets WHERE user_id = $1 AND secret = $3 AND confirmed_at IS NOT NULL)",
            )
            .bind(used.user_id)
            .bind(hash.expose())
            .bind(&used.sealed)
            .execute(&mut *connection)
            .await?;
            sqlx::query("UPDATE totp_secrets SET attempts = 0 WHERE user_id = $1")
                .bind(used.user_id)
                .execute(&mut *connection)
                .await?;
            deleted
        }
    };
    Ok(done.rows_affected() == 1)
}

#[async_trait]
impl TotpStore for PgStore {
    async fn is_on(&self, user_id: Uuid) -> Result<bool, StoreError> {
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM totp_secrets WHERE user_id = $1 AND confirmed_at IS NOT NULL)")
            .bind(user_id)
            .fetch_one(&self.pool)
            .await
            .map_err(failed)
    }

    async fn save_secret(&self, user_id: Uuid, sealed: &[u8], now: DateTime<Utc>) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin().await.map_err(failed)?;
        // The user's row first (`lock_user`): a user deleted meanwhile has no secret saved.
        if !lock_user(&mut tx, user_id).await.map_err(failed)? {
            return Ok(false);
        }
        // The tries are kept: a new secret is no way round them.
        let saved = sqlx::query(
            "INSERT INTO totp_secrets (user_id, secret, created_at) VALUES ($1, $2, $3) ON CONFLICT (user_id) \
             DO UPDATE SET secret = $2, created_at = $3, last_step = 0 WHERE totp_secrets.confirmed_at IS NULL",
        )
        .bind(user_id)
        .bind(sealed)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(failed)?;
        tx.commit().await.map_err(failed)?;
        Ok(saved.rows_affected() == 1)
    }

    async fn attempt(
        &self,
        user_id: Uuid,
        recovery_hash: Option<&Secret<String>>,
        now: DateTime<Utc>,
        quiet_before: DateTime<Utc>,
    ) -> Result<Option<Attempt>, StoreError> {
        // One statement: the try is counted as the secret is read, and two at once are counted as two.
        let row = sqlx::query(
            "UPDATE totp_secrets SET attempted_at = $2, attempts = CASE \
             WHEN attempted_at IS NULL OR attempted_at <= $3 THEN 1 ELSE LEAST(attempts + 1, 32767) END \
             WHERE user_id = $1 RETURNING secret, confirmed_at IS NOT NULL AS confirmed, last_step, attempts, \
             EXISTS (SELECT 1 FROM totp_recovery_codes WHERE user_id = $1 AND code_hash = $4) AS recovery",
        )
        .bind(user_id)
        .bind(now)
        .bind(quiet_before)
        .bind(recovery_hash.map(|hash| hash.expose().as_str()))
        .fetch_optional(&self.pool)
        .await
        .map_err(failed)?;
        let Some(row) = row else { return Ok(None) };
        let (last_step, attempts): (i64, i16) = (
            row.try_get("last_step").map_err(failed)?,
            row.try_get("attempts").map_err(failed)?,
        );
        Ok(Some(Attempt {
            sealed: row.try_get("secret").map_err(failed)?,
            confirmed: row.try_get("confirmed").map_err(failed)?,
            last_step: u64::try_from(last_step).unwrap_or(u64::MAX),
            attempts: u32::try_from(attempts).unwrap_or(u32::MAX),
            recovery: row.try_get("recovery").map_err(failed)?,
        }))
    }

    async fn redeem(&self, used: Use, grant: Grant, now: DateTime<Utc>) -> Result<Option<User>, StoreError> {
        let mut tx = self.pool.begin().await.map_err(failed)?;
        // One lock order: the user's row, then what is the user's (its secret, its ticket), then a session.
        // Whatever is found gone below, the transaction is dropped, and nothing is used up.
        if !lock_user(&mut tx, used.user_id).await.map_err(failed)?
            || !use_code(&mut tx, &used, now).await.map_err(failed)?
        {
            return Ok(None);
        }
        if let Some(ticket) = &used.ticket_hash {
            // The single use: of two requests with one ticket, the second finds no row to delete.
            let traded = sqlx::query("DELETE FROM second_step_tickets WHERE token_hash = $1 AND user_id = $2")
                .bind(ticket.expose())
                .bind(used.user_id)
                .execute(&mut *tx)
                .await
                .map_err(failed)?;
            if traded.rows_affected() == 0 {
                return Ok(None);
            }
        }
        if let Some(recovery) = &used.confirm {
            let hashes: Vec<&str> = recovery.iter().map(|hash| hash.expose().as_str()).collect();
            sqlx::query("INSERT INTO totp_recovery_codes (user_id, code_hash) SELECT $1, unnest($2::text[])")
                .bind(used.user_id)
                .bind(hashes)
                .execute(&mut *tx)
                .await
                .map_err(failed)?;
        }
        if !make(&mut tx, &grant, now).await.map_err(failed)? {
            return Ok(None);
        }
        let signed_in = user(&mut tx, used.user_id).await.map_err(failed)?;
        tx.commit().await.map_err(failed)?;
        Ok(signed_in)
    }

    async fn remove(&self, user_id: Uuid, used: Option<Use>, now: DateTime<Utc>) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin().await.map_err(failed)?;
        if !lock_user(&mut tx, user_id).await.map_err(failed)? {
            return Ok(false);
        }
        if let Some(used) = &used
            && !use_code(&mut tx, used, now).await.map_err(failed)?
        {
            return Ok(false);
        }
        // Its recovery codes go with it (ON DELETE CASCADE).
        let removed = sqlx::query("DELETE FROM totp_secrets WHERE user_id = $1")
            .bind(user_id)
            .execute(&mut *tx)
            .await
            .map_err(failed)?;
        tx.commit().await.map_err(failed)?;
        Ok(removed.rows_affected() == 1)
    }

    async fn delete_unconfirmed(&self, made_before: DateTime<Utc>, limit: u32) -> Result<u64, StoreError> {
        let deleted = sqlx::query(
            "DELETE FROM totp_secrets WHERE user_id IN (SELECT user_id FROM totp_secrets \
             WHERE confirmed_at IS NULL AND created_at < $1 LIMIT $2 FOR UPDATE SKIP LOCKED)",
        )
        .bind(made_before)
        .bind(i64::from(limit))
        .execute(&self.pool)
        .await;
        Ok(deleted.map_err(failed)?.rows_affected())
    }
}

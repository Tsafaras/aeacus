//! What only the second step by an authenticator app keeps: `totp_secrets`, `totp_recovery_codes`.

use async_trait::async_trait;
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use super::audit::record;
use super::sessions::grant as make;
use super::users::{lock_user, user};
use super::{PgStore, failed};
use crate::core::audit::AuditEntry;
use crate::core::error::StoreError;
use crate::core::model::User;
use crate::core::secret::Secret;
use crate::methods::totp::store::{Attempt, Code, Sealed, TotpStore, Use};
use crate::store::Grant;
use crate::store::trace;

/// A user's recovery codes added, as their hashes.
async fn add_recovery_codes(
    connection: &mut PgConnection,
    user_id: Uuid,
    hashes: &[Secret<String>],
) -> Result<(), sqlx::Error> {
    let hashes: Vec<&str> = hashes.iter().map(|hash| hash.expose().as_str()).collect();
    trace::query("INSERT INTO totp_recovery_codes (user_id, code_hash) SELECT $1, unnest($2::text[])")
        .bind(user_id)
        .bind(hashes)
        .execute(connection)
        .await?;
    Ok(())
}

/// Uses a right try up, the user's row locked: false when it is no longer good. A secret sealed again
/// under the newest key replaces the one checked in the same statement, so it is never readable by
/// neither key.
async fn use_code(connection: &mut PgConnection, used: &Use, now: Timestamp) -> Result<bool, sqlx::Error> {
    let (resealed, key_id) = match &used.reseal {
        Some(sealed) => (Some(&sealed.secret), Some(&sealed.key_id)),
        None => (None, None),
    };
    let done = match &used.code {
        // The single use: of two requests with one code, the second finds the step no longer ahead.
        // Confirmed by this code, or already: never the other way round.
        Code::Step(step) => {
            trace::query(
                "UPDATE totp_secrets SET last_step = $3, attempts = 0, confirmed_at = COALESCE(confirmed_at, $4), \
                 secret = COALESCE($6, secret), key_id = COALESCE($7, key_id) \
                 WHERE user_id = $1 AND secret = $2 AND last_step < $3 AND (confirmed_at IS NULL) = $5",
            )
            .bind(used.user_id)
            .bind(&used.sealed)
            .bind(i64::try_from(*step).unwrap_or(i64::MAX))
            .bind(now.to_sqlx())
            .bind(used.confirm.is_some())
            .bind(resealed)
            .bind(key_id)
            .execute(&mut *connection)
            .await?
        }
        // The single use: of two requests with one recovery code, the second finds no row to delete.
        Code::Recovery(hash) => {
            let deleted = trace::query(
                "DELETE FROM totp_recovery_codes WHERE user_id = $1 AND code_hash = $2 AND EXISTS \
                 (SELECT 1 FROM totp_secrets WHERE user_id = $1 AND secret = $3 AND confirmed_at IS NOT NULL)",
            )
            .bind(used.user_id)
            .bind(hash.expose())
            .bind(&used.sealed)
            .execute(&mut *connection)
            .await?;
            trace::query(
                "UPDATE totp_secrets SET attempts = 0, secret = COALESCE($2, secret), key_id = COALESCE($3, key_id) \
                 WHERE user_id = $1",
            )
            .bind(used.user_id)
            .bind(resealed)
            .bind(key_id)
            .execute(&mut *connection)
            .await?;
            deleted
        }
    };
    Ok(done.rows_affected() == 1)
}

/// Whether the user has a second step to change: with a try, one that is good, which is used up; without, one
/// that is on.
async fn holds(
    connection: &mut PgConnection,
    user_id: Uuid,
    used: Option<&Use>,
    now: Timestamp,
) -> Result<bool, sqlx::Error> {
    match used {
        Some(used) => use_code(connection, used, now).await,
        None => {
            trace::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM totp_secrets WHERE user_id = $1 AND confirmed_at IS NOT NULL)",
            )
            .bind(user_id)
            .fetch_one(connection)
            .await
        }
    }
}

#[async_trait]
impl TotpStore for PgStore {
    async fn is_on(&self, user_id: Uuid) -> Result<bool, StoreError> {
        trace::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM totp_secrets WHERE user_id = $1 AND confirmed_at IS NOT NULL)",
        )
        .bind(user_id)
        .fetch_one(&self.pool)
        .await
        .map_err(failed)
    }

    async fn recovery_codes_left(&self, user_id: Uuid) -> Result<Option<u32>, StoreError> {
        let left: Option<i64> = trace::query_scalar(
            "SELECT (SELECT count(*) FROM totp_recovery_codes WHERE user_id = $1) FROM totp_secrets \
             WHERE user_id = $1 AND confirmed_at IS NOT NULL",
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(failed)?;
        Ok(left.map(|left| u32::try_from(left).unwrap_or(u32::MAX)))
    }

    async fn save_secret(&self, user_id: Uuid, sealed: &Sealed, now: Timestamp) -> Result<bool, StoreError> {
        let mut tx = trace::begin(&self.pool).await.map_err(failed)?;
        // The user's row first (`lock_user`): a user deleted meanwhile has no secret saved.
        if !lock_user(&mut tx, user_id).await.map_err(failed)? {
            return Ok(false);
        }
        // The tries are kept: a new secret is no way round them.
        let saved = trace::query(
            "INSERT INTO totp_secrets (user_id, secret, key_id, created_at) VALUES ($1, $2, $3, $4) \
             ON CONFLICT (user_id) DO UPDATE SET secret = $2, key_id = $3, created_at = $4, last_step = 0 \
             WHERE totp_secrets.confirmed_at IS NULL",
        )
        .bind(user_id)
        .bind(&sealed.secret)
        .bind(&sealed.key_id)
        .bind(now.to_sqlx())
        .execute(&mut *tx)
        .await
        .map_err(failed)?;
        trace::commit(tx).await.map_err(failed)?;
        Ok(saved.rows_affected() == 1)
    }

    async fn attempt(
        &self,
        user_id: Uuid,
        recovery_hash: Option<&Secret<String>>,
        now: Timestamp,
        quiet_before: Timestamp,
    ) -> Result<Option<Attempt>, StoreError> {
        // One statement: the try is counted as the secret is read, and two at once are counted as two.
        let row = trace::query(
            "UPDATE totp_secrets SET attempted_at = $2, attempts = CASE \
             WHEN attempted_at IS NULL OR attempted_at <= $3 THEN 1 ELSE LEAST(attempts + 1, 32767) END \
             WHERE user_id = $1 RETURNING secret, key_id, confirmed_at IS NOT NULL AS confirmed, last_step, attempts, \
             EXISTS (SELECT 1 FROM totp_recovery_codes WHERE user_id = $1 AND code_hash = $4) AS recovery",
        )
        .bind(user_id)
        .bind(now.to_sqlx())
        .bind(quiet_before.to_sqlx())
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
            key_id: row.try_get("key_id").map_err(failed)?,
            confirmed: row.try_get("confirmed").map_err(failed)?,
            last_step: u64::try_from(last_step).unwrap_or(u64::MAX),
            attempts: u32::try_from(attempts).unwrap_or(u32::MAX),
            recovery: row.try_get("recovery").map_err(failed)?,
        }))
    }

    async fn redeem(&self, used: Use, grant: Grant, now: Timestamp) -> Result<Option<User>, StoreError> {
        let mut tx = trace::begin(&self.pool).await.map_err(failed)?;
        // One lock order: the user's row, then what is the user's (its secret, its ticket), then a session.
        // Whatever is found gone below, the transaction is dropped, and nothing is used up.
        if !lock_user(&mut tx, used.user_id).await.map_err(failed)?
            || !use_code(&mut tx, &used, now).await.map_err(failed)?
        {
            return Ok(None);
        }
        if let Some(ticket) = &used.ticket_hash {
            // The single use: of two requests with one ticket, the second finds no row to delete.
            let traded = trace::query("DELETE FROM second_step_tickets WHERE token_hash = $1 AND user_id = $2")
                .bind(ticket.expose())
                .bind(used.user_id)
                .execute(&mut *tx)
                .await
                .map_err(failed)?;
            if traded.rows_affected() == 0 {
                return Ok(None);
            }
        }
        if !make(&mut tx, &grant, now).await.map_err(failed)? {
            return Ok(None);
        }
        if let Some(turned_on) = &used.confirm {
            add_recovery_codes(&mut tx, used.user_id, &turned_on.recovery_codes)
                .await
                .map_err(failed)?;
            record(&mut *tx, &turned_on.entry).await.map_err(failed)?;
        }
        let signed_in = user(&mut tx, used.user_id).await.map_err(failed)?;
        trace::commit(tx).await.map_err(failed)?;
        Ok(signed_in)
    }

    async fn replace_recovery_codes(
        &self,
        user_id: Uuid,
        used: Option<Use>,
        hashes: Vec<Secret<String>>,
        now: Timestamp,
        entry: AuditEntry,
    ) -> Result<bool, StoreError> {
        let mut tx = trace::begin(&self.pool).await.map_err(failed)?;
        // The old codes stop in the step that makes the new: whatever is found gone, nothing changes.
        if !lock_user(&mut tx, user_id).await.map_err(failed)?
            || !holds(&mut tx, user_id, used.as_ref(), now).await.map_err(failed)?
        {
            return Ok(false);
        }
        trace::query("DELETE FROM totp_recovery_codes WHERE user_id = $1")
            .bind(user_id)
            .execute(&mut *tx)
            .await
            .map_err(failed)?;
        add_recovery_codes(&mut tx, user_id, &hashes).await.map_err(failed)?;
        record(&mut *tx, &entry).await.map_err(failed)?;
        trace::commit(tx).await.map_err(failed)?;
        Ok(true)
    }

    async fn remove(
        &self,
        user_id: Uuid,
        used: Option<Use>,
        now: Timestamp,
        entry: AuditEntry,
    ) -> Result<bool, StoreError> {
        let mut tx = trace::begin(&self.pool).await.map_err(failed)?;
        if !lock_user(&mut tx, user_id).await.map_err(failed)?
            || !holds(&mut tx, user_id, used.as_ref(), now).await.map_err(failed)?
        {
            return Ok(false);
        }
        // Its recovery codes go with it (ON DELETE CASCADE).
        trace::query("DELETE FROM totp_secrets WHERE user_id = $1")
            .bind(user_id)
            .execute(&mut *tx)
            .await
            .map_err(failed)?;
        record(&mut *tx, &entry).await.map_err(failed)?;
        trace::commit(tx).await.map_err(failed)?;
        Ok(true)
    }

    async fn delete_unconfirmed(&self, made_before: Timestamp, limit: u32) -> Result<u64, StoreError> {
        let deleted = trace::query(
            "DELETE FROM totp_secrets WHERE user_id IN (SELECT user_id FROM totp_secrets \
             WHERE confirmed_at IS NULL AND created_at < $1 LIMIT $2 FOR UPDATE SKIP LOCKED)",
        )
        .bind(made_before.to_sqlx())
        .bind(i64::from(limit))
        .execute(&self.pool)
        .await;
        Ok(deleted.map_err(failed)?.rows_affected())
    }

    async fn count_by_key(&self) -> Result<Vec<(String, u64)>, StoreError> {
        let counts: Vec<(String, i64)> =
            trace::query_as("SELECT key_id, count(*) FROM totp_secrets GROUP BY key_id ORDER BY key_id")
                .fetch_all(&self.pool)
                .await
                .map_err(failed)?;
        let count = |count: i64| u64::try_from(count).unwrap_or(0);
        Ok(counts.into_iter().map(|(id, n)| (id, count(n))).collect())
    }
}

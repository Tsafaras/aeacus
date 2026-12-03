//! What has run out, deleted a batch at a time.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::Row;
use uuid::Uuid;

use super::{PgStore, failed};
use crate::core::error::StoreError;
use crate::store::{Expired, Expiry};

#[async_trait]
impl Expiry for PgStore {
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

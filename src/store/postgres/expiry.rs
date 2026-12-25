//! What of the core's has run out, deleted a batch at a time. Each method's file deletes its own.

use async_trait::async_trait;
use jiff_sqlx::ToSqlx;

use super::{PgStore, failed};
use crate::core::error::StoreError;
use crate::store::trace;
use crate::store::{Expired, Expiry};

#[async_trait]
impl Expiry for PgStore {
    /// Each batch is one statement that takes the rows it can lock at once and skips the others, so a
    /// request is never kept waiting by it.
    async fn delete_expired(&self, expired: Expired, limit: u32) -> Result<u64, StoreError> {
        let limit = i64::from(limit);
        let deleted =
            match expired {
                Expired::RevokedRefreshTokens { revoked_before } => {
                    trace::query(
                        "DELETE FROM refresh_tokens WHERE id IN (SELECT id FROM refresh_tokens WHERE revoked_at < $1 \
                     ORDER BY revoked_at LIMIT $2 FOR UPDATE SKIP LOCKED)",
                    )
                    .bind(revoked_before.to_sqlx())
                    .bind(limit)
                    .execute(&self.pool)
                    .await
                }
                Expired::SessionsWithoutRefreshToken => {
                    trace::query(
                        "DELETE FROM sessions WHERE id IN (SELECT s.id FROM sessions s WHERE NOT EXISTS \
                     (SELECT 1 FROM refresh_tokens r WHERE r.session_id = s.id) LIMIT $1 FOR UPDATE OF s SKIP LOCKED)",
                    )
                    .bind(limit)
                    .execute(&self.pool)
                    .await
                }
                Expired::Sessions(outlived) => {
                    trace::query(
                        "DELETE FROM sessions WHERE id IN (SELECT id FROM sessions WHERE created_at < $1 \
                     OR COALESCE(refreshed_at, created_at) < $2 LIMIT $3 FOR UPDATE SKIP LOCKED)",
                    )
                    .bind(outlived.made_before.to_sqlx())
                    .bind(outlived.used_before.to_sqlx())
                    .bind(limit)
                    .execute(&self.pool)
                    .await
                }
                Expired::AuditEntries { written_before } => {
                    trace::query(
                        "DELETE FROM audit_log_entries WHERE id IN (SELECT id FROM audit_log_entries WHERE \
                     created_at < $1 LIMIT $2 FOR UPDATE SKIP LOCKED)",
                    )
                    .bind(written_before.to_sqlx())
                    .bind(limit)
                    .execute(&self.pool)
                    .await
                }
                // With its rows, by `ON DELETE CASCADE`: its way in, a code or a link it was never sent.
                Expired::UnconfirmedSignUps { emailed_before } => {
                    trace::query(
                        "DELETE FROM users WHERE id IN (SELECT id FROM users WHERE signed_up AND confirmed_at IS NULL \
                     AND COALESCE(email_sent_at, created_at) < $1 LIMIT $2 FOR UPDATE SKIP LOCKED)",
                    )
                    .bind(emailed_before.to_sqlx())
                    .bind(limit)
                    .execute(&self.pool)
                    .await
                }
                Expired::Tickets { made_before } => trace::query(
                    "DELETE FROM second_step_tickets WHERE token_hash IN (SELECT token_hash FROM second_step_tickets \
                     WHERE created_at < $1 LIMIT $2 FOR UPDATE SKIP LOCKED)",
                )
                .bind(made_before.to_sqlx())
                .bind(limit)
                .execute(&self.pool)
                .await,
            };
        Ok(deleted.map_err(failed)?.rows_affected())
    }
}

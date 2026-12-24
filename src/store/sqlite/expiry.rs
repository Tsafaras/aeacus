//! What of the core's has run out, deleted a batch at a time. Each method's file deletes its own.

use async_trait::async_trait;

use super::{SqliteStore, failed, micros};
use crate::core::error::StoreError;
use crate::store::trace;
use crate::store::{Expired, Expiry};

#[async_trait]
impl Expiry for SqliteStore {
    /// Each batch is one short statement: a request waits for it no longer than for another request.
    async fn delete_expired(&self, expired: Expired, limit: u32) -> Result<u64, StoreError> {
        let limit = i64::from(limit);
        let _turn = self.turn().await?;
        let deleted =
            match expired {
                Expired::RevokedRefreshTokens { revoked_before } => {
                    trace::query(
                        "DELETE FROM auth_refresh_tokens WHERE id IN (SELECT id FROM auth_refresh_tokens WHERE revoked_at < $1 \
                     ORDER BY revoked_at LIMIT $2)",
                    )
                    .bind(micros(revoked_before))
                    .bind(limit)
                    .execute(&self.pool)
                    .await
                }
                Expired::SessionsWithoutRefreshToken => {
                    trace::query(
                        "DELETE FROM auth_sessions WHERE id IN (SELECT s.id FROM auth_sessions s WHERE NOT EXISTS \
                     (SELECT 1 FROM auth_refresh_tokens r WHERE r.session_id = s.id) LIMIT $1)",
                    )
                    .bind(limit)
                    .execute(&self.pool)
                    .await
                }
                Expired::Sessions(outlived) => {
                    trace::query(
                        "DELETE FROM auth_sessions WHERE id IN (SELECT id FROM auth_sessions WHERE created_at < $1 \
                     OR COALESCE(refreshed_at, created_at) < $2 LIMIT $3)",
                    )
                    .bind(micros(outlived.made_before))
                    .bind(micros(outlived.used_before))
                    .bind(limit)
                    .execute(&self.pool)
                    .await
                }
                Expired::AuditEntries { written_before } => {
                    trace::query(
                        "DELETE FROM auth_audit_log_entries WHERE id IN (SELECT id FROM auth_audit_log_entries WHERE \
                     created_at < $1 LIMIT $2)",
                    )
                    .bind(micros(written_before))
                    .bind(limit)
                    .execute(&self.pool)
                    .await
                }
                // With its rows, by `ON DELETE CASCADE`: its way in, a code or a link it was never sent.
                Expired::UnconfirmedSignUps { emailed_before } => {
                    trace::query(
                        "DELETE FROM auth_users WHERE id IN (SELECT id FROM auth_users WHERE signed_up = 1 AND confirmed_at IS NULL \
                     AND COALESCE(email_sent_at, created_at) < $1 LIMIT $2)",
                    )
                    .bind(micros(emailed_before))
                    .bind(limit)
                    .execute(&self.pool)
                    .await
                }
                Expired::Tickets { made_before } => trace::query(
                    "DELETE FROM auth_second_step_tickets WHERE token_hash IN (SELECT token_hash FROM auth_second_step_tickets \
                     WHERE created_at < $1 LIMIT $2)",
                )
                .bind(micros(made_before))
                .bind(limit)
                .execute(&self.pool)
                .await,
            };
        Ok(deleted.map_err(failed)?.rows_affected())
    }
}

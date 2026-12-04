//! What only signing in with a provider keeps: its flows in `oidc_flows`, which no other method's store
//! reads.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::Row;

use super::identities::linked;
use super::{PgStore, failed};
use crate::core::error::StoreError;
use crate::core::secret::Secret;
use crate::methods::oidc::store::{Account, Answered, Flow, NewFlow, OidcStore};
use crate::store::{Grant, Link, Linked};

#[async_trait]
impl OidcStore for PgStore {
    async fn save_flow(&self, new: &NewFlow, now: DateTime<Utc>) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO oidc_flows (id, state_hash, browser_hash, provider, code_challenge, redirect_to, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(new.id)
        .bind(new.state_hash.expose())
        .bind(new.browser_hash.expose())
        .bind(&new.provider)
        .bind(new.code_challenge.expose())
        .bind(&new.redirect_to)
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(failed)?;
        Ok(())
    }

    async fn flow(&self, state_hash: &Secret<String>) -> Result<Option<Flow>, StoreError> {
        let row =
            sqlx::query("SELECT provider, browser_hash, redirect_to, created_at FROM oidc_flows WHERE state_hash = $1")
                .bind(state_hash.expose())
                .fetch_optional(&self.pool)
                .await
                .map_err(failed)?;
        let Some(row) = row else { return Ok(None) };
        let flow = || -> Result<Flow, sqlx::Error> {
            Ok(Flow {
                provider: row.try_get("provider")?,
                browser_hash: Secret::new(row.try_get("browser_hash")?),
                redirect_to: row.try_get("redirect_to")?,
                created_at: row.try_get("created_at")?,
            })
        };
        flow().map(Some).map_err(failed)
    }

    async fn issue_code(
        &self,
        state_hash: &Secret<String>,
        code_hash: &Secret<String>,
        account: &Account,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        // The single use: of two answers with one state, the second finds no row.
        let issued = sqlx::query(
            "UPDATE oidc_flows SET state_hash = NULL, code_hash = $2, code_issued_at = $3, subject = $4, email = $5, \
             email_verified = $6 WHERE state_hash = $1",
        )
        .bind(state_hash.expose())
        .bind(code_hash.expose())
        .bind(now)
        .bind(&account.subject)
        .bind(&account.email)
        .bind(account.email_verified)
        .execute(&self.pool)
        .await
        .map_err(failed)?;
        Ok(issued.rows_affected() == 1)
    }

    async fn answered(&self, code_hash: &Secret<String>) -> Result<Option<Answered>, StoreError> {
        let row = sqlx::query(
            "SELECT provider, code_challenge, code_issued_at, subject, email, email_verified, code_used_at \
             FROM oidc_flows WHERE code_hash = $1",
        )
        .bind(code_hash.expose())
        .fetch_optional(&self.pool)
        .await
        .map_err(failed)?;
        let Some(row) = row else { return Ok(None) };
        let answered = || -> Result<Answered, sqlx::Error> {
            Ok(Answered {
                provider: row.try_get("provider")?,
                code_challenge: Secret::new(row.try_get("code_challenge")?),
                code_issued_at: row.try_get("code_issued_at")?,
                used: row.try_get::<Option<DateTime<Utc>>, _>("code_used_at")?.is_some(),
                account: Account {
                    // Forgotten once the code is traded.
                    subject: row.try_get::<Option<String>, _>("subject")?.unwrap_or_default(),
                    email: row.try_get("email")?,
                    email_verified: row.try_get("email_verified")?,
                },
            })
        };
        answered().map(Some).map_err(failed)
    }

    async fn redeem(
        &self,
        code_hash: &Secret<String>,
        link: Link,
        grant: Grant,
        now: DateTime<Utc>,
    ) -> Result<Option<Linked>, StoreError> {
        let mut tx = self.pool.begin().await.map_err(failed)?;
        // The user's row first (the one lock order), then the flow: of two trades of one code at once, the
        // second finds it used, and its linking and session are rolled back. The code is remembered, with
        // the session it made; the account is not.
        let Some(linked) = linked(&mut tx, &link, &grant, now).await? else {
            return Ok(None);
        };
        let used = sqlx::query(
            "UPDATE oidc_flows SET code_used_at = $2, session_id = $3, subject = NULL, email = NULL, \
             email_verified = false WHERE code_hash = $1 AND code_used_at IS NULL",
        )
        .bind(code_hash.expose())
        .bind(now)
        .bind(grant.new_session())
        .execute(&mut *tx)
        .await
        .map_err(failed)?;
        if used.rows_affected() != 1 {
            return Ok(None);
        }
        tx.commit().await.map_err(failed)?;
        Ok(Some(linked))
    }

    async fn end_reused(&self, code_hash: &Secret<String>) -> Result<u64, StoreError> {
        // Its refresh tokens go with it (ON DELETE CASCADE), and the bearer check refuses its access tokens.
        let ended = sqlx::query(
            "DELETE FROM sessions WHERE id = (SELECT session_id FROM oidc_flows \
             WHERE code_hash = $1 AND code_used_at IS NOT NULL)",
        )
        .bind(code_hash.expose())
        .execute(&self.pool)
        .await
        .map_err(failed)?;
        Ok(ended.rows_affected())
    }

    async fn delete_expired_flows(
        &self,
        unanswered_before: DateTime<Utc>,
        issued_before: DateTime<Utc>,
        limit: u32,
    ) -> Result<u64, StoreError> {
        let deleted = sqlx::query(
            "DELETE FROM oidc_flows WHERE id IN (SELECT id FROM oidc_flows \
             WHERE (code_issued_at IS NULL AND created_at < $1) OR code_issued_at < $2 LIMIT $3 FOR UPDATE SKIP LOCKED)",
        )
        .bind(unanswered_before)
        .bind(issued_before)
        .bind(i64::from(limit))
        .execute(&self.pool)
        .await;
        Ok(deleted.map_err(failed)?.rows_affected())
    }
}

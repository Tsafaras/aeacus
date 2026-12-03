//! What only links keep: their tokens' hashes, in `magic_link_tokens`, and the PKCE flows, in
//! `magic_link_flows`, which no other method's store reads.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::Row;
use uuid::Uuid;

use super::sessions::create_session;
use super::users::{confirm, stamp_email, user};
use super::{PgStore, failed};
use crate::core::error::StoreError;
use crate::core::model::User;
use crate::core::secret::Secret;
use crate::methods::magic_link::store::{AfterLink, FlowState, LinkToken, MagicLinkStore, NewFlow, Redeemed};
use crate::store::NewSession;

#[async_trait]
impl MagicLinkStore for PgStore {
    async fn save_link_token(
        &self,
        user: &User,
        confirmation: bool,
        token_hash: &Secret<String>,
        flow: Option<NewFlow>,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await.map_err(failed)?;
        let flow_id = flow.as_ref().map(|flow| flow.id);
        if let Some(flow) = flow {
            sqlx::query(
                "INSERT INTO magic_link_flows (id, user_id, auth_code, code_challenge, created_at) \
                 VALUES ($1, $2, $3, $4, $5)",
            )
            .bind(flow.id)
            .bind(user.id)
            .bind(flow.auth_code.expose())
            .bind(flow.code_challenge.expose())
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(failed)?;
        }
        // One link of a kind to a user: the one before is gone.
        sqlx::query(
            "INSERT INTO magic_link_tokens (user_id, confirmation, token_hash, flow_id, created_at) \
             VALUES ($1, $2, $3, $4, $5) ON CONFLICT (user_id, confirmation) \
             DO UPDATE SET token_hash = $3, flow_id = $4, created_at = $5",
        )
        .bind(user.id)
        .bind(confirmation)
        .bind(token_hash.expose())
        .bind(flow_id)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(failed)?;
        stamp_email(&mut tx, user.id, now).await.map_err(failed)?;
        tx.commit().await.map_err(failed)
    }

    async fn link_token(
        &self,
        confirmation: bool,
        token_hash: &Secret<String>,
    ) -> Result<Option<LinkToken>, StoreError> {
        let mut connection = self.pool.acquire().await.map_err(failed)?;
        let row = sqlx::query(
            "SELECT user_id, created_at FROM magic_link_tokens WHERE token_hash = $1 AND confirmation = $2",
        )
        .bind(token_hash.expose())
        .bind(confirmation)
        .fetch_optional(&mut *connection)
        .await
        .map_err(failed)?;
        let Some(row) = row else { return Ok(None) };
        let saved_at: DateTime<Utc> = row.try_get("created_at").map_err(failed)?;
        let found = user(&mut connection, row.try_get("user_id").map_err(failed)?).await;
        Ok(found.map_err(failed)?.map(|user| LinkToken { user, saved_at }))
    }

    async fn redeem_link_token(
        &self,
        confirmation: bool,
        token_hash: &Secret<String>,
        confirm_address: bool,
        then: AfterLink,
        now: DateTime<Utc>,
    ) -> Result<Option<Redeemed>, StoreError> {
        let mut tx = self.pool.begin().await.map_err(failed)?;
        // The single use: of two requests with one token, the second finds no row to delete.
        let row = sqlx::query(
            "DELETE FROM magic_link_tokens WHERE token_hash = $1 AND confirmation = $2 RETURNING user_id, flow_id",
        )
        .bind(token_hash.expose())
        .bind(confirmation)
        .fetch_optional(&mut *tx)
        .await
        .map_err(failed)?;
        let Some(row) = row else { return Ok(None) };
        let id: Uuid = row.try_get("user_id").map_err(failed)?;
        let flow_id: Option<Uuid> = row.try_get("flow_id").map_err(failed)?;
        let code = match &then {
            AfterLink::Session(_) => None,
            AfterLink::AuthCode => {
                let code: Option<String> = sqlx::query_scalar(
                    "UPDATE magic_link_flows SET code_issued_at = $2 WHERE id = $1 RETURNING auth_code",
                )
                .bind(flow_id)
                .bind(now)
                .fetch_optional(&mut *tx)
                .await
                .map_err(failed)?;
                // Dropping the transaction here leaves the token as it was.
                let Some(code) = code else {
                    return Ok(Some(Redeemed::NoFlow));
                };
                Some(Secret::new(code))
            }
        };
        // The user's other link, of the other kind, goes too: a link used ends what was asked.
        sqlx::query("DELETE FROM magic_link_tokens WHERE user_id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(failed)?;
        if confirm_address {
            confirm(&mut tx, id, now).await.map_err(failed)?;
        }
        let redeemed = match (then, code) {
            (AfterLink::Session(session), _) => {
                create_session(&mut tx, &session, now).await.map_err(failed)?;
                user(&mut tx, id)
                    .await
                    .map_err(failed)?
                    .map(|user| Redeemed::Session(Box::new(user)))
            }
            (AfterLink::AuthCode, Some(code)) => Some(Redeemed::AuthCode(code)),
            (AfterLink::AuthCode, None) => Some(Redeemed::NoFlow),
        };
        tx.commit().await.map_err(failed)?;
        Ok(redeemed)
    }

    async fn flow_by_auth_code(&self, auth_code: &Secret<String>) -> Result<Option<FlowState>, StoreError> {
        let row =
            sqlx::query("SELECT user_id, code_challenge, code_issued_at FROM magic_link_flows WHERE auth_code = $1")
                .bind(auth_code.expose())
                .fetch_optional(&self.pool)
                .await
                .map_err(failed)?;
        let flow = |row: sqlx::postgres::PgRow| -> Result<FlowState, sqlx::Error> {
            Ok(FlowState {
                user_id: row.try_get("user_id")?,
                code_challenge: Secret::new(row.try_get("code_challenge")?),
                code_issued_at: row.try_get("code_issued_at")?,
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
        let deleted: Option<Uuid> =
            sqlx::query_scalar("DELETE FROM magic_link_flows WHERE auth_code = $1 RETURNING user_id")
                .bind(auth_code.expose())
                .fetch_optional(&mut *tx)
                .await
                .map_err(failed)?;
        if deleted != Some(session.user_id) {
            return Ok(None);
        }
        create_session(&mut tx, &session, now).await.map_err(failed)?;
        let signed_in = user(&mut tx, session.user_id).await.map_err(failed)?;
        tx.commit().await.map_err(failed)?;
        Ok(signed_in)
    }

    async fn delete_expired_links(&self, saved_before: DateTime<Utc>, limit: u32) -> Result<u64, StoreError> {
        let deleted = sqlx::query(
            "DELETE FROM magic_link_tokens WHERE (user_id, confirmation) IN (SELECT user_id, confirmation FROM \
             magic_link_tokens WHERE created_at < $1 LIMIT $2 FOR UPDATE SKIP LOCKED)",
        )
        .bind(saved_before)
        .bind(i64::from(limit))
        .execute(&self.pool)
        .await;
        Ok(deleted.map_err(failed)?.rows_affected())
    }

    async fn delete_expired_flows(
        &self,
        unopened_before: DateTime<Utc>,
        code_issued_before: DateTime<Utc>,
        limit: u32,
    ) -> Result<u64, StoreError> {
        let deleted = sqlx::query(
            "DELETE FROM magic_link_flows WHERE id IN (SELECT id FROM magic_link_flows WHERE \
             (code_issued_at IS NULL AND created_at < $1) OR code_issued_at < $2 LIMIT $3 FOR UPDATE SKIP LOCKED)",
        )
        .bind(unopened_before)
        .bind(code_issued_before)
        .bind(i64::from(limit))
        .execute(&self.pool)
        .await;
        Ok(deleted.map_err(failed)?.rows_affected())
    }
}

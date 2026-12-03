//! What only links keep: their tokens (with the codes', see [`super::one_time_tokens`]) and the PKCE
//! flows, in `flow_state`.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::Row;
use uuid::Uuid;

use super::logins::user;
use super::one_time_tokens::token_type;
use super::sessions::create_session;
use super::{PgStore, failed};
use crate::core::error::StoreError;
use crate::core::model::User;
use crate::core::secret::Secret;
use crate::methods::LinkKind;
use crate::methods::magic_link::store::{AfterLink, FlowState, MagicLinkStore, NewFlow, Redeemed};
use crate::store::NewSession;

#[async_trait]
impl MagicLinkStore for PgStore {
    async fn save_link_token(
        &self,
        user: &User,
        kind: LinkKind,
        token_hash: &Secret<String>,
        flow: Option<NewFlow>,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        self.save_one_time_token(user, kind, token_hash, flow, now).await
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
    async fn redeem_link_token(
        &self,
        kind: LinkKind,
        token_hash: &Secret<String>,
        confirm: bool,
        then: AfterLink,
        now: DateTime<Utc>,
    ) -> Result<Option<Redeemed>, StoreError> {
        self.redeem_one_time_token(kind, token_hash, confirm, then, now).await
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
}

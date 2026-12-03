//! What only e-mailed codes keep: their hashes (with links' tokens, see [`super::one_time_tokens`]) and
//! the tries at them.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::Row;
use uuid::Uuid;

use super::one_time_tokens::token_type;
use super::{PgStore, failed};
use crate::core::error::StoreError;
use crate::core::model::User;
use crate::core::secret::Secret;
use crate::methods::LinkKind;
use crate::methods::email_code::store::{CodeAttempt, EmailCodeStore};
use crate::methods::magic_link::store::{AfterLink, Redeemed};
use crate::store::NewSession;

#[async_trait]
impl EmailCodeStore for PgStore {
    async fn save_code(
        &self,
        user: &User,
        kind: LinkKind,
        code_hash: &Secret<String>,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        self.save_one_time_token(user, kind, code_hash, None, now).await
    }

    async fn code_attempt(
        &self,
        user_id: Uuid,
        kind: LinkKind,
        now: DateTime<Utc>,
    ) -> Result<Option<CodeAttempt>, StoreError> {
        // One statement: the try is counted as the hash is read, and two at once are counted as two.
        let row = sqlx::query(
            "UPDATE one_time_tokens SET attempts = LEAST(attempts + 1, 32767), updated_at = $3 \
             WHERE user_id = $1 AND token_type = $2::one_time_token_type AND token_hash LIKE 'code\\_%' \
             RETURNING token_hash, attempts",
        )
        .bind(user_id)
        .bind(token_type(kind))
        .bind(now.naive_utc())
        .fetch_optional(&self.pool)
        .await
        .map_err(failed)?;
        let Some(row) = row else { return Ok(None) };
        let attempts: i16 = row.try_get("attempts").map_err(failed)?;
        Ok(Some(CodeAttempt {
            token_hash: Secret::new(row.try_get("token_hash").map_err(failed)?),
            attempts: u32::try_from(attempts).unwrap_or(u32::MAX),
        }))
    }
    /// The step a link's token is used up by, with a session after it.
    async fn redeem_code(
        &self,
        kind: LinkKind,
        code_hash: &Secret<String>,
        confirm: bool,
        session: NewSession,
        now: DateTime<Utc>,
    ) -> Result<Option<User>, StoreError> {
        let then = AfterLink::Session(session);
        let redeemed = self.redeem_one_time_token(kind, code_hash, confirm, then, now).await?;
        Ok(match redeemed {
            Some(Redeemed::Session(user)) => Some(*user),
            // A session follows, never a code: nothing else is answered.
            _ => None,
        })
    }
}

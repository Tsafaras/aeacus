//! A login's one-time tokens (`one_time_tokens`, and a copy in its own row), which e-mailed codes and
//! links share: one of a kind to a login, whichever method saved it. Each method's store reaches them
//! through these two steps.

use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::logins::{confirm, user};
use super::sessions::create_session;
use super::{PgStore, failed};
use crate::core::error::StoreError;
use crate::core::model::User;
use crate::core::secret::Secret;
use crate::methods::LinkKind;
use crate::methods::magic_link::store::{AfterLink, NewFlow, Redeemed};

pub(super) fn token_type(kind: LinkKind) -> &'static str {
    match kind {
        LinkKind::Recovery => "recovery_token",
        LinkKind::Confirmation => "confirmation_token",
    }
}

impl PgStore {
    pub(super) async fn save_one_time_token(
        &self,
        user: &User,
        kind: LinkKind,
        token_hash: &Secret<String>,
        flow: Option<NewFlow>,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await.map_err(failed)?;
        let update = match kind {
            LinkKind::Recovery => {
                "UPDATE users SET recovery_token = $2, recovery_sent_at = $3, updated_at = $3 WHERE id = $1"
            }
            LinkKind::Confirmation => {
                "UPDATE users SET confirmation_token = $2, confirmation_sent_at = $3, updated_at = $3 WHERE id = $1"
            }
        };
        sqlx::query(update)
            .bind(user.id)
            .bind(token_hash.expose())
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(failed)?;
        // One token of a kind to a login: the one before is gone.
        sqlx::query("DELETE FROM one_time_tokens WHERE user_id = $1 AND token_type = $2::one_time_token_type")
            .bind(user.id)
            .bind(token_type(kind))
            .execute(&mut *tx)
            .await
            .map_err(failed)?;
        sqlx::query(
            "INSERT INTO one_time_tokens (id, user_id, token_type, token_hash, relates_to, created_at, updated_at) \
             VALUES ($1, $2, $3::one_time_token_type, $4, $5, $6, $6)",
        )
        .bind(Uuid::new_v4())
        .bind(user.id)
        .bind(token_type(kind))
        .bind(token_hash.expose())
        .bind(user.email.to_lowercase())
        .bind(now.naive_utc())
        .execute(&mut *tx)
        .await
        .map_err(failed)?;
        if let Some(flow) = flow {
            sqlx::query(
                "INSERT INTO flow_state (id, user_id, auth_code, code_challenge_method, code_challenge, provider_type, \
                 provider_access_token, provider_refresh_token, created_at, updated_at, authentication_method) \
                 VALUES ($1, $2, $3, 's256', $4, $5, '', '', $6, $6, $5)",
            )
            .bind(flow.id)
            .bind(user.id)
            .bind(flow.auth_code.expose())
            .bind(flow.code_challenge.expose())
            .bind(&flow.authentication_method)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(failed)?;
        }
        tx.commit().await.map_err(failed)
    }

    pub(super) async fn redeem_one_time_token(
        &self,
        kind: LinkKind,
        token_hash: &Secret<String>,
        confirm_address: bool,
        then: AfterLink,
        now: DateTime<Utc>,
    ) -> Result<Option<Redeemed>, StoreError> {
        let mut tx = self.pool.begin().await.map_err(failed)?;
        // The single use: of two requests with one token, the second finds no row to delete.
        let id: Option<Uuid> = sqlx::query_scalar(
            "DELETE FROM one_time_tokens WHERE token_type = $1::one_time_token_type AND token_hash = $2 \
             RETURNING user_id",
        )
        .bind(token_type(kind))
        .bind(token_hash.expose())
        .fetch_optional(&mut *tx)
        .await
        .map_err(failed)?;
        let Some(id) = id else { return Ok(None) };
        let code = match &then {
            AfterLink::Session(_) => None,
            AfterLink::AuthCode { authentication_method } => {
                let code: Option<Option<String>> = sqlx::query_scalar(
                    "UPDATE flow_state SET auth_code_issued_at = $3, updated_at = $3 WHERE id = (SELECT id FROM \
                     flow_state WHERE user_id = $1 AND authentication_method = $2 ORDER BY created_at DESC LIMIT 1) \
                     RETURNING auth_code",
                )
                .bind(id)
                .bind(authentication_method)
                .bind(now)
                .fetch_optional(&mut *tx)
                .await
                .map_err(failed)?;
                // Dropping the transaction here leaves the token as it was.
                let Some(code) = code.flatten() else {
                    return Ok(Some(Redeemed::NoFlow));
                };
                Some(Secret::new(code))
            }
        };
        let clear = match kind {
            LinkKind::Recovery => "UPDATE users SET recovery_token = '', updated_at = $2 WHERE id = $1",
            LinkKind::Confirmation => "UPDATE users SET confirmation_token = '', updated_at = $2 WHERE id = $1",
        };
        sqlx::query(clear)
            .bind(id)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(failed)?;
        sqlx::query("DELETE FROM one_time_tokens WHERE user_id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(failed)?;
        if confirm_address {
            confirm(&mut tx, id, now).await.map_err(failed)?;
            if kind == LinkKind::Confirmation {
                sqlx::query(
                    "UPDATE identities SET identity_data = identity_data || '{\"email_verified\": true}'::jsonb, \
                     updated_at = $2 WHERE user_id = $1 AND provider = 'email'",
                )
                .bind(id)
                .bind(now)
                .execute(&mut *tx)
                .await
                .map_err(failed)?;
            }
        }
        let redeemed = match (then, code) {
            (AfterLink::Session(session), _) => {
                create_session(&mut tx, &session, now).await.map_err(failed)?;
                user(&mut tx, id)
                    .await
                    .map_err(failed)?
                    .map(|user| Redeemed::Session(Box::new(user)))
            }
            (AfterLink::AuthCode { .. }, Some(code)) => Some(Redeemed::AuthCode(code)),
            (AfterLink::AuthCode { .. }, None) => Some(Redeemed::NoFlow),
        };
        tx.commit().await.map_err(failed)?;
        Ok(redeemed)
    }
}

//! What only links keep: their tokens' hashes, in `magic_link_tokens`, and the PKCE flows, in
//! `magic_link_flows`, which no other method's store reads.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::Row;
use uuid::Uuid;

use super::audit::record;
use super::identities::has_identity;
use super::sessions::grant as make;
use super::users::{confirm, lock_user, stamp_email, user};
use super::{PgStore, failed};
use crate::core::audit::AuditEntry;
use crate::core::error::StoreError;
use crate::core::model::{EMAIL, User};
use crate::core::secret::Secret;
use crate::methods::magic_link::store::{
    AfterLink, CodeOutcome, CodeTry, LinkToken, MagicLinkStore, NewFlow, Redeemed,
};
use crate::methods::{CODE_REUSED, NotUsed};
use crate::store::Grant;
use crate::store::trace;

/// Ends the session a user's code made, used again: RFC 6749 section 4.1.2, "SHOULD revoke (when
/// possible) all tokens previously issued based on that authorization code". Its refresh tokens go with
/// it, and its access tokens are refused by the bearer check, which finds no session.
async fn end_session(
    connection: &mut sqlx::PgConnection,
    user_id: Uuid,
    session_id: Option<Uuid>,
    now: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    let Some(session_id) = session_id else { return Ok(()) };
    let ended = trace::query("DELETE FROM sessions WHERE id = $1")
        .bind(session_id)
        .execute(&mut *connection)
        .await?;
    if ended.rows_affected() > 0 {
        let entry = AuditEntry::session_ended(user_id, session_id, CODE_REUSED, now);
        record(&mut *connection, &entry).await?;
    }
    Ok(())
}

#[async_trait]
impl MagicLinkStore for PgStore {
    async fn save_link_token(
        &self,
        user: &User,
        confirmation: bool,
        token_hash: &Secret<String>,
        flow: Option<NewFlow>,
        again: Option<Uuid>,
        now: DateTime<Utc>,
        entry: Option<AuditEntry>,
    ) -> Result<(), StoreError> {
        let mut tx = trace::begin(&self.pool).await.map_err(failed)?;
        // The user's row first (`lock_user`); a user deleted meanwhile fails the insert's foreign key.
        lock_user(&mut tx, user.id).await.map_err(failed)?;
        let flow_id = flow.as_ref().map(|flow| flow.id);
        if let Some(flow) = flow {
            trace::query(
                "INSERT INTO magic_link_flows (id, user_id, code_challenge, created_at, asked_by) \
                 VALUES ($1, $2, $3, $4, $5)",
            )
            .bind(flow.id)
            .bind(user.id)
            .bind(flow.code_challenge.expose())
            .bind(now)
            .bind(again)
            .execute(&mut *tx)
            .await
            .map_err(failed)?;
        }
        // One link of a kind to a user, and one to prove it again beside it, so that a stranger's request
        // for a sign-in link takes no such link away: the one before is gone.
        trace::query(
            "INSERT INTO magic_link_tokens (user_id, confirmation, again, token_hash, flow_id, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (user_id, confirmation, again) \
             DO UPDATE SET token_hash = $4, flow_id = $5, created_at = $6",
        )
        .bind(user.id)
        .bind(confirmation)
        .bind(again.is_some())
        .bind(token_hash.expose())
        .bind(flow_id)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(failed)?;
        // A link to prove the user again is outside the address's interval: it neither claims nor moves it.
        if again.is_none() {
            stamp_email(&mut tx, user.id, now).await.map_err(failed)?;
        }
        if let Some(entry) = &entry {
            record(&mut *tx, entry).await.map_err(failed)?;
        }
        trace::commit(tx).await.map_err(failed)
    }

    async fn link_token(
        &self,
        confirmation: bool,
        token_hash: &Secret<String>,
    ) -> Result<Option<LinkToken>, StoreError> {
        let mut connection = trace::acquire(&self.pool).await.map_err(failed)?;
        let row = trace::query(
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
        let mut tx = trace::begin(&self.pool).await.map_err(failed)?;
        // Whose it is, unlocked, then the user's row locked first (`lock_user`).
        let owner: Option<Uuid> =
            trace::query_scalar("SELECT user_id FROM magic_link_tokens WHERE token_hash = $1 AND confirmation = $2")
                .bind(token_hash.expose())
                .bind(confirmation)
                .fetch_optional(&mut *tx)
                .await
                .map_err(failed)?;
        let Some(id) = owner else { return Ok(None) };
        if !lock_user(&mut tx, id).await.map_err(failed)? {
            return Ok(None);
        }
        // A link proves the address: once it is no longer a way in, no link e-mailed to it works.
        if !has_identity(&mut tx, id, EMAIL).await.map_err(failed)? {
            return Ok(Some(Redeemed::WayInRemoved));
        }
        // The single use: of two requests with one token, the second finds no row to delete.
        let flow_id: Option<Option<Uuid>> = trace::query_scalar(
            "DELETE FROM magic_link_tokens WHERE token_hash = $1 AND confirmation = $2 AND user_id = $3 \
             RETURNING flow_id",
        )
        .bind(token_hash.expose())
        .bind(confirmation)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(failed)?;
        let Some(flow_id) = flow_id else { return Ok(None) };
        if let AfterLink::AuthCode(code_hash, _) = &then {
            let issued =
                trace::query("UPDATE magic_link_flows SET code_issued_at = $2, auth_code_hash = $3 WHERE id = $1")
                    .bind(flow_id)
                    .bind(now)
                    .bind(code_hash.expose())
                    .execute(&mut *tx)
                    .await
                    .map_err(failed)?;
            // Dropping the transaction here leaves the token as it was.
            if issued.rows_affected() == 0 {
                return Ok(Some(Redeemed::NoFlow));
            }
        }
        // The user's other link, of the other kind, goes too: a link used ends what was asked.
        trace::query("DELETE FROM magic_link_tokens WHERE user_id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(failed)?;
        if confirm_address {
            confirm(&mut tx, id, now).await.map_err(failed)?;
        }
        let redeemed = match then {
            AfterLink::Session(grant) => {
                // The session it was to be added to has ended: dropped here, the link is not used up.
                if !make(&mut tx, &grant, now).await.map_err(failed)? {
                    return Ok(None);
                }
                user(&mut tx, id)
                    .await
                    .map_err(failed)?
                    .map(|user| Redeemed::Session(Box::new(user)))
            }
            AfterLink::AuthCode(_, entry) => {
                record(&mut *tx, &entry).await.map_err(failed)?;
                Some(Redeemed::AuthCode)
            }
        };
        trace::commit(tx).await.map_err(failed)?;
        Ok(redeemed)
    }

    async fn try_auth_code(
        &self,
        auth_code_hash: &Secret<String>,
        verifies: &(dyn Fn(Secret<String>) -> bool + Sync),
        now: DateTime<Utc>,
    ) -> Result<Option<CodeTry>, StoreError> {
        let mut tx = trace::begin(&self.pool).await.map_err(failed)?;
        // Whose it is, unlocked; the user's row locked first (`lock_user`), then the flow's.
        let owner: Option<Uuid> = trace::query_scalar("SELECT user_id FROM magic_link_flows WHERE auth_code_hash = $1")
            .bind(auth_code_hash.expose())
            .fetch_optional(&mut *tx)
            .await
            .map_err(failed)?;
        let Some(user_id) = owner else { return Ok(None) };
        if !lock_user(&mut tx, user_id).await.map_err(failed)? {
            return Ok(None);
        }
        let row = trace::query(
            "SELECT id, code_challenge, code_issued_at, code_used_at, session_id, asked_by FROM magic_link_flows \
             WHERE auth_code_hash = $1 AND user_id = $2 FOR UPDATE",
        )
        .bind(auth_code_hash.expose())
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(failed)?;
        let Some(row) = row else { return Ok(None) };
        let flow_id: Uuid = row.try_get("id").map_err(failed)?;
        let code_issued_at: Option<DateTime<Utc>> = row.try_get("code_issued_at").map_err(failed)?;
        let used_at: Option<DateTime<Utc>> = row.try_get("code_used_at").map_err(failed)?;
        let session_id: Option<Uuid> = row.try_get("session_id").map_err(failed)?;
        let asked_by: Option<Uuid> = row.try_get("asked_by").map_err(failed)?;
        let challenge = Secret::new(row.try_get("code_challenge").map_err(failed)?);
        let outcome = if used_at.is_some() {
            end_session(&mut tx, user_id, session_id, now).await.map_err(failed)?;
            CodeOutcome::UsedBefore
        } else if verifies(challenge) {
            CodeOutcome::Verified
        } else {
            // One guess at the verifier: whoever intercepted the code gets no second.
            trace::query("UPDATE magic_link_flows SET code_used_at = $2 WHERE id = $1")
                .bind(flow_id)
                .bind(now)
                .execute(&mut *tx)
                .await
                .map_err(failed)?;
            CodeOutcome::WrongVerifier
        };
        let Some(user) = user(&mut tx, user_id).await.map_err(failed)? else {
            return Ok(None);
        };
        trace::commit(tx).await.map_err(failed)?;
        Ok(Some(CodeTry {
            user,
            code_issued_at,
            asked_by,
            outcome,
        }))
    }

    async fn redeem_auth_code(
        &self,
        auth_code_hash: &Secret<String>,
        grant: Grant,
        now: DateTime<Utc>,
    ) -> Result<Result<User, NotUsed>, StoreError> {
        let user_id = grant.user_id();
        let mut tx = trace::begin(&self.pool).await.map_err(failed)?;
        if !lock_user(&mut tx, user_id).await.map_err(failed)? {
            return Ok(Err(NotUsed::Gone));
        }
        // The code stands for the link, which proves the address: see `redeem_link_token`.
        if !has_identity(&mut tx, user_id, EMAIL).await.map_err(failed)? {
            return Ok(Err(NotUsed::WayInRemoved));
        }
        let row = trace::query(
            "SELECT id, code_used_at, session_id FROM magic_link_flows WHERE auth_code_hash = $1 AND user_id = $2 \
             FOR UPDATE",
        )
        .bind(auth_code_hash.expose())
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(failed)?;
        let Some(row) = row else { return Ok(Err(NotUsed::Gone)) };
        let flow_id: Uuid = row.try_get("id").map_err(failed)?;
        let used_at: Option<DateTime<Utc>> = row.try_get("code_used_at").map_err(failed)?;
        // The single use: of two requests with one code, the second finds it used, and the session the
        // first made is ended, as for any second use.
        if used_at.is_some() {
            let session_id = row.try_get("session_id").map_err(failed)?;
            end_session(&mut tx, user_id, session_id, now).await.map_err(failed)?;
            trace::commit(tx).await.map_err(failed)?;
            return Ok(Err(NotUsed::Gone));
        }
        // The row stays, marked with the session it made if it made one, until the code would have run out.
        trace::query("UPDATE magic_link_flows SET code_used_at = $2, session_id = $3 WHERE id = $1")
            .bind(flow_id)
            .bind(now)
            .bind(grant.new_session())
            .execute(&mut *tx)
            .await
            .map_err(failed)?;
        if !make(&mut tx, &grant, now).await.map_err(failed)? {
            return Ok(Err(NotUsed::Gone));
        }
        let signed_in = user(&mut tx, user_id).await.map_err(failed)?;
        trace::commit(tx).await.map_err(failed)?;
        Ok(signed_in.ok_or(NotUsed::Gone))
    }

    async fn delete_expired_links(&self, saved_before: DateTime<Utc>, limit: u32) -> Result<u64, StoreError> {
        let deleted = trace::query(
            "DELETE FROM magic_link_tokens WHERE token_hash IN (SELECT token_hash FROM \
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
        let deleted = trace::query(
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

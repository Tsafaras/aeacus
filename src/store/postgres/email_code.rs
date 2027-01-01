//! What only e-mailed codes keep: their hashes and the tries at them, in `email_codes`, which no other
//! method's store reads.

use async_trait::async_trait;
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use sqlx::Row;
use uuid::Uuid;

use super::identities::has_identity;
use super::sessions::grant as make;
use super::users::{confirm, email_used, lock_user, stamp_email, user};
use super::{PgStore, at, failed};
use crate::core::error::StoreError;
use crate::core::model::{EMAIL, User};
use crate::core::secret::Secret;
use crate::methods::NotUsed;
use crate::methods::email_code::store::{CodeAttempt, EmailCodeStore, Tried};
use crate::store::Grant;
use crate::store::trace;

#[async_trait]
impl EmailCodeStore for PgStore {
    async fn save_code(
        &self,
        request_hash: &Secret<String>,
        user: &User,
        code_hash: &Secret<String>,
        again: Option<Uuid>,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        let mut tx = trace::begin(&self.pool).await.map_err(failed)?;
        // The user's row first (`lock_user`); a user deleted meanwhile fails the insert's foreign key.
        lock_user(&mut tx, user.id).await.map_err(failed)?;
        // One code to a request: the one before is gone, and its tries with it. The user's tries at codes
        // that prove it again are kept: a new code is no way round them.
        trace::query(
            "INSERT INTO email_codes (request_hash, user_id, code_hash, session_id, created_at) \
             VALUES ($1, $2, $3, $4, $5) ON CONFLICT (request_hash) \
             DO UPDATE SET user_id = $2, code_hash = $3, attempts = 0, session_id = $4, created_at = $5",
        )
        .bind(request_hash.expose())
        .bind(user.id)
        .bind(code_hash.expose())
        .bind(again)
        .bind(now.to_sqlx())
        .execute(&mut *tx)
        .await
        .map_err(failed)?;
        // A code to prove the user again is outside the address's interval: it neither claims nor moves it.
        if again.is_none() {
            stamp_email(&mut tx, user.id, now).await.map_err(failed)?;
        }
        trace::commit(tx).await.map_err(failed)
    }

    async fn code_attempt(
        &self,
        request_hash: &Secret<String>,
        session: Option<Uuid>,
        now: Timestamp,
        quiet_before: Timestamp,
    ) -> Result<Tried, StoreError> {
        // One statement: the try is counted as the hash is read, and two at once are counted as two; for
        // a code that proves the user again, counted for the user as well, across codes (RFC 4226 section
        // 7.3: "across login sessions to prevent attacks based on multiple parallel guessing"), if it is
        // made by the session that asked. The row is made if the request has none, and written with the
        // same count for another session: whatever the request, one row is written, and one commit made.
        let row = trace::query(
            "WITH code AS (INSERT INTO email_codes AS kept (request_hash, attempts, created_at) VALUES ($1, 1, $2) \
             ON CONFLICT (request_hash) DO UPDATE SET attempts = CASE \
             WHEN kept.session_id IS NULL OR kept.session_id = $4 THEN LEAST(kept.attempts + 1, 32767) \
             ELSE kept.attempts END RETURNING user_id, code_hash, attempts, session_id, created_at), \
             tried AS (INSERT INTO email_code_tries AS tries (user_id, attempts, attempted_at) \
             SELECT user_id, 1, $2 FROM code WHERE session_id = $4 ON CONFLICT (user_id) DO UPDATE SET \
             attempted_at = $2, \
             attempts = CASE WHEN tries.attempted_at <= $3 THEN 1 ELSE LEAST(tries.attempts + 1, 32767) END \
             RETURNING attempts) \
             SELECT user_id, code_hash, attempts, session_id, created_at, \
             (SELECT attempts FROM tried) AS again_attempts FROM code",
        )
        .summary("INSERT email_codes INSERT email_code_tries SELECT email_codes")
        .bind(request_hash.expose())
        .bind(now.to_sqlx())
        .bind(quiet_before.to_sqlx())
        .bind(session)
        .fetch_one(&self.pool)
        .await
        .map_err(failed)?;
        let Some(user_id) = row.try_get("user_id").map_err(failed)? else {
            return Ok(Tried::NoCode);
        };
        let asked_by: Option<Uuid> = row.try_get("session_id").map_err(failed)?;
        if asked_by.is_some() && asked_by != session {
            return Ok(Tried::OtherSession(user_id));
        }
        let attempts: i16 = row.try_get("attempts").map_err(failed)?;
        let again: Option<i16> = row.try_get("again_attempts").map_err(failed)?;
        Ok(Tried::Code(CodeAttempt {
            user_id,
            code_hash: Secret::new(row.try_get("code_hash").map_err(failed)?),
            attempts: u32::try_from(attempts).unwrap_or(u32::MAX),
            saved_at: at(&row, "created_at").map_err(failed)?,
            again_attempts: again.map(|again| u32::try_from(again).unwrap_or(u32::MAX)),
        }))
    }

    async fn redeem_code(
        &self,
        request_hash: &Secret<String>,
        code_hash: &Secret<String>,
        confirm_address: bool,
        grant: Grant,
        now: Timestamp,
    ) -> Result<Result<User, NotUsed>, StoreError> {
        let user_id = grant.user_id();
        let mut tx = trace::begin(&self.pool).await.map_err(failed)?;
        // The user's row first (`lock_user`), so this and the user's deletion wait for each other.
        if !lock_user(&mut tx, user_id).await.map_err(failed)? {
            return Ok(Err(NotUsed::Gone));
        }
        // A code proves the address: once it is no longer a way in, no code e-mailed to it works.
        if !has_identity(&mut tx, user_id, EMAIL).await.map_err(failed)? {
            return Ok(Err(NotUsed::WayInRemoved));
        }
        // The single use: of two that come with one code, the second finds no row to delete. Nor is one found
        // whose code was replaced since it was tried.
        let deleted =
            trace::query("DELETE FROM email_codes WHERE request_hash = $1 AND code_hash = $2 AND user_id = $3")
                .bind(request_hash.expose())
                .bind(code_hash.expose())
                .bind(user_id)
                .execute(&mut *tx)
                .await
                .map_err(failed)?;
        if deleted.rows_affected() == 0 {
            return Ok(Err(NotUsed::Gone));
        }
        // The user's other codes go too, whichever requests': a code signed in with ends what was asked. And
        // its tries at codes that prove it again: the right one was typed.
        for statement in [
            "DELETE FROM email_codes WHERE user_id = $1",
            "DELETE FROM email_code_tries WHERE user_id = $1",
        ] {
            trace::query(statement)
                .bind(user_id)
                .execute(&mut *tx)
                .await
                .map_err(failed)?;
        }
        if confirm_address {
            confirm(&mut tx, user_id, now).await.map_err(failed)?;
        }
        // The session it was to be added to has ended: dropped here, the code is not used up.
        if !make(&mut tx, &grant, now).await.map_err(failed)? {
            return Ok(Err(NotUsed::Gone));
        }
        email_used(&mut tx, &grant).await.map_err(failed)?;
        let signed_in = user(&mut tx, user_id).await.map_err(failed)?;
        trace::commit(tx).await.map_err(failed)?;
        Ok(signed_in.ok_or(NotUsed::Gone))
    }

    async fn delete_expired_codes(
        &self,
        saved_before: Timestamp,
        tried_before: Timestamp,
        limit: u32,
    ) -> Result<u64, StoreError> {
        let codes = trace::query(
            "DELETE FROM email_codes WHERE request_hash IN (SELECT request_hash FROM email_codes \
             WHERE created_at < $1 LIMIT $2 FOR UPDATE SKIP LOCKED)",
        )
        .bind(saved_before.to_sqlx())
        .bind(i64::from(limit))
        .execute(&self.pool)
        .await;
        let codes = codes.map_err(failed)?.rows_affected();
        let tries = trace::query(
            "DELETE FROM email_code_tries WHERE user_id IN (SELECT user_id FROM email_code_tries \
             WHERE attempted_at < $1 LIMIT $2 FOR UPDATE SKIP LOCKED)",
        )
        .bind(tried_before.to_sqlx())
        .bind(i64::from(limit))
        .execute(&self.pool)
        .await;
        Ok(codes + tries.map_err(failed)?.rows_affected())
    }
}

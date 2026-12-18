//! What only e-mailed codes keep: their hashes and the tries at them, in `email_codes`, which no other
//! method's store reads.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::Row;
use uuid::Uuid;

use super::identities::has_identity;
use super::sessions::grant as make;
use super::users::{confirm, lock_user, stamp_email, user};
use super::{PgStore, failed};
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
        user: &User,
        confirmation: bool,
        code_hash: &Secret<String>,
        again: Option<Uuid>,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let mut tx = trace::begin(&self.pool).await.map_err(failed)?;
        // The user's row first (`lock_user`); a user deleted meanwhile fails the insert's foreign key.
        lock_user(&mut tx, user.id).await.map_err(failed)?;
        // One code of a kind to a user, and one to prove it again beside it, so that a stranger's request
        // for a sign-in code takes no such code away: the one before is gone, and its tries with it. The
        // user's tries at codes that prove it again are kept: a new code is no way round them.
        trace::query(
            "INSERT INTO email_codes (user_id, confirmation, code_hash, again, session_id, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (user_id, confirmation, again) \
             DO UPDATE SET code_hash = $3, attempts = 0, session_id = $5, created_at = $6",
        )
        .bind(user.id)
        .bind(confirmation)
        .bind(code_hash.expose())
        .bind(again.is_some())
        .bind(again)
        .bind(now)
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
        user_id: Uuid,
        confirmation: bool,
        session: Option<Uuid>,
        now: DateTime<Utc>,
        quiet_before: DateTime<Utc>,
    ) -> Result<Tried, StoreError> {
        // One statement: the try is counted as the hash is read, and two at once are counted as two; for
        // a code that proves the user again, counted for the user as well, across codes (RFC 4226 section
        // 7.3: "across login sessions to prevent attacks based on multiple parallel guessing"). Such a
        // code is reached only by the session that asked for it: any other try is at the code beside it.
        let row = trace::query(
            "WITH code AS (UPDATE email_codes SET attempts = LEAST(attempts + 1, 32767) \
             WHERE user_id = $1 AND confirmation = $2 AND again = EXISTS (SELECT 1 FROM email_codes \
             WHERE user_id = $1 AND confirmation = $2 AND again AND session_id = $5) \
             RETURNING code_hash, attempts, created_at, again), \
             tried AS (INSERT INTO email_code_tries AS tries (user_id, attempts, attempted_at) \
             SELECT $1, 1, $3 FROM code WHERE code.again ON CONFLICT (user_id) DO UPDATE SET attempted_at = $3, \
             attempts = CASE WHEN tries.attempted_at <= $4 THEN 1 ELSE LEAST(tries.attempts + 1, 32767) END \
             RETURNING attempts) \
             SELECT code.code_hash, code.attempts, code.created_at, (SELECT attempts FROM tried) AS again_attempts, \
             EXISTS (SELECT 1 FROM email_codes WHERE user_id = $1 AND confirmation = $2 AND again \
             AND session_id IS DISTINCT FROM $5) AS other_session \
             FROM (VALUES (1)) AS one LEFT JOIN code ON true",
        )
        .summary("UPDATE email_codes INSERT email_code_tries SELECT email_codes")
        .bind(user_id)
        .bind(confirmation)
        .bind(now)
        .bind(quiet_before)
        .bind(session)
        .fetch_one(&self.pool)
        .await
        .map_err(failed)?;
        let Some(attempts) = row.try_get::<Option<i16>, _>("attempts").map_err(failed)? else {
            let other_session: bool = row.try_get("other_session").map_err(failed)?;
            return Ok(if other_session {
                Tried::OtherSession
            } else {
                Tried::NoCode
            });
        };
        let again: Option<i16> = row.try_get("again_attempts").map_err(failed)?;
        Ok(Tried::Code(CodeAttempt {
            code_hash: Secret::new(row.try_get("code_hash").map_err(failed)?),
            attempts: u32::try_from(attempts).unwrap_or(u32::MAX),
            saved_at: row.try_get("created_at").map_err(failed)?,
            again_attempts: again.map(|again| u32::try_from(again).unwrap_or(u32::MAX)),
        }))
    }

    async fn redeem_code(
        &self,
        confirmation: bool,
        code_hash: &Secret<String>,
        confirm_address: bool,
        grant: Grant,
        now: DateTime<Utc>,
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
        // The single use: of two requests with one code, the second finds no row to delete.
        let deleted =
            trace::query("DELETE FROM email_codes WHERE user_id = $1 AND confirmation = $2 AND code_hash = $3")
                .bind(user_id)
                .bind(confirmation)
                .bind(code_hash.expose())
                .execute(&mut *tx)
                .await
                .map_err(failed)?;
        if deleted.rows_affected() == 0 {
            return Ok(Err(NotUsed::Gone));
        }
        // The user's other code, of the other kind, goes too: a code signed in with ends what was asked.
        // And its tries at codes that prove it again: the right one was typed.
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
        let signed_in = user(&mut tx, user_id).await.map_err(failed)?;
        trace::commit(tx).await.map_err(failed)?;
        Ok(signed_in.ok_or(NotUsed::Gone))
    }

    async fn delete_expired_codes(
        &self,
        saved_before: DateTime<Utc>,
        tried_before: DateTime<Utc>,
        limit: u32,
    ) -> Result<u64, StoreError> {
        let codes = trace::query(
            "DELETE FROM email_codes WHERE (user_id, confirmation, again) IN (SELECT user_id, confirmation, again \
             FROM email_codes WHERE created_at < $1 LIMIT $2 FOR UPDATE SKIP LOCKED)",
        )
        .bind(saved_before)
        .bind(i64::from(limit))
        .execute(&self.pool)
        .await;
        let codes = codes.map_err(failed)?.rows_affected();
        let tries = trace::query(
            "DELETE FROM email_code_tries WHERE user_id IN (SELECT user_id FROM email_code_tries \
             WHERE attempted_at < $1 LIMIT $2 FOR UPDATE SKIP LOCKED)",
        )
        .bind(tried_before)
        .bind(i64::from(limit))
        .execute(&self.pool)
        .await;
        Ok(codes + tries.map_err(failed)?.rows_affected())
    }
}

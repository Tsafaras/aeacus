//! Sessions, how each was authenticated, and their refresh tokens: `sessions`, `refresh_tokens`.

use std::time::Duration;

use async_trait::async_trait;
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use sqlx::types::Json as SqlJson;
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use super::audit::record;
use super::users::{lock_user, user};
use super::{PgStore, at, at_or_never, failed};
use crate::core::audit::AuditEntry;
use crate::core::error::StoreError;
use crate::core::language::Language;
use crate::core::model::{AmrEntry, Ticket};
use crate::core::secret::Secret;
use crate::store::trace;
use crate::store::{
    Ended, Grant, Kept, NewSession, Outlived, RefreshTokenOwner, Rotation, Seen, Sessions, SignOutScope,
};

/// What a proof's use makes, in the transaction that uses it up, the user's row locked: a session, a
/// ticket for the second step, or steps of a session that exists; and its entry in the audit log. False
/// when that session is no longer there, or not the user's: the caller then makes nothing, and its
/// transaction is dropped.
pub(super) async fn grant(connection: &mut PgConnection, grant: &Grant, now: Timestamp) -> Result<bool, sqlx::Error> {
    let made = make(connection, grant, now).await?;
    if made {
        record(&mut *connection, grant.entry()).await?;
    }
    Ok(made)
}

/// The same without its entry, for the linking step, which writes its own around it.
pub(super) async fn make(connection: &mut PgConnection, grant: &Grant, now: Timestamp) -> Result<bool, sqlx::Error> {
    match grant {
        Grant::Session(new) => {
            // A user banned, or deleted, since the proof was checked gets no session, and nothing is
            // used up: a ban ends the user's sessions, and none is made behind it.
            let owner = user(&mut *connection, new.user_id).await?;
            if owner.is_none_or(|owner| owner.is_banned(now)) {
                return Ok(false);
            }
            create_session(connection, new, now).await.map(|()| true)
        }
        Grant::Ticket(new) => {
            trace::query(
                "INSERT INTO second_step_tickets (token_hash, user_id, session_id, step, account_role, created_at) \
                 VALUES ($1, $2, $3, $4, $5, $6)",
            )
            .bind(new.token_hash.expose())
            .bind(new.user_id)
            .bind(new.session_id)
            .bind(SqlJson(&new.step))
            .bind(&new.account_role)
            .bind(now.to_sqlx())
            .execute(&mut *connection)
            .await?;
            Ok(true)
        }
        Grant::Steps {
            user_id,
            session_id,
            steps,
            entry: _,
        } => {
            // Each method's newest step is kept: the new ones first, then the others as they were.
            let methods: Vec<&str> = steps.iter().map(|step| step.method.as_str()).collect();
            let added = trace::query(
                "UPDATE sessions SET amr = $3 || COALESCE((SELECT jsonb_agg(step ORDER BY place) \
                 FROM jsonb_array_elements(amr) WITH ORDINALITY AS kept (step, place) \
                 WHERE NOT (step ->> 'method' = ANY($4))), '[]'::jsonb) WHERE id = $1 AND user_id = $2",
            )
            .bind(session_id)
            .bind(user_id)
            .bind(SqlJson(steps))
            .bind(methods)
            .execute(&mut *connection)
            .await?;
            Ok(added.rows_affected() == 1)
        }
    }
}

/// A session with its first refresh token and how it was authenticated.
async fn create_session(connection: &mut PgConnection, new: &NewSession, now: Timestamp) -> Result<(), sqlx::Error> {
    trace::query(
        "INSERT INTO sessions (id, user_id, amr, account_role, created_at, device_name, address) \
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(new.id)
    .bind(new.user_id)
    .bind(SqlJson(&new.steps))
    .bind(&new.account_role)
    .bind(now.to_sqlx())
    .bind(&new.seen.device_name)
    .bind(address(&new.seen))
    .execute(&mut *connection)
    .await?;
    trace::query("INSERT INTO refresh_tokens (token_hash, session_id, created_at) VALUES ($1, $2, $3)")
        .bind(new.refresh_token_hash.expose())
        .bind(new.id)
        .bind(now.to_sqlx())
        .execute(&mut *connection)
        .await?;
    // A language kept is never changed by a sign-in: it is the user's own.
    trace::query(
        "UPDATE users SET last_sign_in_at = $2, updated_at = $2, language = COALESCE(language, $3) WHERE id = $1",
    )
    .bind(new.user_id)
    .bind(now.to_sqlx())
    .bind(new.language.as_ref().map(Language::as_str))
    .execute(&mut *connection)
    .await?;
    let Some(limit) = new.limit else { return Ok(()) };
    // Past the limit, the sessions last used longest ago give way, never the one just made: a
    // sign-in is not refused for it, or whoever holds one session could lock the user out.
    let ended: Vec<Uuid> = trace::query_scalar(
        "DELETE FROM sessions WHERE id IN (SELECT id FROM sessions WHERE user_id = $1 AND id <> $2 \
         ORDER BY COALESCE(refreshed_at, created_at) DESC, id OFFSET $3) RETURNING id",
    )
    .bind(new.user_id)
    .bind(new.id)
    .bind(i64::from(limit.saturating_sub(1)))
    .fetch_all(&mut *connection)
    .await?;
    for session_id in ended {
        let entry = AuditEntry::session_ended(new.user_id, session_id, "too_many_sessions", now);
        record(&mut *connection, &entry.with("for_session", new.id.to_string())).await?;
    }
    Ok(())
}

/// An address as its column keeps it: text, as the audit log's is.
fn address(seen: &Seen) -> Option<String> {
    seen.address.map(|address| address.to_string())
}

/// A row of `sessions`, as the core is given it.
fn kept(row: &sqlx::postgres::PgRow) -> Result<Kept, sqlx::Error> {
    let address: Option<String> = row.try_get("address")?;
    let steps: SqlJson<Vec<AmrEntry>> = row.try_get("amr")?;
    Ok(Kept {
        id: row.try_get("id")?,
        steps: steps.0,
        created_at: at(row, "created_at")?,
        refreshed_at: at_or_never(row, "refreshed_at")?,
        seen: Seen {
            device_name: row.try_get("device_name")?,
            address: address.and_then(|address| address.parse().ok()),
        },
    })
}

/// A row of `ended_sessions`.
fn ended(row: &sqlx::postgres::PgRow) -> Result<Ended, sqlx::Error> {
    let tries: i32 = row.try_get("tries")?;
    Ok(Ended {
        session_id: row.try_get("session_id")?,
        user_id: row.try_get("user_id")?,
        tries: tries.unsigned_abs(),
    })
}

#[async_trait]
impl Sessions for PgStore {
    async fn session(&self, session_id: Uuid) -> Result<Option<Kept>, StoreError> {
        let row =
            trace::query("SELECT id, amr, created_at, refreshed_at, device_name, address FROM sessions WHERE id = $1")
                .bind(session_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(failed)?;
        row.as_ref().map(kept).transpose().map_err(failed)
    }

    async fn sessions(&self, user_id: Uuid) -> Result<Vec<Kept>, StoreError> {
        let rows = trace::query(
            "SELECT id, amr, created_at, refreshed_at, device_name, address FROM sessions WHERE user_id = $1 \
             ORDER BY created_at DESC, id",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(failed)?;
        rows.iter().map(kept).collect::<Result<_, _>>().map_err(failed)
    }

    async fn ticket(&self, token_hash: &Secret<String>) -> Result<Option<Ticket>, StoreError> {
        let row = trace::query(
            "SELECT user_id, session_id, step, account_role, created_at FROM second_step_tickets WHERE token_hash = $1",
        )
        .bind(token_hash.expose())
        .fetch_optional(&self.pool)
        .await
        .map_err(failed)?;
        let Some(row) = row else { return Ok(None) };
        let step: SqlJson<AmrEntry> = row.try_get("step").map_err(failed)?;
        Ok(Some(Ticket {
            user_id: row.try_get("user_id").map_err(failed)?,
            session_id: row.try_get("session_id").map_err(failed)?,
            step: step.0,
            account_role: row.try_get("account_role").map_err(failed)?,
            created_at: at(&row, "created_at").map_err(failed)?,
        }))
    }

    async fn refresh_token_owner(&self, token_hash: &Secret<String>) -> Result<Option<RefreshTokenOwner>, StoreError> {
        let mut connection = trace::acquire(&self.pool).await.map_err(failed)?;
        let row = trace::query(
            "SELECT s.user_id, s.id AS session_id, s.account_role FROM refresh_tokens r \
             JOIN sessions s ON s.id = r.session_id WHERE r.token_hash = $1",
        )
        .bind(token_hash.expose())
        .fetch_optional(&mut *connection)
        .await
        .map_err(failed)?;
        let Some(row) = row else { return Ok(None) };
        let user_id: Uuid = row.try_get("user_id").map_err(failed)?;
        let session_id: Uuid = row.try_get("session_id").map_err(failed)?;
        let account_role: Option<String> = row.try_get("account_role").map_err(failed)?;
        let owner = user(&mut connection, user_id).await.map_err(failed)?;
        Ok(owner.map(|user| RefreshTokenOwner {
            user,
            session_id,
            account_role,
        }))
    }

    /// The rotation of the refresh tokens kept in `auth.refresh_tokens`, each by its hash. A token is
    /// revoked as it is first used, and a token has been used when another was issued from it (its
    /// parent). A used token sent again:
    ///
    /// - within the reuse interval of its first use (clients racing), gets a sibling of the token
    ///   issued before, and nothing is revoked: only hashes are kept, so that token can't be given
    ///   again, and every racer holds a live one;
    /// - after it, while none of the tokens issued from it has been used (the answer was lost), gets a
    ///   new token, and the unused ones issued from it before are revoked: a token has one live child
    ///   at most outside the interval;
    /// - otherwise, and for a token revoked without being used, it is reuse: the session is ended, its
    ///   tokens with it, and that commits though the request is refused (RFC 9700 section 4.14.2: the
    ///   server "cannot determine which party submitted the invalid refresh token, but it will revoke
    ///   the active refresh token").
    ///
    /// A session past a limit of its age is ended the same way, whichever token of it was sent.
    async fn rotate_refresh_token(
        &self,
        token_hash: &Secret<String>,
        replacement_hash: &Secret<String>,
        account_role: Option<&str>,
        seen: &Seen,
        reuse_interval: Duration,
        outlived: Outlived,
        now: Timestamp,
        entry: AuditEntry,
    ) -> Result<Rotation, StoreError> {
        let mut tx = trace::begin(&self.pool).await.map_err(failed)?;
        // One lock order everywhere: the session, then its tokens. The session is found unlocked, then
        // locked, then the token read again under that lock: a session's renewals happen one at a time.
        let session_id: Option<Uuid> =
            trace::query_scalar("SELECT session_id FROM refresh_tokens WHERE token_hash = $1")
                .bind(token_hash.expose())
                .fetch_optional(&mut *tx)
                .await
                .map_err(failed)?;
        let Some(session_id) = session_id else {
            return Ok(Rotation::NotFound);
        };
        let locked = trace::query("SELECT created_at, refreshed_at FROM sessions WHERE id = $1 FOR UPDATE")
            .bind(session_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(failed)?;
        let Some(locked) = locked else {
            return Ok(Rotation::NotFound);
        };
        let created_at = at(&locked, "created_at").map_err(failed)?;
        let refreshed_at = at_or_never(&locked, "refreshed_at").map_err(failed)?;
        // Whether a token was issued from it (it was used), and whether one of those was used in turn.
        let row = trace::query(
            "SELECT t.id, t.revoked_at, \
             EXISTS (SELECT 1 FROM refresh_tokens c WHERE c.session_id = $2 AND c.parent_hash = $1) AS used, \
             EXISTS (SELECT 1 FROM refresh_tokens c JOIN refresh_tokens g \
               ON g.session_id = $2 AND g.parent_hash = c.token_hash \
               WHERE c.session_id = $2 AND c.parent_hash = $1) AS child_used \
             FROM refresh_tokens t WHERE t.token_hash = $1 AND t.session_id = $2 FOR UPDATE OF t",
        )
        .bind(token_hash.expose())
        .bind(session_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(failed)?;
        let Some(row) = row else { return Ok(Rotation::NotFound) };
        let id: i64 = row.try_get("id").map_err(failed)?;
        let revoked_at = at_or_never(&row, "revoked_at").map_err(failed)?;
        let used: bool = row.try_get("used").map_err(failed)?;
        let child_used: bool = row.try_get("child_used").map_err(failed)?;

        // Reuse: a used token sent again that is neither racing nor an answer lost, or one revoked
        // without being used. Told before the session's age, so a reuse is always audited as one.
        let reuse = revoked_at.is_some_and(|first_use| !(used && (first_use > now - reuse_interval || !child_used)));
        let ended = outlived.which(created_at, refreshed_at);
        if reuse || ended.is_some() {
            trace::query("DELETE FROM sessions WHERE id = $1")
                .bind(session_id)
                .execute(&mut *tx)
                .await
                .map_err(failed)?;
            let rotation = match ended {
                Some(which) if !reuse => Rotation::Ended(which),
                _ => Rotation::AlreadyUsed,
            };
            if let Some(entry) = rotation.entry(entry) {
                record(&mut *tx, &entry).await.map_err(failed)?;
            }
            trace::commit(tx).await.map_err(failed)?;
            return Ok(rotation);
        }
        match revoked_at {
            // Its first use.
            None => {
                trace::query("UPDATE refresh_tokens SET revoked_at = $2 WHERE id = $1")
                    .bind(id)
                    .bind(now.to_sqlx())
                    .execute(&mut *tx)
                    .await
                    .map_err(failed)?;
            }
            // Racing: a sibling, nothing revoked. A used token's `revoked_at` is its first use.
            Some(first_use) if first_use > now - reuse_interval => {}
            // The answer lost: the unused tokens issued from it before give way to the new one.
            Some(_) => {
                trace::query(
                    "UPDATE refresh_tokens SET revoked_at = $3 WHERE session_id = $1 AND parent_hash = $2 \
                     AND revoked_at IS NULL",
                )
                .bind(session_id)
                .bind(token_hash.expose())
                .bind(now.to_sqlx())
                .execute(&mut *tx)
                .await
                .map_err(failed)?;
            }
        }
        trace::query(
            "INSERT INTO refresh_tokens (token_hash, session_id, parent_hash, created_at) VALUES ($1, $2, $3, $4)",
        )
        .bind(replacement_hash.expose())
        .bind(session_id)
        .bind(token_hash.expose())
        .bind(now.to_sqlx())
        .execute(&mut *tx)
        .await
        .map_err(failed)?;
        trace::query(
            "UPDATE sessions SET refreshed_at = $2, account_role = COALESCE($3, account_role), \
             device_name = $4, address = $5 WHERE id = $1",
        )
        .bind(session_id)
        .bind(now.to_sqlx())
        .bind(account_role)
        .bind(&seen.device_name)
        .bind(address(seen))
        .execute(&mut *tx)
        .await
        .map_err(failed)?;
        if let Some(entry) = Rotation::Issued.entry(entry) {
            record(&mut *tx, &entry).await.map_err(failed)?;
        }
        trace::commit(tx).await.map_err(failed)?;
        Ok(Rotation::Issued)
    }

    async fn sign_out(
        &self,
        user_id: Uuid,
        session_id: Uuid,
        scope: SignOutScope,
        entry: AuditEntry,
    ) -> Result<u64, StoreError> {
        // The user's row first, as every step that ends a session takes it (`lock_user`); a session's
        // refresh tokens go with it (ON DELETE CASCADE).
        let statement = match scope {
            SignOutScope::Global => "DELETE FROM sessions WHERE user_id = $1 AND $2::uuid IS NOT NULL",
            SignOutScope::Local => "DELETE FROM sessions WHERE user_id = $1 AND id = $2",
            SignOutScope::Others => "DELETE FROM sessions WHERE user_id = $1 AND id <> $2",
        };
        let mut tx = trace::begin(&self.pool).await.map_err(failed)?;
        if !lock_user(&mut tx, user_id).await.map_err(failed)? {
            return Ok(0);
        }
        let ended = trace::query(statement)
            .bind(user_id)
            .bind(session_id)
            .execute(&mut *tx)
            .await
            .map_err(failed)?;
        if let Some(entry) = scope.entry(entry, ended.rows_affected()) {
            record(&mut *tx, &entry).await.map_err(failed)?;
        }
        trace::commit(tx).await.map_err(failed)?;
        Ok(ended.rows_affected())
    }

    async fn signed_in_users(&self, made_by: Timestamp, limit: u32) -> Result<Vec<Uuid>, StoreError> {
        trace::query_scalar("SELECT DISTINCT user_id FROM sessions WHERE created_at <= $1 LIMIT $2")
            .bind(made_by.to_sqlx())
            .bind(i64::from(limit))
            .fetch_all(&self.pool)
            .await
            .map_err(failed)
    }

    async fn claim_ended(
        &self,
        now: Timestamp,
        claimed_before: Timestamp,
        limit: u32,
    ) -> Result<Vec<Ended>, StoreError> {
        // The rows it can lock at once: another server claiming just then takes others.
        let rows = trace::query(
            "UPDATE ended_sessions SET tries = tries + 1, claimed_at = $1 WHERE session_id IN \
             (SELECT session_id FROM ended_sessions WHERE claimed_at IS NULL OR claimed_at < $2 \
             ORDER BY claimed_at NULLS FIRST LIMIT $3 FOR UPDATE SKIP LOCKED) RETURNING session_id, user_id, tries",
        )
        .bind(now.to_sqlx())
        .bind(claimed_before.to_sqlx())
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await
        .map_err(failed)?;
        rows.iter().map(ended).collect::<Result<_, _>>().map_err(failed)
    }

    async fn forget_ended(&self, session_ids: &[Uuid]) -> Result<(), StoreError> {
        trace::query("DELETE FROM ended_sessions WHERE session_id = ANY($1)")
            .bind(session_ids)
            .execute(&self.pool)
            .await
            .map_err(failed)?;
        Ok(())
    }
}

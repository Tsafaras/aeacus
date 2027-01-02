//! The users, in `users`.

use std::time::Duration;

use async_trait::async_trait;
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use serde_json::Value;
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use super::audit::record;
use super::{PgStore, at, at_or_never, failed};
use crate::core::audit::AuditEntry;
use crate::core::error::StoreError;
use crate::core::language::Language;
use crate::core::model::{Ban, EMAIL, Json, User, json_size};
use crate::store::trace;
use crate::store::{Changed, EmailClaim, Grant, NewUser, UserAfter, UserChange, Users};

macro_rules! user_columns {
    () => {
        "id, email, confirmed_at, email_sent_at, last_sign_in_at, app_metadata, user_metadata, created_at, \
         updated_at, banned, banned_until, signed_up, language"
    };
}

fn object(value: Value) -> Json {
    match value {
        Value::Object(object) => object,
        _ => Json::new(),
    }
}

fn user_of(row: &sqlx::postgres::PgRow) -> Result<User, sqlx::Error> {
    Ok(User {
        id: row.try_get("id")?,
        email: row.try_get("email")?,
        confirmed_at: at_or_never(row, "confirmed_at")?,
        email_sent_at: at_or_never(row, "email_sent_at")?,
        last_sign_in_at: at_or_never(row, "last_sign_in_at")?,
        app_metadata: object(row.try_get("app_metadata")?),
        user_metadata: object(row.try_get("user_metadata")?),
        created_at: at(row, "created_at")?,
        updated_at: at(row, "updated_at")?,
        ban: Ban::of(row.try_get("banned")?, at(row, "banned_until")?),
        signed_up: row.try_get("signed_up")?,
        // One written by other hands, and no tag, is none.
        language: row
            .try_get::<Option<String>, _>("language")?
            .and_then(|tag| tag.parse().ok()),
    })
}

pub(super) async fn user(connection: &mut PgConnection, id: Uuid) -> Result<Option<User>, sqlx::Error> {
    let row = trace::query(concat!("SELECT ", user_columns!(), " FROM users WHERE id = $1"))
        .bind(id)
        .fetch_optional(&mut *connection)
        .await?;
    row.as_ref().map(user_of).transpose()
}

/// Locks a user's row, as the first lock of a step that uses up a proof, makes or ends a session. One
/// order everywhere (the user, then what is the user's, then a session, then its refresh tokens), so
/// such a step and the user's deletion, which locks the row first too, wait for each other and never
/// deadlock. False when the user is gone.
pub(super) async fn lock_user(connection: &mut PgConnection, id: Uuid) -> Result<bool, sqlx::Error> {
    let locked: Option<Uuid> = trace::query_scalar("SELECT id FROM users WHERE id = $1 FOR NO KEY UPDATE")
        .bind(id)
        .fetch_optional(&mut *connection)
        .await?;
    Ok(locked.is_some())
}

/// Makes a user, with its address as its first way in, in the caller's transaction: false, making
/// nothing, when the address is taken, by a user before or by a request at the same moment (the unique
/// index decides, the second waiting for the first to end).
pub(super) async fn insert(connection: &mut PgConnection, new: &NewUser, now: Timestamp) -> Result<bool, StoreError> {
    let (banned, banned_until) = new.ban.kept();
    let inserted = trace::query(
        "INSERT INTO users (id, email, app_metadata, user_metadata, created_at, updated_at, banned, \
         banned_until, signed_up) VALUES ($1, $2, $3, $4, $5, $5, $6, $7, $8) ON CONFLICT (email) DO NOTHING",
    )
    .bind(new.id)
    .bind(&new.email)
    .bind(Value::Object(new.app_metadata.clone()))
    .bind(Value::Object(new.user_metadata.clone()))
    .bind(now.to_sqlx())
    .bind(banned)
    .bind(banned_until.to_sqlx())
    .bind(new.signed_up)
    .execute(&mut *connection)
    .await
    .map_err(failed)?;
    if inserted.rows_affected() == 0 {
        return Ok(false);
    }
    super::identities::insert(&mut *connection, new.id, EMAIL, &new.email, now).await?;
    if new.confirmed {
        confirm(&mut *connection, new.id, now).await.map_err(failed)?;
    }
    Ok(true)
}

/// A user confirmed: the address confirmed.
pub(super) async fn confirm(connection: &mut PgConnection, id: Uuid, now: Timestamp) -> Result<(), sqlx::Error> {
    trace::query("UPDATE users SET confirmed_at = $2, updated_at = $2 WHERE id = $1")
        .bind(id)
        .bind(now.to_sqlx())
        .execute(&mut *connection)
        .await?;
    Ok(())
}

/// Stamps when an e-mail was last sent to the user's address, with what it sends saved. An e-mail asked
/// for was claimed already (`claim_email`), at the same time; an admin's link, sent to nobody, holds the
/// address to its interval too.
pub(super) async fn stamp_email(connection: &mut PgConnection, id: Uuid, now: Timestamp) -> Result<(), sqlx::Error> {
    trace::query("UPDATE users SET email_sent_at = $2, updated_at = $2 WHERE id = $1")
        .bind(id)
        .bind(now.to_sqlx())
        .execute(&mut *connection)
        .await?;
    Ok(())
}

/// Ends the address's interval once an e-mail signed its user in: the next may be sent at once. A proof made
/// again leaves it, as its e-mail did.
pub(super) async fn email_used(connection: &mut PgConnection, grant: &Grant) -> Result<(), sqlx::Error> {
    if grant.signs_in() {
        trace::query("UPDATE users SET email_sent_at = NULL WHERE id = $1")
            .bind(grant.user_id())
            .execute(&mut *connection)
            .await?;
    }
    Ok(())
}

/// A metadata change as two parts: the keys to set, and the keys (sent as `null`) to remove.
fn split(patch: Json) -> (Value, Vec<String>) {
    let (remove, set): (Vec<_>, Vec<_>) = patch.into_iter().partition(|(_, value)| value.is_null());
    (
        Value::Object(set.into_iter().collect()),
        remove.into_iter().map(|(key, _)| key).collect(),
    )
}

#[async_trait]
impl Users for PgStore {
    async fn user_by_id(&self, id: Uuid) -> Result<Option<User>, StoreError> {
        let mut connection = trace::acquire(&self.pool).await.map_err(failed)?;
        user(&mut connection, id).await.map_err(failed)
    }

    async fn user_by_email(&self, email: &str) -> Result<Option<User>, StoreError> {
        let row = trace::query(concat!(
            "SELECT ",
            user_columns!(),
            // Stored as `input::email` normalised it, and asked for so: equality, not PostgreSQL's lower().
            " FROM users WHERE email = $1"
        ))
        .bind(email)
        .fetch_optional(&self.pool)
        .await
        .map_err(failed)?;
        row.as_ref().map(user_of).transpose().map_err(failed)
    }

    async fn list_users(
        &self,
        email: &str,
        after: Option<UserAfter>,
        limit: u64,
    ) -> Result<(Vec<User>, u64), StoreError> {
        // `strpos` finds the text as written: no character of it is a wildcard, as it is to `LIKE`.
        let rows = trace::query(concat!(
            "SELECT ",
            user_columns!(),
            " FROM users WHERE strpos(email, $1) > 0 \
             AND ($2::timestamptz IS NULL OR (created_at, id) < ($2, $3::uuid)) \
             ORDER BY created_at DESC, id DESC LIMIT $4"
        ))
        .bind(email)
        .bind(after.map(|after| after.created_at.to_sqlx()))
        .bind(after.map(|after| after.id))
        .bind(limit.min(i64::MAX as u64) as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(failed)?;
        let users = rows.iter().map(user_of).collect::<Result<_, _>>().map_err(failed)?;
        let total: i64 = trace::query_scalar("SELECT count(*) FROM users WHERE strpos(email, $1) > 0")
            .bind(email)
            .fetch_one(&self.pool)
            .await
            .map_err(failed)?;
        Ok((users, total as u64))
    }

    async fn create_user(&self, new: NewUser, now: Timestamp, entry: AuditEntry) -> Result<Option<User>, StoreError> {
        let mut tx = trace::begin(&self.pool).await.map_err(failed)?;
        if !insert(&mut tx, &new, now).await? {
            return Ok(None);
        }
        let created = user(&mut tx, new.id).await.map_err(failed)?;
        record(&mut *tx, &entry).await.map_err(failed)?;
        trace::commit(tx).await.map_err(failed)?;
        Ok(created)
    }

    async fn update_user(
        &self,
        id: Uuid,
        change: UserChange,
        most: u32,
        now: Timestamp,
        entry: AuditEntry,
    ) -> Result<Changed, StoreError> {
        let mut tx = trace::begin(&self.pool).await.map_err(failed)?;
        let found: Option<Uuid> = trace::query_scalar("SELECT id FROM users WHERE id = $1 FOR UPDATE")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(failed)?;
        if found.is_none() {
            return Ok(Changed::NoUser);
        }
        let measured = change.user_metadata.is_some();
        // Each part its own statement, naming only its column: a trigger on a column fires when that
        // column is written.
        if change.confirm {
            confirm(&mut tx, id, now).await.map_err(failed)?;
        }
        if let Some(patch) = change.app_metadata {
            let (set, remove) = split(patch);
            trace::query(
                "UPDATE users SET app_metadata = (app_metadata || $2) - $3::text[], updated_at = $4 WHERE id = $1",
            )
            .bind(id)
            .bind(set)
            .bind(remove)
            .bind(now.to_sqlx())
            .execute(&mut *tx)
            .await
            .map_err(failed)?;
        }
        if let Some(patch) = change.user_metadata {
            let (set, remove) = split(patch);
            trace::query(
                "UPDATE users SET user_metadata = (user_metadata || $2) - $3::text[], updated_at = $4 WHERE id = $1",
            )
            .bind(id)
            .bind(set)
            .bind(remove)
            .bind(now.to_sqlx())
            .execute(&mut *tx)
            .await
            .map_err(failed)?;
        }
        if let Some(language) = change.language {
            trace::query("UPDATE users SET language = $2, updated_at = $3 WHERE id = $1")
                .bind(id)
                .bind(language.as_ref().map(Language::as_str))
                .bind(now.to_sqlx())
                .execute(&mut *tx)
                .await
                .map_err(failed)?;
        }
        if let Some(ban) = change.ban {
            let (banned, banned_until) = ban.kept();
            trace::query("UPDATE users SET banned = $2, banned_until = $3, updated_at = $4 WHERE id = $1")
                .bind(id)
                .bind(banned)
                .bind(banned_until.to_sqlx())
                .bind(now.to_sqlx())
                .execute(&mut *tx)
                .await
                .map_err(failed)?;
            // A ban ends the user's sessions, their refresh tokens with them, in the same step (OWASP
            // ASVS 5.0, 7.4.2): none is left to work again when the ban is over.
            if banned {
                trace::query("DELETE FROM sessions WHERE user_id = $1")
                    .bind(id)
                    .execute(&mut *tx)
                    .await
                    .map_err(failed)?;
            }
        }
        let Some(updated) = user(&mut tx, id).await.map_err(failed)? else {
            return Ok(Changed::NoUser);
        };
        // Measured as it is read back, as a token will hold it. Dropping the transaction saves no part of
        // the change.
        if measured && json_size(&updated.user_metadata) > most as usize {
            return Ok(Changed::TooLarge);
        }
        record(&mut *tx, &entry).await.map_err(failed)?;
        trace::commit(tx).await.map_err(failed)?;
        Ok(Changed::User(Box::new(updated)))
    }

    async fn delete_user(&self, id: Uuid, entry: AuditEntry) -> Result<bool, StoreError> {
        let mut tx = trace::begin(&self.pool).await.map_err(failed)?;
        let deleted = trace::query("DELETE FROM users WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await;
        if deleted.map_err(failed)?.rows_affected() == 0 {
            return Ok(false);
        }
        record(&mut *tx, &entry).await.map_err(failed)?;
        trace::commit(tx).await.map_err(failed)?;
        Ok(true)
    }

    async fn claim_email(
        &self,
        id: Uuid,
        now: Timestamp,
        interval: Duration,
        allowed: &(dyn Fn() -> bool + Sync),
    ) -> Result<EmailClaim, StoreError> {
        let mut tx = trace::begin(&self.pool).await.map_err(failed)?;
        // One statement: of two requests at once, the second waits for the first's row and then finds the
        // stamp too recent.
        let claimed: Option<Uuid> = trace::query_scalar(
            "UPDATE users SET email_sent_at = $2, updated_at = $2 \
             WHERE id = $1 AND (email_sent_at IS NULL OR email_sent_at <= $3) RETURNING id",
        )
        .bind(id)
        .bind(now.to_sqlx())
        .bind((now - interval).to_sqlx())
        .fetch_optional(&mut *tx)
        .await
        .map_err(failed)?;
        if claimed.is_none() {
            return Ok(EmailClaim::TooSoon);
        }
        // Dropping the transaction leaves the stamp as it was: the allowance refused, the interval is not used.
        if !allowed() {
            return Ok(EmailClaim::OverAllowance);
        }
        trace::commit(tx).await.map_err(failed)?;
        Ok(EmailClaim::Claimed)
    }
}

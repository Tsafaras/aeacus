//! The users, in `auth_users`.

use std::time::Duration;

use async_trait::async_trait;
use jiff::Timestamp;
use sqlx::sqlite::SqliteRow;
use sqlx::types::Json as SqlJson;
use sqlx::{Executor, Row, Sqlite, SqliteConnection};
use uuid::Uuid;

use super::audit::record;
use super::{SqliteStore, at, at_or_never, failed, micros};
use crate::core::audit::AuditEntry;
use crate::core::error::StoreError;
use crate::core::language::Language;
use crate::core::model::{Ban, EMAIL, Json, User, json_size};
use crate::store::trace::{self, On};
use crate::store::{Changed, EmailClaim, Grant, NewUser, UserAfter, UserChange, Users};

macro_rules! user_columns {
    () => {
        "id, email, confirmed_at, email_sent_at, last_sign_in_at, app_metadata, user_metadata, created_at, \
         updated_at, banned, banned_until, signed_up, language"
    };
}

fn user_of(row: &SqliteRow) -> Result<User, sqlx::Error> {
    Ok(User {
        id: row.try_get("id")?,
        email: row.try_get("email")?,
        confirmed_at: at_or_never(row, "confirmed_at")?,
        email_sent_at: at_or_never(row, "email_sent_at")?,
        last_sign_in_at: at_or_never(row, "last_sign_in_at")?,
        app_metadata: row.try_get::<SqlJson<Json>, _>("app_metadata")?.0,
        user_metadata: row.try_get::<SqlJson<Json>, _>("user_metadata")?.0,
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

pub(super) async fn user<'c, E>(on: E, id: Uuid) -> Result<Option<User>, sqlx::Error>
where
    E: On<Executor: Executor<'c, Database = Sqlite>>,
{
    let row = trace::query(concat!("SELECT ", user_columns!(), " FROM auth_users WHERE id = $1"))
        .bind(id)
        .fetch_optional(on)
        .await?;
    row.as_ref().map(user_of).transpose()
}

/// Whether the user is there, asked by a step that holds the write lock ([`SqliteStore::write`]): the
/// answer holds until the step ends, as a row's lock makes it hold in PostgreSQL.
pub(super) async fn is_there(connection: &mut SqliteConnection, id: Uuid) -> Result<bool, sqlx::Error> {
    let found: Option<Uuid> = trace::query_scalar("SELECT id FROM auth_users WHERE id = $1")
        .bind(id)
        .fetch_optional(&mut *connection)
        .await?;
    Ok(found.is_some())
}

/// Makes a user, with its address as its first way in, in the caller's transaction: false, making
/// nothing, when the address is taken (the unique index decides).
pub(super) async fn insert(
    connection: &mut SqliteConnection,
    new: &NewUser,
    now: Timestamp,
) -> Result<bool, StoreError> {
    let (banned, banned_until) = new.ban.kept();
    let inserted = trace::query(
        "INSERT INTO auth_users (id, email, app_metadata, user_metadata, created_at, updated_at, banned, \
         banned_until, signed_up) VALUES ($1, $2, $3, $4, $5, $5, $6, $7, $8) ON CONFLICT (email) DO NOTHING",
    )
    .bind(new.id)
    .bind(&new.email)
    .bind(SqlJson(&new.app_metadata))
    .bind(SqlJson(&new.user_metadata))
    .bind(micros(now))
    .bind(banned)
    .bind(micros(banned_until))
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
pub(super) async fn confirm(connection: &mut SqliteConnection, id: Uuid, now: Timestamp) -> Result<(), sqlx::Error> {
    trace::query("UPDATE auth_users SET confirmed_at = $2, updated_at = $2 WHERE id = $1")
        .bind(id)
        .bind(micros(now))
        .execute(&mut *connection)
        .await?;
    Ok(())
}

/// Stamps when an e-mail was last sent to the user's address, with what it sends saved. An e-mail asked
/// for was claimed already (`claim_email`), at the same time; an admin's link, sent to nobody, holds the
/// address to its interval too.
pub(super) async fn stamp_email(
    connection: &mut SqliteConnection,
    id: Uuid,
    now: Timestamp,
) -> Result<(), sqlx::Error> {
    trace::query("UPDATE auth_users SET email_sent_at = $2, updated_at = $2 WHERE id = $1")
        .bind(id)
        .bind(micros(now))
        .execute(&mut *connection)
        .await?;
    Ok(())
}

/// Ends the address's interval once an e-mail signed its user in: the next may be sent at once. A proof made
/// again leaves it, as its e-mail did.
pub(super) async fn email_used(connection: &mut SqliteConnection, grant: &Grant) -> Result<(), sqlx::Error> {
    if grant.signs_in() {
        trace::query("UPDATE auth_users SET email_sent_at = NULL WHERE id = $1")
            .bind(grant.user_id())
            .execute(&mut *connection)
            .await?;
    }
    Ok(())
}

/// A metadata change made to what is kept: a key with `null` removed, any other set, at the top level
/// only, as PostgreSQL's `||` and `-` do.
fn patched(mut kept: Json, patch: Json) -> Json {
    for (key, value) in patch {
        if value.is_null() {
            kept.remove(&key);
        } else {
            kept.insert(key, value);
        }
    }
    kept
}

#[async_trait]
impl Users for SqliteStore {
    async fn user_by_id(&self, id: Uuid) -> Result<Option<User>, StoreError> {
        let mut reader = self.reader().await.map_err(failed)?;
        user(&mut reader, id).await.map_err(failed)
    }

    async fn user_by_email(&self, email: &str) -> Result<Option<User>, StoreError> {
        let row = trace::query(concat!(
            "SELECT ",
            user_columns!(),
            // Stored as `input::email` normalised it, and asked for so: equality.
            " FROM auth_users WHERE email = $1"
        ))
        .bind(email)
        .fetch_optional(self.reads())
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
        // `instr` finds the text as written: no character of it is a wildcard. The id is a blob, and
        // compares by its bytes, as PostgreSQL's `uuid` does.
        let rows = trace::query(concat!(
            "SELECT ",
            user_columns!(),
            " FROM auth_users WHERE instr(email, $1) > 0 AND ($2 IS NULL OR (created_at, id) < ($2, $3)) \
             ORDER BY created_at DESC, id DESC LIMIT $4"
        ))
        .bind(email)
        .bind(after.map(|after| micros(after.created_at)))
        .bind(after.map(|after| after.id))
        .bind(limit.min(i64::MAX as u64) as i64)
        .fetch_all(self.reads())
        .await
        .map_err(failed)?;
        let users = rows.iter().map(user_of).collect::<Result<_, _>>().map_err(failed)?;
        let total: i64 = trace::query_scalar("SELECT count(*) FROM auth_users WHERE instr(email, $1) > 0")
            .bind(email)
            .fetch_one(self.reads())
            .await
            .map_err(failed)?;
        Ok((users, total as u64))
    }

    async fn create_user(&self, new: NewUser, now: Timestamp, entry: AuditEntry) -> Result<Option<User>, StoreError> {
        let mut tx = self.write().await.map_err(failed)?;
        if !insert(&mut tx, &new, now).await? {
            return Ok(None);
        }
        let created = user(&mut *tx, new.id).await.map_err(failed)?;
        record(&mut *tx, &entry).await.map_err(failed)?;
        tx.commit().await.map_err(failed)?;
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
        let mut tx = self.write().await.map_err(failed)?;
        let Some(found) = user(&mut *tx, id).await.map_err(failed)? else {
            return Ok(Changed::NoUser);
        };
        let measured = change.user_metadata.is_some();
        // Each part its own statement, naming only its column: a trigger on a column fires when that
        // column is written.
        if change.confirm {
            confirm(&mut tx, id, now).await.map_err(failed)?;
        }
        let parts = [
            (
                "UPDATE auth_users SET app_metadata = $2, updated_at = $3 WHERE id = $1",
                found.app_metadata,
                change.app_metadata,
            ),
            (
                "UPDATE auth_users SET user_metadata = $2, updated_at = $3 WHERE id = $1",
                found.user_metadata,
                change.user_metadata,
            ),
        ];
        for (statement, kept, patch) in parts {
            if let Some(patch) = patch {
                trace::query(statement)
                    .bind(id)
                    .bind(SqlJson(patched(kept, patch)))
                    .bind(micros(now))
                    .execute(&mut *tx)
                    .await
                    .map_err(failed)?;
            }
        }
        if let Some(language) = change.language {
            trace::query("UPDATE auth_users SET language = $2, updated_at = $3 WHERE id = $1")
                .bind(id)
                .bind(language.as_ref().map(Language::as_str))
                .bind(micros(now))
                .execute(&mut *tx)
                .await
                .map_err(failed)?;
        }
        if let Some(ban) = change.ban {
            let (banned, banned_until) = ban.kept();
            trace::query("UPDATE auth_users SET banned = $2, banned_until = $3, updated_at = $4 WHERE id = $1")
                .bind(id)
                .bind(banned)
                .bind(micros(banned_until))
                .bind(micros(now))
                .execute(&mut *tx)
                .await
                .map_err(failed)?;
            // A ban ends the user's sessions, their refresh tokens with them, in the same step (OWASP
            // ASVS 5.0, 7.4.2): none is left to work again when the ban is over.
            if banned {
                trace::query("DELETE FROM auth_sessions WHERE user_id = $1")
                    .bind(id)
                    .execute(&mut *tx)
                    .await
                    .map_err(failed)?;
            }
        }
        let Some(updated) = user(&mut *tx, id).await.map_err(failed)? else {
            return Ok(Changed::NoUser);
        };
        // Measured as it is read back, as a token will hold it. Dropping the transaction saves no part of
        // the change.
        if measured && json_size(&updated.user_metadata) > most as usize {
            return Ok(Changed::TooLarge);
        }
        record(&mut *tx, &entry).await.map_err(failed)?;
        tx.commit().await.map_err(failed)?;
        Ok(Changed::User(Box::new(updated)))
    }

    async fn delete_user(&self, id: Uuid, entry: AuditEntry) -> Result<bool, StoreError> {
        let mut tx = self.write().await.map_err(failed)?;
        let deleted = trace::query("DELETE FROM auth_users WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await;
        if deleted.map_err(failed)?.rows_affected() == 0 {
            return Ok(false);
        }
        record(&mut *tx, &entry).await.map_err(failed)?;
        tx.commit().await.map_err(failed)?;
        Ok(true)
    }

    async fn claim_email(
        &self,
        id: Uuid,
        now: Timestamp,
        interval: Duration,
        allowed: &(dyn Fn() -> bool + Sync),
    ) -> Result<EmailClaim, StoreError> {
        let mut tx = self.write().await.map_err(failed)?;
        // Of two requests at once, the second waits for the first's step and then finds the stamp too
        // recent.
        let claimed: Option<Uuid> = trace::query_scalar(
            "UPDATE auth_users SET email_sent_at = $2, updated_at = $2 \
             WHERE id = $1 AND (email_sent_at IS NULL OR email_sent_at <= $3) RETURNING id",
        )
        .bind(id)
        .bind(micros(now))
        .bind(micros(now - interval))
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
        tx.commit().await.map_err(failed)?;
        Ok(EmailClaim::Claimed)
    }
}

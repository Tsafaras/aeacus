//! The users, in `auth_users`.

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use sqlx::sqlite::SqliteRow;
use sqlx::types::Json as SqlJson;
use sqlx::{Row, SqliteConnection};
use uuid::Uuid;

use super::{SqliteStore, at, at_or_never, failed, micros};
use crate::core::error::StoreError;
use crate::core::model::{ADMIN, Ban, EMAIL, Json, User};
use crate::store::{Changed, EmailClaim, NewUser, UserAfter, UserChange, Users};

macro_rules! user_columns {
    () => {
        "id, email, confirmed_at, email_sent_at, last_sign_in_at, app_metadata, user_metadata, created_at, \
         updated_at, banned, banned_until, roles"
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
        roles: row.try_get::<SqlJson<Vec<String>>, _>("roles")?.0,
    })
}

pub(super) async fn user(connection: &mut SqliteConnection, id: Uuid) -> Result<Option<User>, sqlx::Error> {
    let row = sqlx::query(concat!("SELECT ", user_columns!(), " FROM auth_users WHERE id = $1"))
        .bind(id)
        .fetch_optional(&mut *connection)
        .await?;
    row.as_ref().map(user_of).transpose()
}

/// Whether the user is there, asked by a step that holds the write lock ([`SqliteStore::write`]): the
/// answer holds until the step ends, as a row's lock makes it hold in PostgreSQL.
pub(super) async fn is_there(connection: &mut SqliteConnection, id: Uuid) -> Result<bool, sqlx::Error> {
    let found: Option<Uuid> = sqlx::query_scalar("SELECT id FROM auth_users WHERE id = $1")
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
    now: DateTime<Utc>,
) -> Result<bool, StoreError> {
    let (banned, banned_until) = new.ban.kept();
    let inserted = sqlx::query(
        "INSERT INTO auth_users (id, email, app_metadata, user_metadata, created_at, updated_at, banned, \
         banned_until, signed_up, roles) VALUES ($1, $2, $3, $4, $5, $5, $6, $7, $8, $9) \
         ON CONFLICT (email) DO NOTHING",
    )
    .bind(new.id)
    .bind(&new.email)
    .bind(SqlJson(&new.app_metadata))
    .bind(SqlJson(&new.user_metadata))
    .bind(micros(now))
    .bind(banned)
    .bind(micros(banned_until))
    .bind(new.signed_up)
    .bind(SqlJson(&new.roles))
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
pub(super) async fn confirm(
    connection: &mut SqliteConnection,
    id: Uuid,
    now: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE auth_users SET confirmed_at = $2, updated_at = $2 WHERE id = $1")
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
    now: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE auth_users SET email_sent_at = $2, updated_at = $2 WHERE id = $1")
        .bind(id)
        .bind(micros(now))
        .execute(&mut *connection)
        .await?;
    Ok(())
}

/// Whether an admin not banned at `now` is there, other than `but`, in the caller's step: a user to
/// make the first admin is made only if none is ([`crate::store::Link::first_admin`]).
pub(super) async fn admin_there(
    connection: &mut SqliteConnection,
    but: Uuid,
    now: DateTime<Utc>,
) -> Result<bool, StoreError> {
    admin_left(connection, but, now).await.map_err(failed)
}

/// Whether an admin not banned at `now` is there, other than `but`: asked by a step that holds the
/// write lock ([`SqliteStore::write`]), so the answer holds until the step ends.
// shortcut: reads every user, in an admin's rare step; index the admins when a host has millions.
async fn admin_left(connection: &mut SqliteConnection, but: Uuid, now: DateTime<Utc>) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM auth_users WHERE id <> $1 \
         AND EXISTS (SELECT 1 FROM json_each(auth_users.roles) WHERE json_each.value = $3) \
         AND NOT (banned AND (banned_until = 0 OR banned_until > $2)))",
    )
    .bind(but)
    .bind(micros(now))
    .bind(ADMIN)
    .fetch_one(&mut *connection)
    .await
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
        let mut connection = self.pool.acquire().await.map_err(failed)?;
        user(&mut connection, id).await.map_err(failed)
    }

    async fn user_by_email(&self, email: &str) -> Result<Option<User>, StoreError> {
        let row = sqlx::query(concat!(
            "SELECT ",
            user_columns!(),
            // Stored as `input::email` normalised it, and asked for so: equality.
            " FROM auth_users WHERE email = $1"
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
        // `instr` finds the text as written: no character of it is a wildcard. The id is a blob, and
        // compares by its bytes, as PostgreSQL's `uuid` does.
        let rows = sqlx::query(concat!(
            "SELECT ",
            user_columns!(),
            " FROM auth_users WHERE instr(email, $1) > 0 AND ($2 IS NULL OR (created_at, id) < ($2, $3)) \
             ORDER BY created_at DESC, id DESC LIMIT $4"
        ))
        .bind(email)
        .bind(after.map(|after| micros(after.created_at)))
        .bind(after.map(|after| after.id))
        .bind(limit.min(i64::MAX as u64) as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(failed)?;
        let users = rows.iter().map(user_of).collect::<Result<_, _>>().map_err(failed)?;
        let total: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_users WHERE instr(email, $1) > 0")
            .bind(email)
            .fetch_one(&self.pool)
            .await
            .map_err(failed)?;
        Ok((users, total as u64))
    }

    async fn create_user(&self, new: NewUser, now: DateTime<Utc>) -> Result<Option<User>, StoreError> {
        let mut tx = self.write().await?;
        if !insert(&mut tx, &new, now).await? {
            return Ok(None);
        }
        let created = user(&mut tx, new.id).await.map_err(failed)?;
        tx.commit().await.map_err(failed)?;
        Ok(created)
    }

    async fn update_user(&self, id: Uuid, change: UserChange, now: DateTime<Utc>) -> Result<Changed<User>, StoreError> {
        let mut tx = self.write().await?;
        let Some(found) = user(&mut tx, id).await.map_err(failed)? else {
            return Ok(Changed::NotFound);
        };
        if change.keep_an_admin
            && found.is_admin()
            && !found.is_banned(now)
            && !change.leaves_admin(&found, now)
            && !admin_left(&mut tx, id, now).await.map_err(failed)?
        {
            return Ok(Changed::LastAdmin);
        }
        if let Some(roles) = &change.roles {
            sqlx::query("UPDATE auth_users SET roles = $2, updated_at = $3 WHERE id = $1")
                .bind(id)
                .bind(SqlJson(roles))
                .bind(micros(now))
                .execute(&mut *tx)
                .await
                .map_err(failed)?;
        }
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
                sqlx::query(statement)
                    .bind(id)
                    .bind(SqlJson(patched(kept, patch)))
                    .bind(micros(now))
                    .execute(&mut *tx)
                    .await
                    .map_err(failed)?;
            }
        }
        if let Some(ban) = change.ban {
            let (banned, banned_until) = ban.kept();
            sqlx::query("UPDATE auth_users SET banned = $2, banned_until = $3, updated_at = $4 WHERE id = $1")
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
                sqlx::query("DELETE FROM auth_sessions WHERE user_id = $1")
                    .bind(id)
                    .execute(&mut *tx)
                    .await
                    .map_err(failed)?;
            }
        }
        let updated = user(&mut tx, id).await.map_err(failed)?;
        tx.commit().await.map_err(failed)?;
        Ok(updated.map_or(Changed::NotFound, Changed::Done))
    }

    async fn delete_user(&self, id: Uuid, keep_an_admin: bool, now: DateTime<Utc>) -> Result<Changed<()>, StoreError> {
        let mut tx = self.write().await?;
        if keep_an_admin {
            let found = user(&mut tx, id).await.map_err(failed)?;
            let last = found.is_some_and(|found| found.is_admin() && !found.is_banned(now));
            if last && !admin_left(&mut tx, id, now).await.map_err(failed)? {
                return Ok(Changed::LastAdmin);
            }
        }
        let deleted = sqlx::query("DELETE FROM auth_users WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await;
        let deleted = deleted.map_err(failed)?.rows_affected() > 0;
        tx.commit().await.map_err(failed)?;
        Ok(if deleted { Changed::Done(()) } else { Changed::NotFound })
    }

    async fn make_first_admin(&self, id: Uuid, now: DateTime<Utc>) -> Result<bool, StoreError> {
        let mut tx = self.write().await?;
        let Some(mut found) = user(&mut tx, id).await.map_err(failed)? else {
            return Ok(false);
        };
        if found.is_admin() || admin_left(&mut tx, id, now).await.map_err(failed)? {
            return Ok(false);
        }
        found.roles.push(ADMIN.to_owned());
        sqlx::query("UPDATE auth_users SET roles = $2, updated_at = $3 WHERE id = $1")
            .bind(id)
            .bind(SqlJson(&found.roles))
            .bind(micros(now))
            .execute(&mut *tx)
            .await
            .map_err(failed)?;
        tx.commit().await.map_err(failed)?;
        Ok(true)
    }

    async fn claim_email(
        &self,
        id: Uuid,
        now: DateTime<Utc>,
        interval: Duration,
        allowed: &(dyn Fn() -> bool + Sync),
    ) -> Result<EmailClaim, StoreError> {
        let mut tx = self.write().await?;
        // Of two requests at once, the second waits for the first's step and then finds the stamp too
        // recent.
        let claimed: Option<Uuid> = sqlx::query_scalar(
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

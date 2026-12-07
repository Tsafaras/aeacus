//! The users, in `users`.

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use serde_json::Value;
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use super::{PgStore, failed};
use crate::core::error::StoreError;
use crate::core::model::{ADMIN, Ban, EMAIL, Json, User};
use crate::store::{Changed, EmailClaim, NewUser, UserAfter, UserChange, Users};

macro_rules! user_columns {
    () => {
        "id, email, confirmed_at, email_sent_at, last_sign_in_at, app_metadata, user_metadata, created_at, \
         updated_at, banned, banned_until, roles"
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
        confirmed_at: row.try_get("confirmed_at")?,
        email_sent_at: row.try_get("email_sent_at")?,
        last_sign_in_at: row.try_get("last_sign_in_at")?,
        app_metadata: object(row.try_get("app_metadata")?),
        user_metadata: object(row.try_get("user_metadata")?),
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
        ban: Ban::of(row.try_get("banned")?, row.try_get("banned_until")?),
        roles: row.try_get("roles")?,
    })
}

pub(super) async fn user(connection: &mut PgConnection, id: Uuid) -> Result<Option<User>, sqlx::Error> {
    let row = sqlx::query(concat!("SELECT ", user_columns!(), " FROM users WHERE id = $1"))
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
    let locked: Option<Uuid> = sqlx::query_scalar("SELECT id FROM users WHERE id = $1 FOR NO KEY UPDATE")
        .bind(id)
        .fetch_optional(&mut *connection)
        .await?;
    Ok(locked.is_some())
}

/// Makes a user, with its address as its first way in, in the caller's transaction: false, making
/// nothing, when the address is taken, by a user before or by a request at the same moment (the unique
/// index decides, the second waiting for the first to end).
pub(super) async fn insert(
    connection: &mut PgConnection,
    new: &NewUser,
    now: DateTime<Utc>,
) -> Result<bool, StoreError> {
    let (banned, banned_until) = new.ban.kept();
    let inserted = sqlx::query(
        "INSERT INTO users (id, email, app_metadata, user_metadata, created_at, updated_at, banned, \
         banned_until, signed_up, roles) VALUES ($1, $2, $3, $4, $5, $5, $6, $7, $8, $9) \
         ON CONFLICT (email) DO NOTHING",
    )
    .bind(new.id)
    .bind(&new.email)
    .bind(Value::Object(new.app_metadata.clone()))
    .bind(Value::Object(new.user_metadata.clone()))
    .bind(now)
    .bind(banned)
    .bind(banned_until)
    .bind(new.signed_up)
    .bind(&new.roles)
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
pub(super) async fn confirm(connection: &mut PgConnection, id: Uuid, now: DateTime<Utc>) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE users SET confirmed_at = $2, updated_at = $2 WHERE id = $1")
        .bind(id)
        .bind(now)
        .execute(&mut *connection)
        .await?;
    Ok(())
}

/// Stamps when an e-mail was last sent to the user's address, with what it sends saved. An e-mail asked
/// for was claimed already (`claim_email`), at the same time; an admin's link, sent to nobody, holds the
/// address to its interval too.
pub(super) async fn stamp_email(
    connection: &mut PgConnection,
    id: Uuid,
    now: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE users SET email_sent_at = $2, updated_at = $2 WHERE id = $1")
        .bind(id)
        .bind(now)
        .execute(&mut *connection)
        .await?;
    Ok(())
}

/// Taken first by a step that might remove the last admin, or makes the first, and held to its end:
/// such steps go one at a time, each seeing what the one before left. Before the user's row, always.
async fn lock_admins(connection: &mut PgConnection) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('aeacus admins'))")
        .execute(&mut *connection)
        .await?;
    Ok(())
}

/// Whether an admin not banned at `now` is there, other than `but`, in the caller's step, which then
/// holds the admins' lock: a user to make the first admin is made only if none is
/// ([`crate::store::Link::first_admin`]).
pub(super) async fn admin_there(
    connection: &mut PgConnection,
    but: Uuid,
    now: DateTime<Utc>,
) -> Result<bool, StoreError> {
    lock_admins(&mut *connection).await.map_err(failed)?;
    admin_left(connection, but, now).await.map_err(failed)
}

/// Whether an admin not banned at `now` is there, other than `but`.
// shortcut: reads every user, in an admin's rare step; index the admins when a host has millions.
async fn admin_left(connection: &mut PgConnection, but: Uuid, now: DateTime<Utc>) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM users WHERE id <> $1 AND $3 = ANY(roles) \
         AND NOT (banned AND (banned_until = 'epoch' OR banned_until > $2)))",
    )
    .bind(but)
    .bind(now)
    .bind(ADMIN)
    .fetch_one(&mut *connection)
    .await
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
        let mut connection = self.pool.acquire().await.map_err(failed)?;
        user(&mut connection, id).await.map_err(failed)
    }

    async fn user_by_email(&self, email: &str) -> Result<Option<User>, StoreError> {
        let row = sqlx::query(concat!(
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
        let rows = sqlx::query(concat!(
            "SELECT ",
            user_columns!(),
            " FROM users WHERE strpos(email, $1) > 0 \
             AND ($2::timestamptz IS NULL OR (created_at, id) < ($2, $3::uuid)) \
             ORDER BY created_at DESC, id DESC LIMIT $4"
        ))
        .bind(email)
        .bind(after.map(|after| after.created_at))
        .bind(after.map(|after| after.id))
        .bind(limit.min(i64::MAX as u64) as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(failed)?;
        let users = rows.iter().map(user_of).collect::<Result<_, _>>().map_err(failed)?;
        let total: i64 = sqlx::query_scalar("SELECT count(*) FROM users WHERE strpos(email, $1) > 0")
            .bind(email)
            .fetch_one(&self.pool)
            .await
            .map_err(failed)?;
        Ok((users, total as u64))
    }

    async fn create_user(&self, new: NewUser, now: DateTime<Utc>) -> Result<Option<User>, StoreError> {
        let mut tx = self.pool.begin().await.map_err(failed)?;
        if !insert(&mut tx, &new, now).await? {
            return Ok(None);
        }
        let created = user(&mut tx, new.id).await.map_err(failed)?;
        tx.commit().await.map_err(failed)?;
        Ok(created)
    }

    async fn update_user(&self, id: Uuid, change: UserChange, now: DateTime<Utc>) -> Result<Changed<User>, StoreError> {
        let mut tx = self.pool.begin().await.map_err(failed)?;
        if change.keep_an_admin {
            lock_admins(&mut tx).await.map_err(failed)?;
        }
        let found: Option<Uuid> = sqlx::query_scalar("SELECT id FROM users WHERE id = $1 FOR UPDATE")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(failed)?;
        let found = match found {
            Some(_) => user(&mut tx, id).await.map_err(failed)?,
            None => None,
        };
        let Some(found) = found else {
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
            sqlx::query("UPDATE users SET roles = $2, updated_at = $3 WHERE id = $1")
                .bind(id)
                .bind(roles)
                .bind(now)
                .execute(&mut *tx)
                .await
                .map_err(failed)?;
        }
        // Each part its own statement, naming only its column: a trigger on a column fires when that
        // column is written.
        if change.confirm {
            confirm(&mut tx, id, now).await.map_err(failed)?;
        }
        if let Some(patch) = change.app_metadata {
            let (set, remove) = split(patch);
            sqlx::query(
                "UPDATE users SET app_metadata = (app_metadata || $2) - $3::text[], updated_at = $4 WHERE id = $1",
            )
            .bind(id)
            .bind(set)
            .bind(remove)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(failed)?;
        }
        if let Some(patch) = change.user_metadata {
            let (set, remove) = split(patch);
            sqlx::query(
                "UPDATE users SET user_metadata = (user_metadata || $2) - $3::text[], updated_at = $4 WHERE id = $1",
            )
            .bind(id)
            .bind(set)
            .bind(remove)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(failed)?;
        }
        if let Some(ban) = change.ban {
            let (banned, banned_until) = ban.kept();
            sqlx::query("UPDATE users SET banned = $2, banned_until = $3, updated_at = $4 WHERE id = $1")
                .bind(id)
                .bind(banned)
                .bind(banned_until)
                .bind(now)
                .execute(&mut *tx)
                .await
                .map_err(failed)?;
            // A ban ends the user's sessions, their refresh tokens with them, in the same step (OWASP
            // ASVS 5.0, 7.4.2): none is left to work again when the ban is over.
            if banned {
                sqlx::query("DELETE FROM sessions WHERE user_id = $1")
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
        let mut tx = self.pool.begin().await.map_err(failed)?;
        if keep_an_admin {
            lock_admins(&mut tx).await.map_err(failed)?;
            // The row's lock is the deletion's own: what is read here holds until it.
            let found: Option<Uuid> = sqlx::query_scalar("SELECT id FROM users WHERE id = $1 FOR UPDATE")
                .bind(id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(failed)?;
            let found = match found {
                Some(_) => user(&mut tx, id).await.map_err(failed)?,
                None => None,
            };
            let last = found.is_some_and(|found| found.is_admin() && !found.is_banned(now));
            if last && !admin_left(&mut tx, id, now).await.map_err(failed)? {
                return Ok(Changed::LastAdmin);
            }
        }
        let deleted = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await;
        let deleted = deleted.map_err(failed)?.rows_affected() > 0;
        tx.commit().await.map_err(failed)?;
        Ok(if deleted { Changed::Done(()) } else { Changed::NotFound })
    }

    async fn make_first_admin(&self, id: Uuid, now: DateTime<Utc>) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin().await.map_err(failed)?;
        lock_admins(&mut tx).await.map_err(failed)?;
        if admin_left(&mut tx, id, now).await.map_err(failed)? {
            return Ok(false);
        }
        let made = sqlx::query(
            "UPDATE users SET roles = ARRAY(SELECT unnest(array_append(roles, $2)) ORDER BY 1), updated_at = $3 \
             WHERE id = $1 AND NOT ($2 = ANY(roles))",
        )
        .bind(id)
        .bind(ADMIN)
        .bind(now)
        .execute(&mut *tx)
        .await;
        let made = made.map_err(failed)?.rows_affected() > 0;
        tx.commit().await.map_err(failed)?;
        Ok(made)
    }

    async fn claim_email(
        &self,
        id: Uuid,
        now: DateTime<Utc>,
        interval: Duration,
        allowed: &(dyn Fn() -> bool + Sync),
    ) -> Result<EmailClaim, StoreError> {
        let mut tx = self.pool.begin().await.map_err(failed)?;
        // One statement: of two requests at once, the second waits for the first's row and then finds the
        // stamp too recent.
        let claimed: Option<Uuid> = sqlx::query_scalar(
            "UPDATE users SET email_sent_at = $2, updated_at = $2 \
             WHERE id = $1 AND (email_sent_at IS NULL OR email_sent_at <= $3) RETURNING id",
        )
        .bind(id)
        .bind(now)
        .bind(now - interval)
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

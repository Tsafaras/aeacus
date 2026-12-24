//! A user's ways in, in `auth_identities`, and the linking step of a method that vouches for an address.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::sqlite::SqliteRow;
use sqlx::{Row, SqliteConnection};
use uuid::Uuid;

use super::audit::record;
use super::sessions::make;
use super::users::{confirm, is_there, user};
use super::{SqliteStore, at, failed, micros};
use crate::core::audit::AuditEntry;
use crate::core::error::StoreError;
use crate::core::model::{EMAIL, Identity, User};
use crate::store::trace;
use crate::store::{Grant, Identities, Link, Linked, Removal};

macro_rules! columns {
    () => {
        "id, user_id, kind, subject, created_at"
    };
}

fn identity_of(row: &SqliteRow) -> Result<Identity, sqlx::Error> {
    Ok(Identity {
        id: row.try_get("id")?,
        user_id: row.try_get("user_id")?,
        kind: row.try_get("kind")?,
        subject: row.try_get("subject")?,
        created_at: at(row, "created_at")?,
    })
}

/// Whether a user has a way in of this kind, asked by a step that holds the write lock: the answer
/// holds until the step ends.
pub(super) async fn has_identity(
    connection: &mut SqliteConnection,
    user_id: Uuid,
    kind: &str,
) -> Result<bool, sqlx::Error> {
    trace::query_scalar("SELECT EXISTS (SELECT 1 FROM auth_identities WHERE user_id = $1 AND kind = $2)")
        .bind(user_id)
        .bind(kind)
        .fetch_one(&mut *connection)
        .await
}

/// Adds a way in to a user, in a step that holds the write lock: None when it is a user's already, the
/// unique index deciding.
pub(super) async fn insert(
    connection: &mut SqliteConnection,
    user_id: Uuid,
    kind: &str,
    subject: &str,
    now: DateTime<Utc>,
) -> Result<Option<Identity>, StoreError> {
    // A conflict inserts nothing and leaves the transaction usable.
    let row = trace::query(concat!(
        "INSERT INTO auth_identities (id, user_id, kind, subject, created_at) VALUES ($1, $2, $3, $4, $5) \
         ON CONFLICT (kind, subject) DO NOTHING RETURNING ",
        columns!()
    ))
    .bind(Uuid::new_v4())
    .bind(user_id)
    .bind(kind)
    .bind(subject)
    .bind(micros(now))
    .fetch_optional(&mut *connection)
    .await
    .map_err(failed)?;
    row.as_ref().map(identity_of).transpose().map_err(failed)
}

#[async_trait]
impl Identities for SqliteStore {
    async fn user_by_identity(&self, kind: &str, subject: &str) -> Result<Option<User>, StoreError> {
        let mut reader = self.reader().await.map_err(failed)?;
        let owner: Option<Uuid> =
            trace::query_scalar("SELECT user_id FROM auth_identities WHERE kind = $1 AND subject = $2")
                .bind(kind)
                .bind(subject)
                .fetch_optional(&mut reader)
                .await
                .map_err(failed)?;
        match owner {
            Some(id) => user(&mut reader, id).await.map_err(failed),
            None => Ok(None),
        }
    }

    async fn identities(&self, user_id: Uuid) -> Result<Vec<Identity>, StoreError> {
        let rows = trace::query(concat!(
            "SELECT ",
            columns!(),
            " FROM auth_identities WHERE user_id = $1 ORDER BY created_at, kind <> 'email', id"
        ))
        .bind(user_id)
        .fetch_all(self.reads())
        .await
        .map_err(failed)?;
        rows.iter().map(identity_of).collect::<Result<_, _>>().map_err(failed)
    }

    async fn add_identity(
        &self,
        user_id: Uuid,
        kind: &str,
        subject: &str,
        now: DateTime<Utc>,
        entry: AuditEntry,
    ) -> Result<Option<Identity>, StoreError> {
        let mut tx = self.write().await.map_err(failed)?;
        // Under the write lock, as a removal is: an addition and a removal at once
        // count the same ways in.
        if !is_there(&mut tx, user_id).await.map_err(failed)? {
            return Ok(None);
        }
        let Some(added) = insert(&mut tx, user_id, kind, subject, now).await? else {
            return Ok(None);
        };
        record(&mut *tx, &entry.about(&added)).await.map_err(failed)?;
        tx.commit().await.map_err(failed)?;
        Ok(Some(added))
    }

    async fn remove_identity(&self, user_id: Uuid, id: Uuid, entry: AuditEntry) -> Result<Removal, StoreError> {
        let mut tx = self.write().await.map_err(failed)?;
        // Under the write lock, two removals at once are one after the other: the second counts what
        // the first left, so the last way in is never removed.
        if !is_there(&mut tx, user_id).await.map_err(failed)? {
            return Ok(Removal::NotFound);
        }
        let left: i64 = trace::query_scalar("SELECT count(*) FROM auth_identities WHERE user_id = $1")
            .bind(user_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(failed)?;
        let row = trace::query(concat!(
            "SELECT ",
            columns!(),
            " FROM auth_identities WHERE id = $1 AND user_id = $2"
        ))
        .bind(id)
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(failed)?;
        let Some(row) = row else { return Ok(Removal::NotFound) };
        if left <= 1 {
            return Ok(Removal::Last);
        }
        trace::query("DELETE FROM auth_identities WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(failed)?;
        let identity = identity_of(&row).map_err(failed)?;
        let Some(owner) = user(&mut *tx, user_id).await.map_err(failed)? else {
            return Ok(Removal::NotFound);
        };
        record(&mut *tx, &entry.about(&identity)).await.map_err(failed)?;
        tx.commit().await.map_err(failed)?;
        Ok(Removal::Removed(identity, Box::new(owner)))
    }

    async fn link_identity(&self, link: Link, grant: Grant, now: DateTime<Utc>) -> Result<Option<Linked>, StoreError> {
        let mut tx = self.write().await.map_err(failed)?;
        let linked = linked(&mut tx, &link, &grant, now).await?;
        if linked.is_some() {
            tx.commit().await.map_err(failed)?;
        }
        Ok(linked)
    }
}

/// The linking step, in the caller's transaction, which it commits only if this answers Some: for a
/// method's store that uses its own proof up in the same step.
pub(super) async fn linked(
    tx: &mut SqliteConnection,
    link: &Link,
    grant: &Grant,
    now: DateTime<Utc>,
) -> Result<Option<Linked>, StoreError> {
    let user_id = grant.user_id();
    // A sign-up: the user is made here, or, its address taken by now, nothing is.
    if let Some(new) = &link.sign_up
        && !super::users::insert(&mut *tx, new, now).await?
    {
        return Ok(None);
    }
    // The caller holds the write lock: what is read here holds until its step ends.
    if !is_there(&mut *tx, user_id).await.map_err(failed)? {
        return Ok(None);
    }
    let owner: Option<Uuid> =
        trace::query_scalar("SELECT user_id FROM auth_identities WHERE kind = $1 AND subject = $2")
            .bind(&link.kind)
            .bind(&link.subject)
            .fetch_optional(&mut *tx)
            .await
            .map_err(failed)?;
    let (mut added, mut removed, mut sessions_ended) = (None, Vec::new(), None);
    match owner {
        // A way in of the user's already, whichever way it was found: a sign-in, nothing linked.
        Some(owner) if owner == user_id => {}
        Some(_) => return Ok(None),
        None => {
            // Matched by the address: it must still be this user's.
            let Some(email) = &link.email else { return Ok(None) };
            let confirmed: Option<Option<i64>> =
                trace::query_scalar("SELECT confirmed_at FROM auth_users WHERE id = $1 AND email = $2")
                    .bind(user_id)
                    .bind(email)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(failed)?;
            let Some(confirmed) = confirmed else { return Ok(None) };
            if confirmed.is_none() {
                // Whoever made the user for an address that was not theirs is locked out: the
                // address is confirmed by its owner's proof, and everything attached before goes
                // (the address itself stays, the owner's). Refresh tokens go with their sessions.
                confirm(&mut *tx, user_id, now).await.map_err(failed)?;
                let rows = trace::query(concat!(
                    "DELETE FROM auth_identities WHERE user_id = $1 AND kind <> $2 RETURNING ",
                    columns!()
                ))
                .bind(user_id)
                .bind(EMAIL)
                .fetch_all(&mut *tx)
                .await
                .map_err(failed)?;
                removed = rows.iter().map(identity_of).collect::<Result<_, _>>().map_err(failed)?;
                let ended = trace::query("DELETE FROM auth_sessions WHERE user_id = $1")
                    .bind(user_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(failed)?;
                sessions_ended = Some(ended.rows_affected());
            }
            added = insert(&mut *tx, user_id, &link.kind, &link.subject, now).await?;
            if added.is_none() {
                return Ok(None);
            }
        }
    }
    if !make(&mut *tx, grant, now).await.map_err(failed)? {
        return Ok(None);
    }
    let Some(user) = user(&mut *tx, user_id).await.map_err(failed)? else {
        return Ok(None);
    };
    let linked = Linked {
        user,
        added,
        removed,
        sessions_ended,
        signed_up: link.sign_up.is_some(),
    };
    for entry in linked.entries(grant.entry()) {
        record(&mut *tx, &entry).await.map_err(failed)?;
    }
    Ok(Some(linked))
}

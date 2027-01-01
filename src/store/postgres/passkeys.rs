//! What only passkeys keep: their credential records in `passkeys`, beside their ways in, and the
//! ceremonies' challenges in `passkey_challenges`, which no other method's store reads.

use async_trait::async_trait;
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use sqlx::Row;
use uuid::Uuid;

use super::audit::record;
use super::identities::insert;
use super::sessions::grant as make;
use super::users::{lock_user, user};
use super::{PgStore, at, failed};
use crate::core::audit::AuditEntry;
use crate::core::error::StoreError;
use crate::core::model::{Identity, User};
use crate::methods::passkeys::NAME;
use crate::methods::passkeys::store::{Challenge, Found, Listed, NewPasskey, PasskeyStore, Record, Use};
use crate::store::Grant;
use crate::store::trace;

fn challenge_of(row: &sqlx::postgres::PgRow) -> Result<Challenge, sqlx::Error> {
    Ok(Challenge {
        challenge: row.try_get("challenge")?,
        created_at: at(row, "created_at")?,
    })
}

fn record_of(row: &sqlx::postgres::PgRow) -> Result<Record, sqlx::Error> {
    let sign_count: i64 = row.try_get("sign_count")?;
    Ok(Record {
        public_key: row.try_get("public_key")?,
        sign_count: u32::try_from(sign_count).unwrap_or(u32::MAX),
        backup_eligible: row.try_get("backup_eligible")?,
        backup_state: row.try_get("backup_state")?,
    })
}

#[async_trait]
impl PasskeyStore for PgStore {
    async fn save_challenge(
        &self,
        id: Uuid,
        user_id: Option<Uuid>,
        challenge: &[u8],
        now: Timestamp,
    ) -> Result<(), StoreError> {
        trace::query("INSERT INTO passkey_challenges (id, user_id, challenge, created_at) VALUES ($1, $2, $3, $4)")
            .bind(id)
            .bind(user_id)
            .bind(challenge)
            .bind(now.to_sqlx())
            .execute(&self.pool)
            .await
            .map_err(failed)?;
        Ok(())
    }

    async fn challenge(&self, id: Uuid) -> Result<Option<Challenge>, StoreError> {
        let row =
            trace::query("SELECT challenge, created_at FROM passkey_challenges WHERE id = $1 AND user_id IS NULL")
                .bind(id)
                .fetch_optional(&self.pool)
                .await
                .map_err(failed)?;
        row.as_ref().map(challenge_of).transpose().map_err(failed)
    }

    async fn take_challenge(&self, id: Uuid, user_id: Uuid) -> Result<Option<Challenge>, StoreError> {
        // The single use: of two answers to one challenge, the second finds no row.
        let row = trace::query(
            "DELETE FROM passkey_challenges WHERE id = $1 AND user_id = $2 RETURNING challenge, created_at",
        )
        .bind(id)
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(failed)?;
        row.as_ref().map(challenge_of).transpose().map_err(failed)
    }

    async fn passkey(&self, credential_id: &str) -> Result<Option<Found>, StoreError> {
        let mut connection = trace::acquire(&self.pool).await.map_err(failed)?;
        let row = trace::query(
            "SELECT identities.user_id, passkeys.public_key, passkeys.sign_count, passkeys.backup_eligible, \
             passkeys.backup_state FROM passkeys \
             JOIN identities ON identities.id = passkeys.identity_id WHERE identities.kind = $1 AND identities.subject = $2",
        )
        .bind(NAME)
        .bind(credential_id)
        .fetch_optional(&mut *connection)
        .await
        .map_err(failed)?;
        // Whoever's the credential is, and if it is nobody's, its owner is asked for: a statement less would
        // tell, by the time it takes, that nobody has it.
        let owner = row
            .as_ref()
            .map(|row| row.try_get("user_id"))
            .transpose()
            .map_err(failed)?;
        let found = user(&mut connection, owner.unwrap_or_default()).await.map_err(failed)?;
        let (Some(row), Some(user)) = (row, found) else {
            return Ok(None);
        };
        let record = record_of(&row).map_err(failed)?;
        Ok(Some(Found { user, record }))
    }

    async fn passkeys(&self, user_id: Uuid) -> Result<Vec<Listed>, StoreError> {
        let rows = trace::query(
            "SELECT identities.id, identities.subject, passkeys.name, passkeys.created_at FROM passkeys \
             JOIN identities ON identities.id = passkeys.identity_id WHERE identities.user_id = $1 \
             ORDER BY passkeys.created_at, identities.id",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(failed)?;
        let listed = |row: &sqlx::postgres::PgRow| {
            Ok(Listed {
                id: row.try_get("id")?,
                credential_id: row.try_get("subject")?,
                name: row.try_get("name")?,
                created_at: at(row, "created_at")?,
            })
        };
        rows.iter()
            .map(listed)
            .collect::<Result<_, sqlx::Error>>()
            .map_err(failed)
    }

    async fn add_passkey(
        &self,
        user_id: Uuid,
        new: &NewPasskey,
        now: Timestamp,
        entry: AuditEntry,
    ) -> Result<Option<Identity>, StoreError> {
        let mut tx = trace::begin(&self.pool).await.map_err(failed)?;
        // The user's row first (`lock_user`), as a removal of a way in takes it.
        if !lock_user(&mut tx, user_id).await.map_err(failed)? {
            return Ok(None);
        }
        // WebAuthn section 7.1 step 26: a credential's id registered already is refused, the unique
        // index of ways in deciding.
        let Some(identity) = insert(&mut tx, user_id, NAME, &new.credential_id, now).await? else {
            return Ok(None);
        };
        trace::query(
            "INSERT INTO passkeys (identity_id, public_key, sign_count, backup_eligible, backup_state, name, \
             created_at) VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(identity.id)
        .bind(&new.record.public_key)
        .bind(i64::from(new.record.sign_count))
        .bind(new.record.backup_eligible)
        .bind(new.record.backup_state)
        .bind(&new.name)
        .bind(now.to_sqlx())
        .execute(&mut *tx)
        .await
        .map_err(failed)?;
        record(&mut *tx, &entry.about(&identity)).await.map_err(failed)?;
        trace::commit(tx).await.map_err(failed)?;
        Ok(Some(identity))
    }

    async fn rename_passkey(&self, user_id: Uuid, id: Uuid, name: &str, entry: AuditEntry) -> Result<bool, StoreError> {
        let mut tx = trace::begin(&self.pool).await.map_err(failed)?;
        let renamed = trace::query(
            "UPDATE passkeys SET name = $3 WHERE identity_id = $2 \
             AND identity_id IN (SELECT id FROM identities WHERE user_id = $1)",
        )
        .bind(user_id)
        .bind(id)
        .bind(name)
        .execute(&mut *tx)
        .await
        .map_err(failed)?;
        if renamed.rows_affected() == 0 {
            return Ok(false);
        }
        record(&mut *tx, &entry).await.map_err(failed)?;
        trace::commit(tx).await.map_err(failed)?;
        Ok(true)
    }

    async fn redeem(&self, used: Use, grant: Grant, now: Timestamp) -> Result<Option<User>, StoreError> {
        let mut tx = trace::begin(&self.pool).await.map_err(failed)?;
        // One lock order: the user's row, then what is the user's (its passkey), then a session. Whatever
        // is found gone below, the transaction is dropped, and nothing is used up.
        if !lock_user(&mut tx, used.user_id).await.map_err(failed)? {
            return Ok(None);
        }
        // The single use: of two answers to one challenge, the second finds no row to delete.
        let taken = trace::query("DELETE FROM passkey_challenges WHERE id = $1 AND user_id IS NULL")
            .bind(used.challenge_id)
            .execute(&mut *tx)
            .await
            .map_err(failed)?;
        if taken.rows_affected() == 0 {
            return Ok(None);
        }
        // WebAuthn section 7.2 step 22: a counter that is not zero, here or in the answer, must be
        // greater than the one kept; decided under the row's lock, so two answers at once count once.
        let counted = trace::query(
            "UPDATE passkeys SET sign_count = $4, backup_state = $3 WHERE identity_id = \
             (SELECT id FROM identities WHERE kind = $1 AND subject = $2 AND user_id = $5) \
             AND ($4 > sign_count OR ($4 = 0 AND sign_count = 0))",
        )
        .bind(NAME)
        .bind(&used.credential_id)
        .bind(used.backup_state)
        .bind(i64::from(used.sign_count))
        .bind(used.user_id)
        .execute(&mut *tx)
        .await
        .map_err(failed)?;
        if counted.rows_affected() == 0 || !make(&mut tx, &grant, now).await.map_err(failed)? {
            return Ok(None);
        }
        let signed_in = user(&mut tx, used.user_id).await.map_err(failed)?;
        trace::commit(tx).await.map_err(failed)?;
        Ok(signed_in)
    }

    async fn delete_expired_challenges(&self, made_before: Timestamp, limit: u32) -> Result<u64, StoreError> {
        let deleted = trace::query(
            "DELETE FROM passkey_challenges WHERE id IN (SELECT id FROM passkey_challenges \
             WHERE created_at < $1 LIMIT $2 FOR UPDATE SKIP LOCKED)",
        )
        .bind(made_before.to_sqlx())
        .bind(i64::from(limit))
        .execute(&self.pool)
        .await;
        Ok(deleted.map_err(failed)?.rows_affected())
    }
}

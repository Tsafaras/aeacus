//! What only signing in with a provider keeps: its flows in `auth_oidc_flows`, which no other method's store
//! reads. A statement about a code names its kind, `sign_in` or `link`: one kind's code is never found
//! by the other's.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::Row;
use sqlx::sqlite::SqliteRow;
use uuid::Uuid;

use super::audit::record;
use super::identities::{insert, linked};
use super::users::is_there;
use super::{SqliteStore, at, at_or_never, failed, micros};
use crate::core::audit::AuditEntry;
use crate::core::error::StoreError;
use crate::core::model::Identity;
use crate::core::secret::Secret;
use crate::methods::CODE_REUSED;
use crate::methods::oidc::store::{Account, Answered, Flow, LinkAnswered, NewFlow, NewLink, OidcStore};
use crate::store::trace;
use crate::store::{Grant, Link, Linked};

/// What an answered flow's row says.
fn answered_of(row: &SqliteRow) -> Result<Answered, sqlx::Error> {
    Ok(Answered {
        provider: row.try_get("provider")?,
        code_challenge: Secret::new(row.try_get("code_challenge")?),
        code_issued_at: at(row, "code_issued_at")?,
        used: at_or_never(row, "code_used_at")?.is_some(),
        again: row.try_get("again")?,
        account: Account {
            // Forgotten once the code is traded.
            subject: row.try_get::<Option<String>, _>("subject")?.unwrap_or_default(),
            email: row.try_get("email")?,
            email_verified: row.try_get("email_verified")?,
            authenticated_at: at_or_never(row, "authenticated_at")?,
        },
    })
}

macro_rules! answered_columns {
    () => {
        "provider, code_challenge, code_issued_at, subject, email, email_verified, authenticated_at, code_used_at, again"
    };
}

#[async_trait]
impl OidcStore for SqliteStore {
    async fn save_flow(&self, new: &NewFlow, now: DateTime<Utc>) -> Result<(), StoreError> {
        let turn = self.turn().await.map_err(failed)?;
        trace::query(
            "INSERT INTO auth_oidc_flows (id, state_hash, browser_hash, provider, code_challenge, redirect_to, again, \
             created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(new.id)
        .bind(new.state_hash.expose())
        .bind(new.browser_hash.expose())
        .bind(&new.provider)
        .bind(new.code_challenge.expose())
        .bind(&new.redirect_to)
        .bind(new.again)
        .bind(micros(now))
        .execute(&turn)
        .await
        .map_err(failed)?;
        Ok(())
    }

    async fn flow(&self, state_hash: &Secret<String>) -> Result<Option<Flow>, StoreError> {
        let row = trace::query(
            "SELECT provider, browser_hash, redirect_to, created_at, user_id, again FROM auth_oidc_flows \
             WHERE state_hash = $1",
        )
        .bind(state_hash.expose())
        .fetch_optional(self.reads())
        .await
        .map_err(failed)?;
        let Some(row) = row else { return Ok(None) };
        let flow = || -> Result<Flow, sqlx::Error> {
            Ok(Flow {
                provider: row.try_get("provider")?,
                browser_hash: Secret::new(row.try_get("browser_hash")?),
                redirect_to: row.try_get("redirect_to")?,
                created_at: at(&row, "created_at")?,
                link: row.try_get("user_id")?,
                again: row.try_get("again")?,
            })
        };
        flow().map(Some).map_err(failed)
    }

    async fn issue_code(
        &self,
        state_hash: &Secret<String>,
        code_hash: &Secret<String>,
        account: &Account,
        now: DateTime<Utc>,
        entry: AuditEntry,
    ) -> Result<bool, StoreError> {
        let mut tx = self.write().await.map_err(failed)?;
        // The single use: of two answers with one state, the second finds no row.
        let issued = trace::query(
            "UPDATE auth_oidc_flows SET state_hash = NULL, code_hash = $2, code_issued_at = $3, subject = $4, email = $5, \
             email_verified = $6, authenticated_at = $7 WHERE state_hash = $1",
        )
        .bind(state_hash.expose())
        .bind(code_hash.expose())
        .bind(micros(now))
        .bind(&account.subject)
        .bind(&account.email)
        .bind(account.email_verified)
        .bind(account.authenticated_at.map(micros))
        .execute(&mut *tx)
        .await
        .map_err(failed)?;
        if issued.rows_affected() == 0 {
            return Ok(false);
        }
        record(&mut *tx, &entry).await.map_err(failed)?;
        tx.commit().await.map_err(failed)?;
        Ok(true)
    }

    async fn answered(&self, code_hash: &Secret<String>) -> Result<Option<Answered>, StoreError> {
        let row = trace::query(concat!(
            "SELECT ",
            answered_columns!(),
            " FROM auth_oidc_flows WHERE code_hash = $1 AND kind = 'sign_in'"
        ))
        .bind(code_hash.expose())
        .fetch_optional(self.reads())
        .await
        .map_err(failed)?;
        row.as_ref().map(answered_of).transpose().map_err(failed)
    }

    async fn redeem(
        &self,
        code_hash: &Secret<String>,
        link: Link,
        grant: Grant,
        now: DateTime<Utc>,
    ) -> Result<Option<Linked>, StoreError> {
        let mut tx = self.write().await.map_err(failed)?;
        // Under the write lock: of two trades of one code at once, the
        // second finds it used, and its linking and session are rolled back. The code is remembered, with
        // the session it made; the account is not.
        let Some(linked) = linked(&mut tx, &link, &grant, now).await? else {
            return Ok(None);
        };
        let used = trace::query(
            "UPDATE auth_oidc_flows SET code_used_at = $2, session_id = $3, subject = NULL, email = NULL, \
             email_verified = 0, authenticated_at = NULL WHERE code_hash = $1 AND kind = 'sign_in' AND code_used_at IS NULL",
        )
        .bind(code_hash.expose())
        .bind(micros(now))
        .bind(grant.new_session())
        .execute(&mut *tx)
        .await
        .map_err(failed)?;
        if used.rows_affected() != 1 {
            return Ok(None);
        }
        tx.commit().await.map_err(failed)?;
        Ok(Some(linked))
    }

    async fn end_reused(&self, code_hash: &Secret<String>, now: DateTime<Utc>) -> Result<u64, StoreError> {
        let mut tx = self.write().await.map_err(failed)?;
        // Its refresh tokens go with it (ON DELETE CASCADE), and the bearer check refuses its access tokens.
        let ended = trace::query(
            "DELETE FROM auth_sessions WHERE id = (SELECT session_id FROM auth_oidc_flows \
             WHERE code_hash = $1 AND kind = 'sign_in' AND code_used_at IS NOT NULL) RETURNING user_id, id",
        )
        .bind(code_hash.expose())
        .fetch_optional(&mut *tx)
        .await
        .map_err(failed)?;
        let Some(ended) = ended else { return Ok(0) };
        let user_id = ended.try_get("user_id").map_err(failed)?;
        let session_id = ended.try_get("id").map_err(failed)?;
        let entry = AuditEntry::session_ended(user_id, session_id, CODE_REUSED, now);
        record(&mut *tx, &entry).await.map_err(failed)?;
        tx.commit().await.map_err(failed)?;
        Ok(1)
    }

    async fn save_link(&self, new: &NewLink, now: DateTime<Utc>) -> Result<(), StoreError> {
        let turn = self.turn().await.map_err(failed)?;
        trace::query(
            "INSERT INTO auth_oidc_flows (id, kind, start_hash, user_id, link_session_id, provider, code_challenge, \
             redirect_to, created_at) VALUES ($1, 'link', $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(new.id)
        .bind(new.start_hash.expose())
        .bind(new.user_id)
        .bind(new.session_id)
        .bind(&new.provider)
        .bind(new.code_challenge.expose())
        .bind(&new.redirect_to)
        .bind(micros(now))
        .execute(&turn)
        .await
        .map_err(failed)?;
        Ok(())
    }

    async fn start_link(
        &self,
        start_hash: &Secret<String>,
        provider: &str,
        state_hash: &Secret<String>,
        browser_hash: &Secret<String>,
        made_after: DateTime<Utc>,
    ) -> Result<Option<Uuid>, StoreError> {
        let turn = self.turn().await.map_err(failed)?;
        // The single use: of two browsers sent with one start, the second finds no row.
        trace::query_scalar(
            "UPDATE auth_oidc_flows SET start_hash = NULL, state_hash = $3, browser_hash = $4 \
             WHERE start_hash = $1 AND kind = 'link' AND provider = $2 AND created_at > $5 RETURNING user_id",
        )
        .bind(start_hash.expose())
        .bind(provider)
        .bind(state_hash.expose())
        .bind(browser_hash.expose())
        .bind(micros(made_after))
        .fetch_optional(&turn)
        .await
        .map_err(failed)
    }

    async fn answered_link(&self, code_hash: &Secret<String>) -> Result<Option<LinkAnswered>, StoreError> {
        let row = trace::query(concat!(
            "SELECT ",
            answered_columns!(),
            ", user_id, link_session_id FROM auth_oidc_flows WHERE code_hash = $1 AND kind = 'link'"
        ))
        .bind(code_hash.expose())
        .fetch_optional(self.reads())
        .await
        .map_err(failed)?;
        let Some(row) = row else { return Ok(None) };
        let found = || -> Result<LinkAnswered, sqlx::Error> {
            Ok(LinkAnswered {
                answered: answered_of(&row)?,
                user_id: row.try_get("user_id")?,
                session_id: row.try_get("link_session_id")?,
            })
        };
        found().map(Some).map_err(failed)
    }

    async fn add_linked(
        &self,
        code_hash: &Secret<String>,
        user_id: Uuid,
        session_id: Uuid,
        subject: &str,
        now: DateTime<Utc>,
        entry: AuditEntry,
    ) -> Result<Option<Identity>, StoreError> {
        let mut tx = self.write().await.map_err(failed)?;
        // Under the write lock, as a removal of a way in is:
        // of two finishes of one code at once, the second finds it used.
        if !is_there(&mut tx, user_id).await.map_err(failed)? {
            return Ok(None);
        }
        let used = trace::query(
            "UPDATE auth_oidc_flows SET code_used_at = $4, subject = NULL, email = NULL, email_verified = 0, \
             authenticated_at = NULL \
             WHERE code_hash = $1 AND kind = 'link' AND user_id = $2 AND link_session_id = $3 \
             AND code_used_at IS NULL",
        )
        .bind(code_hash.expose())
        .bind(user_id)
        .bind(session_id)
        .bind(micros(now))
        .execute(&mut *tx)
        .await
        .map_err(failed)?;
        if used.rows_affected() != 1 {
            return Ok(None);
        }
        // An account that is a user's already adds nothing, and the code stays as it was.
        let Some(identity) = insert(&mut tx, user_id, crate::methods::oidc::NAME, subject, now).await? else {
            return Ok(None);
        };
        record(&mut *tx, &entry.about(&identity)).await.map_err(failed)?;
        tx.commit().await.map_err(failed)?;
        Ok(Some(identity))
    }

    async fn delete_expired_flows(
        &self,
        unanswered_before: DateTime<Utc>,
        issued_before: DateTime<Utc>,
        limit: u32,
    ) -> Result<u64, StoreError> {
        let turn = self.turn().await.map_err(failed)?;
        let deleted = trace::query(
            "DELETE FROM auth_oidc_flows WHERE id IN (SELECT id FROM auth_oidc_flows \
             WHERE (code_issued_at IS NULL AND created_at < $1) OR code_issued_at < $2 LIMIT $3)",
        )
        .bind(micros(unanswered_before))
        .bind(micros(issued_before))
        .bind(i64::from(limit))
        .execute(&turn)
        .await;
        Ok(deleted.map_err(failed)?.rows_affected())
    }
}

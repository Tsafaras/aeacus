//! The admin's calls: what the host does to its users, by its admin key or in its own process. No
//! user is an admin: whom a host lets call these is the host's to check first.

use std::time::Duration;

use jiff::Timestamp;
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::core::audit::{Origin, Trail};
use crate::core::error::AuthError;
use crate::core::expiry;
use crate::core::input::{self, text};
use crate::core::model::{Ban, Json, User, json_size};
use crate::core::secret::Secret;
use crate::core::service::{AuthService, metadata_too_large, store_failed};
use crate::store::{Changed, NewUser, SignOutScope, UserAfter, UserChange};

/// What an admin sends to make a user or change one.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct AdminUserRequest {
    /// The user's address.
    pub email: Option<String>,
    /// Whether the address is confirmed: made so, or confirmed now.
    pub confirmed: Option<bool>,
    /// The user's own metadata: for a change, keys to set, or with `null` to remove.
    pub user_metadata: Option<Json>,
    /// The host's metadata of the user, changed as `user_metadata` is.
    pub app_metadata: Option<Json>,
    /// `true` bans the user, `false` lifts a ban of either kind.
    pub banned: Option<bool>,
    /// With `banned: true`, how long the ban lasts, as `1h30m`; without it, or `0s`, it has no end.
    pub ban_duration: Option<String>,
}

/// A duration as `1h`, `90m`, `1h30m`, `2.5s`, which is how a ban's length is given.
fn parse_duration(text: &str) -> Option<Duration> {
    let mut rest = text;
    let mut total = 0.0;
    if rest.is_empty() {
        return None;
    }
    while !rest.is_empty() {
        let digits = rest.find(|c: char| !c.is_ascii_digit() && c != '.')?;
        let number: f64 = rest[..digits].parse().ok()?;
        rest = &rest[digits..];
        let unit = rest
            .find(|c: char| c.is_ascii_digit() || c == '.')
            .unwrap_or(rest.len());
        let seconds = match &rest[..unit] {
            "h" => 3600.0,
            "m" => 60.0,
            "s" => 1.0,
            "ms" => 0.001,
            _ => return None,
        };
        total += number * seconds;
        rest = &rest[unit..];
    }
    Some(Duration::from_millis((total * 1000.0) as u64))
}

/// The trail of what an admin did to a user.
fn by_admin(user: Uuid) -> Trail {
    Trail::of(user).with("by", "admin")
}

impl AuthService {
    /// Whether a bearer is an admin's ([`crate::core::service::Core::authorize_admin`]).
    pub async fn authorize_admin(&self, origin: Origin, bearer: Option<&Secret<String>>) -> Result<(), AuthError> {
        self.core().authorize_admin(origin, bearer).await
    }

    /// The ban a request asks for, if any: `banned: true`, for a time or with no end; `banned: false`,
    /// lifted. A length without `banned: true` is refused, not guessed at.
    fn ban(&self, request: &AdminUserRequest) -> Result<Option<Ban>, AuthError> {
        let duration = request.ban_duration.as_deref().filter(|duration| !duration.is_empty());
        match (request.banned, duration) {
            (None, None) => Ok(None),
            (Some(false), None) => Ok(Some(Ban::None)),
            (Some(true), None) => Ok(Some(Ban::NoEnd)),
            (Some(true), Some(duration)) => match parse_duration(duration) {
                Some(length) if length.is_zero() => Ok(Some(Ban::NoEnd)),
                // Checked: a length past the calendar's end is refused, not a panic.
                Some(length) => match self.core().clock.now().checked_add(length) {
                    Ok(until) => Ok(Some(Ban::Until(until))),
                    Err(_) => Err(AuthError::validation(format!("ban_duration {duration:?} is too long"))),
                },
                None => Err(AuthError::validation(format!(
                    "ban_duration {duration:?} is not a duration such as 1h30m"
                ))),
            },
            (_, Some(_)) => Err(AuthError::validation("ban_duration is given with banned: true only")),
        }
    }

    /// `POST /admin/users`: a user for an address, confirmed if the admin says so.
    #[tracing::instrument(skip_all)]
    pub async fn admin_create_user(&self, origin: Origin, request: AdminUserRequest) -> Result<User, AuthError> {
        let ban = self.ban(&request)?.unwrap_or_default();
        let new = NewUser {
            id: Uuid::new_v4(),
            email: input::email(&text(request.email))?,
            confirmed: request.confirmed.unwrap_or(false),
            user_metadata: request.user_metadata.unwrap_or_default(),
            app_metadata: request.app_metadata.unwrap_or_default(),
            ban,
            signed_up: false,
        };
        let core = self.core();
        // A new user has none to merge it with, so the request says how large it is.
        let most = core.config.max_user_metadata;
        if json_size(&new.user_metadata) > most as usize {
            return Err(metadata_too_large(most));
        }
        let entry = core.entry(origin, "user_created", by_admin(new.id));
        let created = core.store.create_user(new, core.clock.now(), entry).await;
        let user = created
            .map_err(store_failed("Database error creating new user"))?
            .ok_or_else(|| AuthError::new(409, "email_taken", "A user has this address already"))?;
        tracing::info!(user_id = %user.id, "user created");
        Ok(user)
    }

    /// The user of an address, made as [`AuthService::admin_create_user`] makes one if there is none, and
    /// whether it was made now: for a host that adds people itself, and may have made one before it failed.
    /// One who was there is left as it is, whatever else the request asks for. Of calls at once for one
    /// address, one makes the user and all answer it. `user_not_found` is for one deleted at that moment.
    #[tracing::instrument(skip_all)]
    pub async fn admin_find_or_create_user(
        &self,
        origin: Origin,
        request: AdminUserRequest,
    ) -> Result<(User, bool), AuthError> {
        let email = text(request.email.clone());
        // Made first, and looked for only if the store says the address is taken: looked for first, it could
        // be taken in between.
        match self.admin_create_user(origin, request).await {
            Ok(user) => Ok((user, true)),
            Err(refused) if refused.code == Some("email_taken") => {
                let found = self.core().store.user_by_email(&input::email(&email)?).await;
                let found = found.map_err(store_failed("Database error loading user"))?;
                found.map(|user| (user, false)).ok_or_else(Self::no_user)
            }
            Err(refused) => Err(refused),
        }
    }

    fn user_id(id: &str) -> Result<Uuid, AuthError> {
        id.parse()
            .map_err(|_| AuthError::not_found("invalid_request", "A user's id is a UUID"))
    }

    fn no_user() -> AuthError {
        AuthError::not_found("user_not_found", "No such user")
    }

    /// `GET /admin/users/{id}`.
    #[tracing::instrument(skip_all)]
    pub async fn admin_get_user(&self, id: &str) -> Result<User, AuthError> {
        let found = self.core().store.user_by_id(Self::user_id(id)?).await;
        found
            .map_err(store_failed("Database error loading user"))?
            .ok_or_else(Self::no_user)
    }

    /// `PATCH /admin/users/{id}`: metadata saved over the keys held, a ban set or lifted, an address confirmed.
    #[tracing::instrument(skip_all, fields(user_id = id))]
    pub async fn admin_update_user(
        &self,
        origin: Origin,
        id: &str,
        request: AdminUserRequest,
    ) -> Result<User, AuthError> {
        let id = Self::user_id(id)?;
        if request.email.as_deref().is_some_and(|email| !email.is_empty()) {
            return Err(AuthError::validation("A user's email cannot be changed"));
        }
        let change = UserChange {
            ban: self.ban(&request)?,
            user_metadata: request.user_metadata,
            app_metadata: request.app_metadata,
            confirm: request.confirmed.unwrap_or(false),
            language: None,
        };
        // What was changed, by name: never the values.
        let changed: Vec<Value> = [
            ("user_metadata", change.user_metadata.is_some()),
            ("app_metadata", change.app_metadata.is_some()),
            ("confirmed", change.confirm),
            ("banned", matches!(change.ban, Some(Ban::NoEnd | Ban::Until(_)))),
            ("ban_lifted", change.ban == Some(Ban::None)),
        ]
        .into_iter()
        .filter(|(_, changed)| *changed)
        .map(|(name, _)| name.into())
        .collect();
        let mut trail = by_admin(id).with("changed", changed);
        // Which kind of ban it is.
        match change.ban {
            Some(Ban::NoEnd) => trail.set("ban", "no_end"),
            Some(Ban::Until(_)) => trail.set("ban", "timed"),
            _ => {}
        }
        let core = self.core();
        let entry = core.entry(origin, "user_changed", trail);
        let most = core.config.max_user_metadata;
        let changed = core.store.update_user(id, change, most, core.clock.now(), entry).await;
        let user = match changed.map_err(store_failed("Error updating user"))? {
            Changed::User(user) => *user,
            Changed::NoUser => return Err(Self::no_user()),
            Changed::TooLarge => return Err(metadata_too_large(most)),
        };
        // A ban ended the user's sessions.
        core.tell_ended();
        Ok(user)
    }

    /// `DELETE /admin/users/{id}`: the user and everything of it, unless the database holds on to it.
    #[tracing::instrument(skip_all, fields(user_id = id))]
    pub async fn admin_delete_user(&self, origin: Origin, id: &str) -> Result<(), AuthError> {
        let id = Self::user_id(id)?;
        let core = self.core();
        let entry = core.entry(origin, "user_deleted", by_admin(id));
        let deleted = core.store.delete_user(id, entry).await;
        if !deleted.map_err(store_failed("Database error deleting user"))? {
            return Err(Self::no_user());
        }
        core.tell_ended();
        Ok(())
    }

    /// `DELETE /admin/users/{id}/sessions`: every session of the user ended, with their refresh
    /// tokens: how many. OWASP ASVS 5.0, 7.4.5: "application administrators are able to terminate
    /// active sessions for an individual user or for all users".
    #[tracing::instrument(skip_all, fields(user_id = id))]
    pub async fn admin_end_sessions(&self, origin: Origin, id: &str) -> Result<Value, AuthError> {
        let user = self.admin_get_user(id).await?;
        let ended = self.end_all_of(origin, user.id).await?;
        self.core().tell_ended();
        Ok(json!({ "sessions_ended": ended }))
    }

    /// Every session of a user ended, with the audit entry of it: how many.
    async fn end_all_of(&self, origin: Origin, user: Uuid) -> Result<u64, AuthError> {
        let core = self.core();
        let entry = core.entry(origin, "signed_out", by_admin(user).with("scope", "all"));
        let ended = core
            .store
            .sign_out(user, Uuid::nil(), SignOutScope::Global, entry)
            .await;
        ended.map_err(store_failed("Error signing out user"))
    }

    /// `GET /admin/users/{id}/sessions`: the user's sessions, as `GET /session` answers them, none
    /// of them `current`.
    #[tracing::instrument(skip_all)]
    pub async fn admin_sessions(&self, id: &str) -> Result<Value, AuthError> {
        let user = self.admin_get_user(id).await?;
        self.sessions_of(user.id, Uuid::nil()).await
    }

    /// `DELETE /admin/users/{id}/sessions/{session}`: one session of the user ended, in the step
    /// `DELETE /session/{id}` takes, so a stolen laptop's ends and the phone's does not (OWASP ASVS
    /// 5.0, 7.4.5). Another user's session is no session at all.
    #[tracing::instrument(skip_all, fields(user_id = id))]
    pub async fn admin_end_session(&self, origin: Origin, id: &str, session: &str) -> Result<(), AuthError> {
        let user = self.admin_get_user(id).await?;
        let core = self.core();
        let no_session = || AuthError::not_found("session_not_found", "No such session");
        let ended = async {
            let session: Uuid = session.parse().map_err(|_| no_session())?;
            let trail = by_admin(user.id).with("session_id", session.to_string());
            let entry = core.entry(origin, "signed_out", trail);
            let ended = core.store.sign_out(user.id, session, SignOutScope::Local, entry).await;
            match ended.map_err(store_failed("Error signing out user"))? {
                0 => Err(no_session()),
                _ => Ok(()),
            }
        }
        .await;
        core.refused(origin, "sign_out_refused", by_admin(user.id), &ended)
            .await;
        core.tell_ended();
        ended
    }

    /// `DELETE /admin/sessions`: every session of every user ended (OWASP ASVS 5.0, 7.4.5): those made
    /// by now, a user at a time, each under the user's lock as any sign-out is, so none is skipped
    /// for being renewed just then, and no request waits long or fails for it. Each user's end is an
    /// audit entry, written with it, and the whole is one more: a call that fails half way leaves the
    /// entries of what it did.
    #[tracing::instrument(skip_all)]
    pub async fn admin_end_all_sessions(&self, origin: Origin) -> Result<Value, AuthError> {
        let (store, now) = (&self.core().store, self.core().clock.now());
        let (mut users, mut ended) = (0_u64, 0_u64);
        loop {
            // A user listed has all its sessions ended, so is not listed again: the list runs out.
            let batch = store.signed_in_users(now, expiry::BATCH).await;
            let batch = batch.map_err(store_failed("Error signing out users"))?;
            for user in &batch {
                ended += self.end_all_of(origin, *user).await?;
            }
            users += batch.len() as u64;
            if batch.len() < expiry::BATCH as usize {
                break;
            }
        }
        let trail = Trail::default()
            .with("by", "admin")
            .with("users", users)
            .with("sessions_ended", ended);
        self.core().record(origin, "all_signed_out", trail).await;
        self.core().tell_ended();
        Ok(json!({ "sessions_ended": ended }))
    }

    /// `GET /admin/users/{id}/identities`.
    #[tracing::instrument(skip_all)]
    pub async fn admin_identities(&self, id: &str) -> Result<Value, AuthError> {
        let user = self.admin_get_user(id).await?;
        self.identities(user.id).await
    }

    /// `DELETE /admin/users/{id}/identities/{identity}`: a way in of a user's removed, never its last. An
    /// admin needs no fresh proof: the admin key is the proof, and the audit log says who.
    #[tracing::instrument(skip_all, fields(user_id = id))]
    pub async fn admin_remove_identity(&self, origin: Origin, id: &str, identity: &str) -> Result<(), AuthError> {
        let user = Self::user_id(id)?;
        self.core().remove_identity(origin, user, identity, "admin").await
    }

    /// `GET /admin/users`: a page of users whose address holds `email`, any case, newest first and by
    /// id among those made at once, from where `after` (a page's `next`) says: `{"users", "total"}`,
    /// how many hold `email` in all, and `next` unless this page is the last.
    #[tracing::instrument(skip_all)]
    pub async fn admin_list_users(
        &self,
        email: Option<&str>,
        after: Option<&str>,
        per_page: Option<&str>,
    ) -> Result<Value, AuthError> {
        let per_page = match per_page.filter(|value| !value.is_empty()) {
            None => 50,
            Some(value) => value
                .parse::<u64>()
                .map_err(|_| AuthError::validation(format!("per_page {value:?} is not a number")))?
                .clamp(1, 1000),
        };
        let after = after.filter(|after| !after.is_empty()).map(cursor).transpose()?;
        // Stored lower-cased (`input::email`): so the filter is.
        let email = email.unwrap_or_default().to_lowercase();
        // One more than the page: whether there is a next page is known without asking for it.
        let listed = self.core().store.list_users(&email, after, per_page + 1).await;
        let (mut users, total) = listed.map_err(store_failed("Database error finding users"))?;
        let mut answer = json!({ "total": total });
        if users.len() as u64 > per_page {
            users.truncate(per_page as usize);
            if let Some(last) = users.last() {
                answer["next"] = format!("{}.{}", last.created_at.as_microsecond(), last.id.simple()).into();
            }
        }
        let now = self.core().clock.now();
        answer["users"] = users.iter().map(|user| user.to_json(now)).collect();
        Ok(answer)
    }
}

/// Where a page of users starts, as a page's `next` writes it: the last user's creation, in
/// microseconds since the epoch, and its id.
fn cursor(text: &str) -> Result<UserAfter, AuthError> {
    let after = text.split_once('.').and_then(|(micros, id)| {
        Some(UserAfter {
            created_at: Timestamp::from_microsecond(micros.parse().ok()?).ok()?,
            id: id.parse().ok()?,
        })
    });
    after.ok_or_else(|| AuthError::validation(format!("after {text:?} is not a page's next")))
}

#[cfg(test)]
#[path = "tests/admin.rs"]
mod tests;

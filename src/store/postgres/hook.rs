//! The claims hook as a PostgreSQL function:
//! `function(event jsonb) returns jsonb`, called with
//! `{at, user_id, claims, authentication_method, account_role}`,
//! answering the event with its claims changed, or `{"error": {"status", "message", "code"?}}`.

use std::sync::{Mutex, PoisonError};

use async_trait::async_trait;
use serde_json::{Value, json};
use sqlx::types::Json as SqlJson;
use sqlx::{AssertSqlSafe, PgPool};

use crate::core::error::{AuthError, HOOK_REFUSED, OWN_CODES, StoreError};
use crate::core::model::{Json, format_time};
use crate::core::ports::{ClaimsHook, HookInput};
use crate::store::trace;

/// The claims hook as a function of the host's in PostgreSQL.
#[derive(Debug, Clone)]
pub struct PgFunctionHook {
    pool: PgPool,
    call: String,
}

fn is_identifier(part: &str) -> bool {
    let mut chars = part.chars();
    chars.next().is_some_and(|c| c.is_ascii_lowercase() || c == '_')
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// How many codes of hooks are kept, and how long each may be: a hook has a few, written in it.
const MAX_CODES: usize = 64;
const MAX_CODE_LENGTH: usize = 64;

/// A hook's code as [`AuthError::code`] holds one, for the life of the process. Each is kept once, and no
/// more than [`MAX_CODES`]: a hook that made codes up as it went would otherwise fill the memory.
fn kept(code: &str) -> Option<&'static str> {
    static KEPT: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());
    let mut codes = KEPT.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(known) = codes.iter().copied().find(|known| *known == code) {
        return Some(known);
    }
    if codes.len() >= MAX_CODES {
        return None;
    }
    let code: &'static str = Box::leak(code.into());
    codes.push(code);
    Some(code)
}

/// The code a hook named for its refusal: a plain name that isn't the crate's own, else `hook_refused`.
/// The core holds every hook to the last, but for a failure's, which a function that refuses can't say.
fn refusal_code(named: Option<&Value>) -> &'static str {
    let Some(named) = named.filter(|named| !named.is_null()) else {
        return HOOK_REFUSED;
    };
    let code = named
        .as_str()
        .filter(|code| code.len() <= MAX_CODE_LENGTH && is_identifier(code) && !OWN_CODES.contains(code))
        .and_then(kept);
    code.unwrap_or_else(|| {
        // Not the code itself: it is whatever the host's function wrote there.
        tracing::warn!("the claims hook's refusal named a code it can't have: answered as {HOOK_REFUSED}");
        HOOK_REFUSED
    })
}

/// The hook's refusal, if it answered one: the client's answer, with the status and the words the hook
/// chose, under its own code or `hook_refused`, by which a client tells it from the server's own.
fn refusal(answer: &Value) -> Option<AuthError> {
    let error = answer.get("error")?;
    let message = error.get("message")?.as_str().filter(|m| !m.is_empty())?;
    let status = error
        .get("status")
        .and_then(Value::as_u64)
        .filter(|status| (400..600).contains(status));
    Some(AuthError::new(
        status.unwrap_or(500) as u16,
        refusal_code(error.get("code")),
        message,
    ))
}

impl PgFunctionHook {
    /// `function` is `schema.name`, each a plain lower-case identifier: it is written into the statement.
    pub fn new(pool: PgPool, function: &str) -> Result<Self, String> {
        match function.split_once('.') {
            Some((schema, name)) if is_identifier(schema) && is_identifier(name) => Ok(Self {
                pool,
                call: format!("SELECT \"{schema}\".\"{name}\"($1)"),
            }),
            _ => Err(format!(
                "the claims hook {function:?} is not a function's name as schema.name"
            )),
        }
    }
}

#[async_trait]
impl ClaimsHook for PgFunctionHook {
    async fn customize(&self, input: HookInput) -> Result<Json, AuthError> {
        let event = json!({
            "at": format_time(&input.at),
            "user_id": input.user_id,
            "claims": input.claims,
            "authentication_method": input.authentication_method,
            "account_role": input.account_role,
        });
        let failed = |error: sqlx::Error| {
            tracing::error!(%error, "the claims hook failed");
            match super::failed(error) {
                StoreError::Unavailable(_) => AuthError::unavailable("The claims hook could not be asked"),
                StoreError::Database(_) | StoreError::Other(_) => AuthError::internal("The claims hook failed"),
            }
        };
        // In a transaction for the timeout's sake, which is the statement's alone (two seconds).
        let mut tx = trace::begin(&self.pool).await.map_err(failed)?;
        trace::query("SET LOCAL statement_timeout = 2000")
            .execute(&mut *tx)
            .await
            .map_err(failed)?;
        let answer: Option<SqlJson<Value>> = trace::query_scalar(AssertSqlSafe(self.call.as_str()))
            .bind(SqlJson(event))
            .fetch_one(&mut *tx)
            .await
            .map_err(failed)?;
        trace::commit(tx).await.map_err(failed)?;
        let mut answer = answer.map(|answer| answer.0).unwrap_or_default();
        if let Some(refused) = refusal(&answer) {
            return Err(refused);
        }
        match answer.get_mut("claims").map(Value::take) {
            Some(Value::Object(claims)) => Ok(claims),
            _ => {
                tracing::error!("the claims hook answered without claims");
                Err(AuthError::internal("The claims hook answered without claims"))
            }
        }
    }
}

#[cfg(test)]
#[path = "tests/hook.rs"]
mod tests;

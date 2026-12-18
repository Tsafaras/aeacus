//! The claims hook as a PostgreSQL function:
//! `function(event jsonb) returns jsonb`, called with
//! `{at, user_id, claims, authentication_method, account_role}`,
//! answering the event with its claims changed, or `{"error": {"status", "message"}}`.

use async_trait::async_trait;
use serde_json::{Value, json};
use sqlx::types::Json as SqlJson;
use sqlx::{AssertSqlSafe, PgPool};

use crate::core::error::AuthError;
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
            AuthError::internal("The claims hook failed")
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
        // The hook's refusal is the client's answer, with the status and the words the hook chose, under
        // one code, by which a client tells it from the server's own refusals.
        if let Some(message) = answer
            .pointer("/error/message")
            .and_then(Value::as_str)
            .filter(|m| !m.is_empty())
        {
            let status = answer
                .pointer("/error/status")
                .and_then(Value::as_u64)
                .filter(|code| (400..600).contains(code));
            return Err(AuthError {
                status: status.unwrap_or(500) as u16,
                code: Some("hook_refused"),
                message: message.to_owned(),
                database: None,
                retry_after: None,
            });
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

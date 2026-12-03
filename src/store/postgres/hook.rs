//! The claims hook as a PostgreSQL function:
//! `function(event jsonb) returns jsonb`, called with
//! `{metadata, user_id, claims, authentication_method, account_role}`,
//! answering the event with its claims changed, or `{"error": {"http_code", "message"}}`.

use async_trait::async_trait;
use serde_json::{Value, json};
use sqlx::types::Json as SqlJson;
use sqlx::{AssertSqlSafe, PgPool};
use uuid::Uuid;

use crate::core::error::AuthError;
use crate::core::model::{Json, format_time};
use crate::core::ports::{ClaimsHook, HookInput};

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
            "metadata": {"uuid": Uuid::new_v4(), "time": format_time(&input.at), "name": "customize-access-token"},
            "user_id": input.user_id,
            "claims": input.claims,
            "authentication_method": input.authentication_method,
            "account_role": input.account_role,
        });
        let failed = |error: sqlx::Error| {
            tracing::error!(%error, "the claims hook failed");
            AuthError::internal("Error running hook URI")
        };
        // In a transaction for the timeout's sake, which is the statement's alone (two seconds).
        let mut tx = self.pool.begin().await.map_err(failed)?;
        sqlx::query("SET LOCAL statement_timeout = 2000")
            .execute(&mut *tx)
            .await
            .map_err(failed)?;
        let answer: Option<SqlJson<Value>> = sqlx::query_scalar(AssertSqlSafe(self.call.as_str()))
            .bind(SqlJson(event))
            .fetch_one(&mut *tx)
            .await
            .map_err(failed)?;
        tx.commit().await.map_err(failed)?;
        let mut answer = answer.map(|answer| answer.0).unwrap_or_default();
        // The hook's refusal is the client's answer, with the status and the words the hook chose, under
        // one code, by which a client tells it from the server's own refusals.
        if let Some(message) = answer
            .pointer("/error/message")
            .and_then(Value::as_str)
            .filter(|m| !m.is_empty())
        {
            let status = answer
                .pointer("/error/http_code")
                .and_then(Value::as_u64)
                .filter(|code| (400..600).contains(code));
            return Err(AuthError {
                status: status.unwrap_or(500) as u16,
                code: Some("hook_refused"),
                message: message.to_owned(),
                database: None,
            });
        }
        match answer.get_mut("claims").map(Value::take) {
            Some(Value::Object(claims)) => Ok(claims),
            _ => {
                tracing::error!("the claims hook answered without claims");
                Err(AuthError::internal(
                    "output claims do not conform to the expected schema",
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_plain_name_is_written_into_the_statement() {
        for good in ["public.aeacus_access_token_hook", "app._hook2"] {
            assert!(is_identifier(good.split_once('.').unwrap().0) && is_identifier(good.split_once('.').unwrap().1));
        }
        for bad in [
            "hook",
            "public.hook; DROP TABLE users",
            "public.\"x\"",
            "Public.Hook",
            "a.b.c",
            ".x",
            "x.",
            "1a.b",
        ] {
            let valid = bad
                .split_once('.')
                .is_some_and(|(schema, name)| is_identifier(schema) && is_identifier(name));
            assert!(!valid, "{bad}");
        }
    }
}

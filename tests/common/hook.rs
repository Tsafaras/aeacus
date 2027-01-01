//! The host application's claims hook on SQLite, and what says who is invited, written in Rust as a host
//! would: what PostgreSQL's functions of the same names do (`HOST_APPLICATION`).

use aeacus::AuthError;
use aeacus::core::error::StoreError;
use aeacus::core::model::Json;
use aeacus::core::ports::{ClaimsHook, HookInput, Invitations};
use async_trait::async_trait;
use serde_json::{Value, json};
use sqlx::SqlitePool;
use uuid::Uuid;

pub struct HostHook {
    pool: SqlitePool,
    function: String,
}

impl HostHook {
    pub fn new(pool: SqlitePool, function: &str) -> Self {
        Self {
            pool,
            function: function.to_owned(),
        }
    }

    /// Keeps names out of tokens, names the user's account of the role its session is for, and refuses
    /// a role the user has no account of, or, under a code of its own, the role `closed`; `borrowed` it
    /// refuses under one of the crate's.
    async fn token_hook(&self, input: HookInput) -> Result<Json, AuthError> {
        let mut claims = input.claims;
        let account: Option<Uuid> = sqlx::query_scalar("SELECT id FROM accounts WHERE auth_user_id = $1 AND role = $2")
            .bind(input.user_id)
            .bind(&input.account_role)
            .fetch_optional(&self.pool)
            .await
            .map_err(|_| AuthError::internal("The claims hook failed"))?;
        if let Some(Value::Object(metadata)) = claims.get_mut("user_metadata") {
            metadata.remove("first_name");
        }
        if input.account_role.as_deref() == Some("closed") {
            return Err(AuthError::forbidden("account_closed", "This account is closed"));
        }
        if input.account_role.as_deref() == Some("borrowed") {
            return Err(AuthError::forbidden("invalid_request", "Not by this role"));
        }
        match (input.account_role, account) {
            (Some(_), None) => Err(AuthError {
                status: 403,
                code: Some("hook_refused"),
                message: "No account of this role".to_owned(),
                database: None,
                retry_after: None,
            }),
            (Some(role), Some(account)) => {
                claims.insert("account_id".to_owned(), json!(account));
                claims.insert("account_role".to_owned(), json!(role));
                Ok(claims)
            }
            (None, _) => Ok(claims),
        }
    }
}

#[async_trait]
impl Invitations for HostHook {
    async fn invited(&self, email: &str) -> Result<bool, StoreError> {
        let good: Option<Option<bool>> = sqlx::query_scalar("SELECT good FROM invitations WHERE email = $1")
            .bind(email)
            .fetch_optional(&self.pool)
            .await
            .map_err(|error| StoreError::Other(error.to_string()))?;
        match good {
            Some(None) => Err(StoreError::Other("the invitations broke".to_owned())),
            good => Ok(good.flatten().unwrap_or_default()),
        }
    }
}

/// Lets nobody in without a second step, and says in the token what it was told of the sign-in.
pub struct SecondStepOnly;

#[async_trait]
impl ClaimsHook for SecondStepOnly {
    async fn customize(&self, input: HookInput) -> Result<Json, AuthError> {
        let mut claims = input.claims;
        if !claims.contains_key("acr") {
            return Err(AuthError::forbidden("second_step_wanted", "A second step is wanted"));
        }
        let asked = json!([input.authentication_method, claims["amr"]]);
        claims.insert("asked".to_owned(), asked);
        Ok(claims)
    }
}

#[async_trait]
impl ClaimsHook for HostHook {
    async fn customize(&self, input: HookInput) -> Result<Json, AuthError> {
        match self.function.as_str() {
            "public.token_hook" => self.token_hook(input).await,
            // Writes over the claim the user's app_metadata names as `take`, `sub` if none.
            "public.hook_takes_over" => {
                let mut claims = input.claims;
                let named = claims
                    .get("app_metadata")
                    .and_then(|metadata| metadata["take"].as_str());
                let claim = named.unwrap_or("sub").to_owned();
                claims.insert(claim, json!("00000000-0000-4000-8000-000000000001"));
                Ok(claims)
            }
            // Hooks that fail, as the function hook reports its own that say nothing or break.
            "public.hook_says_nothing" => Err(AuthError::internal("The claims hook answered without claims")),
            _ => Err(AuthError::internal("The claims hook failed")),
        }
    }
}

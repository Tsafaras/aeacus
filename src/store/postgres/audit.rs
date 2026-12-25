//! The audit log: `audit_log_entries`.

use async_trait::async_trait;
use jiff_sqlx::ToSqlx;
use sqlx::{Executor, Postgres};
use uuid::Uuid;

use super::{PgStore, failed};
use crate::core::audit::AuditEntry;
use crate::core::error::StoreError;
use crate::store::AuditLog;
use crate::store::trace::{self, On};

/// Writes an entry, in the transaction of the step it tells of, or by itself.
pub(super) async fn record<'c, E>(on: E, entry: &AuditEntry) -> Result<(), sqlx::Error>
where
    E: On<Executor: Executor<'c, Database = Postgres>>,
{
    let address = entry.address.map(|address| address.to_string()).unwrap_or_default();
    trace::query("INSERT INTO audit_log_entries (id, payload, created_at, ip_address) VALUES ($1, $2::jsonb, $3, $4)")
        .bind(Uuid::new_v4())
        .bind(entry.payload())
        .bind(entry.at.to_sqlx())
        .bind(address)
        .execute(on)
        .await?;
    Ok(())
}

#[async_trait]
impl AuditLog for PgStore {
    async fn record_audit(&self, entry: AuditEntry) -> Result<(), StoreError> {
        record(&self.pool, &entry).await.map_err(failed)
    }
}

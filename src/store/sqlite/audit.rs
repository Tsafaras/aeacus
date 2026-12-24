//! The audit log: `auth_audit_log_entries`.

use async_trait::async_trait;
use sqlx::{Executor, Sqlite};
use uuid::Uuid;

use super::{SqliteStore, failed, micros};
use crate::core::audit::AuditEntry;
use crate::core::error::StoreError;
use crate::store::AuditLog;
use crate::store::trace::{self, On};

/// Writes an entry, in the transaction of the step it tells of, or in its turn.
pub(super) async fn record<'c, E>(on: E, entry: &AuditEntry) -> Result<(), sqlx::Error>
where
    E: On<Executor: Executor<'c, Database = Sqlite>>,
{
    let address = entry.address.map(|address| address.to_string()).unwrap_or_default();
    trace::query("INSERT INTO auth_audit_log_entries (id, payload, created_at, ip_address) VALUES ($1, $2, $3, $4)")
        .bind(Uuid::new_v4())
        .bind(entry.payload().to_string())
        .bind(micros(entry.at))
        .bind(address)
        .execute(on)
        .await?;
    Ok(())
}

#[async_trait]
impl AuditLog for SqliteStore {
    async fn record_audit(&self, entry: AuditEntry) -> Result<(), StoreError> {
        let turn = self.turn().await.map_err(failed)?;
        record(&turn, &entry).await.map_err(failed)
    }
}

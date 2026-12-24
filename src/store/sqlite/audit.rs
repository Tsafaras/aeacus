//! The audit log: `auth_audit_log_entries`.

use async_trait::async_trait;
use uuid::Uuid;

use super::{SqliteStore, failed, micros};
use crate::core::audit::AuditEntry;
use crate::core::error::StoreError;
use crate::store::AuditLog;
use crate::store::trace;

/// Writes an entry, in the caller's transaction if it has one.
pub(super) async fn record(executor: impl sqlx::SqliteExecutor<'_>, entry: AuditEntry) -> Result<(), sqlx::Error> {
    let address = entry.address.map(|address| address.to_string()).unwrap_or_default();
    trace::query("INSERT INTO auth_audit_log_entries (id, payload, created_at, ip_address) VALUES ($1, $2, $3, $4)")
        .bind(Uuid::new_v4())
        .bind(entry.payload().to_string())
        .bind(micros(entry.at))
        .bind(address)
        .execute(executor)
        .await?;
    Ok(())
}

#[async_trait]
impl AuditLog for SqliteStore {
    async fn record_audit(&self, entry: AuditEntry) -> Result<(), StoreError> {
        let _turn = self.turn().await?;
        record(&self.pool, entry).await.map_err(failed)
    }
}

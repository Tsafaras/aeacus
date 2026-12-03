//! The audit log: `audit_log_entries`.

use async_trait::async_trait;
use uuid::Uuid;

use super::{PgStore, failed};
use crate::core::audit::AuditEntry;
use crate::core::error::StoreError;
use crate::store::AuditLog;

#[async_trait]
impl AuditLog for PgStore {
    async fn record_audit(&self, entry: AuditEntry) -> Result<(), StoreError> {
        let address = entry.address.map(|address| address.to_string()).unwrap_or_default();
        sqlx::query(
            "INSERT INTO audit_log_entries (id, payload, created_at, ip_address) VALUES ($1, $2::jsonb, $3, $4)",
        )
        .bind(Uuid::new_v4())
        .bind(entry.payload())
        .bind(entry.at)
        .bind(address)
        .execute(&self.pool)
        .await
        .map_err(failed)?;
        Ok(())
    }
}

//! Glue for a host on tokio, the `tokio` feature: the core starts no task and picks no runtime, so what
//! needs one is here, for a host to name. A host that has its own keeps it.

use std::sync::Arc;
use std::time::Duration;

use tokio::time::{MissedTickBehavior, interval};

use crate::core::ports::{Background, Work};
use crate::core::service::AuthService;

/// The work left after an answer, spawned on the tokio runtime the host runs.
#[derive(Debug, Clone, Copy, Default)]
pub struct Spawn;

impl Background for Spawn {
    fn run(&self, work: Work) {
        tokio::spawn(work);
    }
}

/// Runs [`AuthService::delete_expired`] at once, then every `every` (a second at least), for as long as
/// it is polled: dropped, or its task aborted, it stops. A run that fails is logged, and the next goes
/// on. A run late, the runtime busy or the run slow, moves the next ones on: none is made up for.
pub async fn delete_expired_every(service: Arc<AuthService>, every: Duration) {
    let every = every.max(Duration::from_secs(1));
    let next_run_in = chrono::Duration::from_std(every).unwrap_or(chrono::Duration::MAX);
    let mut ticks = interval(every);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        ticks.tick().await;
        match service.delete_expired(next_run_in).await {
            Ok(deleted) => tracing::info!(?deleted, "deleted what had run out"),
            Err(error) => tracing::error!(%error, "deleting what had run out failed: the next run tries again"),
        }
    }
}

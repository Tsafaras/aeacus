//! Glue for a host on tokio, the `tokio` feature: the core starts no task and picks no runtime, so what
//! needs one is here, for a host to name. A host that has its own keeps it.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use tokio::time::{MissedTickBehavior, interval};

use crate::core::ports::{Background, Work};
use crate::core::service::AuthService;

/// The work left after an answer, spawned on the tokio runtime the host runs. A clone is the same one: the
/// service has one, and the host keeps another to wait for the work with ([`Spawn::finish`]).
#[derive(Debug, Clone, Default)]
pub struct Spawn {
    /// Nothing is sent on it: each work running has a receiver, and nothing is kept of one that ended.
    running: watch::Sender<()>,
}

impl Spawn {
    /// Waits until none of the work is running: for a host that stops, once it answers no more requests, or
    /// an e-mail an answer spoke of may never go. How long to wait at most is the host's to say, by
    /// [`tokio::time::timeout`]; what is left then goes on for as long as the runtime does.
    pub async fn finish(&self) {
        self.running.closed().await;
    }
}

impl Background for Spawn {
    fn run(&self, work: Work) {
        let running = self.running.subscribe();
        tokio::spawn(async move {
            // Dropped as the work ends, or panics.
            let _running = running;
            work.await;
        });
    }
}

/// Runs [`AuthService::delete_expired`] at once, then every `every` (a second at least), for as long as
/// it is polled: dropped, or its task aborted, it stops. A run that fails is logged, and the next goes
/// on. A run late, the runtime busy or the run slow, moves the next ones on: none is made up for.
pub async fn delete_expired_every(service: Arc<AuthService>, every: Duration) {
    let every = every.max(Duration::from_secs(1));
    let mut ticks = interval(every);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        ticks.tick().await;
        match service.delete_expired(every).await {
            Ok(deleted) => tracing::info!(?deleted, "deleted what had run out"),
            Err(error) => tracing::error!(%error, "deleting what had run out failed: the next run tries again"),
        }
    }
}

//! The limit on e-mails sent, all addresses together: a bucket of `burst` e-mails that
//! refills by one an hour. Kept in memory: a restart starts with all of it.

use std::sync::Mutex;

use chrono::{DateTime, Utc};

const REFILL_SECONDS: f64 = 3600.0;

#[derive(Debug)]
pub struct EmailLimiter {
    burst: f64,
    state: Mutex<(f64, Option<DateTime<Utc>>)>,
}

impl EmailLimiter {
    pub fn new(burst: u32) -> Self {
        Self {
            burst: f64::from(burst),
            state: Mutex::new((f64::from(burst), None)),
        }
    }

    /// Takes one e-mail from the allowance, or says there is none left.
    pub fn allow(&self, now: DateTime<Utc>) -> bool {
        // A poisoned lock means a panic elsewhere while counting: refuse rather than send unlimited.
        let Ok(mut state) = self.state.lock() else { return false };
        let (tokens, last) = *state;
        let elapsed = last.map_or(0.0, |last| (now - last).as_seconds_f64().max(0.0));
        let tokens = (tokens + elapsed / REFILL_SECONDS).min(self.burst);
        let allowed = tokens >= 1.0;
        *state = (if allowed { tokens - 1.0 } else { tokens }, Some(now));
        allowed
    }
}

#[cfg(test)]
mod tests {
    use chrono::Duration;

    use super::*;

    #[test]
    fn a_burst_then_one_an_hour() {
        let limiter = EmailLimiter::new(2);
        let start = Utc::now();
        assert!(limiter.allow(start));
        assert!(limiter.allow(start));
        assert!(!limiter.allow(start + Duration::minutes(59)));
        assert!(limiter.allow(start + Duration::minutes(61)));
        assert!(!limiter.allow(start + Duration::minutes(62)));
        assert!(!EmailLimiter::new(0).allow(start));
    }
}

//! The limit on e-mails sent, all addresses together: at most `per_hour` in any hour, a sliding window
//! of the times of those sent. Kept in memory: a restart, or another instance, starts with none sent.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::Duration;

use jiff::Timestamp;

/// The limit on e-mails sent in any hour, all addresses together.
#[derive(Debug)]
pub struct EmailLimiter {
    per_hour: usize,
    sent: Mutex<VecDeque<Timestamp>>,
}

impl EmailLimiter {
    /// A limiter that allows `per_hour` e-mails in any hour, with none sent yet.
    pub fn new(per_hour: u32) -> Self {
        let per_hour = usize::try_from(per_hour).unwrap_or(usize::MAX);
        Self {
            per_hour,
            sent: Mutex::new(VecDeque::new()),
        }
    }

    /// Takes one e-mail from the allowance, or says there is none left.
    pub fn allow(&self, now: Timestamp) -> bool {
        self.take(now).is_ok()
    }

    /// Takes one e-mail from the allowance, or says how long until the window has room for one.
    pub fn take(&self, now: Timestamp) -> Result<(), Duration> {
        let hour = Duration::from_hours(1);
        // A poisoned lock means a panic elsewhere while counting: refuse rather than send unlimited.
        let Ok(mut sent) = self.sent.lock() else {
            return Err(hour);
        };
        // A window, not a bucket that refills: a bucket allows up to twice the setting in some hours,
        // and the book's odds of guessing a code are worked out from the setting.
        let hour_ago = now - hour;
        while sent.front().is_some_and(|&at| at <= hour_ago) {
            sent.pop_front();
        }
        if sent.len() < self.per_hour {
            sent.push_back(now);
            return Ok(());
        }
        // The oldest e-mail in the window leaves it an hour after it was sent; with none allowed at all,
        // an hour.
        Err(sent.front().map_or(hour, |&oldest| (oldest - hour_ago).unsigned_abs()))
    }

    /// Gives back an e-mail taken at `at` and not sent.
    pub fn give_back(&self, at: Timestamp) {
        let Ok(mut sent) = self.sent.lock() else { return };
        if let Some(taken) = sent.iter().rposition(|&sent| sent == at) {
            sent.remove(taken);
        }
    }
}

#[cfg(test)]
#[path = "tests/rate.rs"]
mod tests;

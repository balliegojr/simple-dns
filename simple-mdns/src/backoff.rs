//! Delays for operations that are repeated with an increasing interval
#![allow(unused)]

use std::time::{Duration, Instant};

const INITIAL_INTERVAL: Duration = Duration::from_secs(1);

/// Largest interval between the attempts of a failing operation
pub(crate) const MAX_RETRY_INTERVAL: Duration = Duration::from_secs(60);

/// Doubles the interval after each attempt, up to a maximum
#[derive(Debug)]
pub(crate) struct Backoff {
    interval: Duration,
    max: Duration,
    due_at: Instant,
}

impl Backoff {
    /// The first attempt is due at `now`
    pub fn new(max: Duration, now: Instant) -> Self {
        Self {
            interval: INITIAL_INTERVAL,
            max,
            due_at: now,
        }
    }

    pub fn deadline(&self) -> Instant {
        self.due_at
    }

    pub fn is_due(&self, now: Instant) -> bool {
        self.due_at <= now
    }

    /// Schedules the next attempt
    pub fn advance(&mut self, now: Instant) {
        self.due_at = now + self.interval;
        self.interval = (self.interval * 2).min(self.max);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interval_doubles_up_to_the_maximum() {
        let mut now = Instant::now();
        let mut backoff = Backoff::new(Duration::from_secs(5), now);
        assert!(backoff.is_due(now));

        for expected in [1, 2, 4, 5, 5] {
            backoff.advance(now);
            assert_eq!(Duration::from_secs(expected), backoff.deadline() - now);
            now = backoff.deadline();
        }
    }
}

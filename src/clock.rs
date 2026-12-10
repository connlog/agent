//! The wall clock as Unix time, for timestamps the agent stores or sends.
//!
//! A clock set before 1970 reads as 0 rather than failing: every caller
//! would otherwise pick a fallback of its own, and 0 is the one they all
//! chose. Durations between two moments are `Instant`s, never these.

use std::time::{SystemTime, UNIX_EPOCH};

/// Whole seconds since the Unix epoch at `time`.
pub fn unix_secs(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Milliseconds since the Unix epoch at `time`.
pub fn unix_millis(time: SystemTime) -> u128 {
    time.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis())
}

/// Whole seconds since the Unix epoch, now.
pub fn now_unix_secs() -> u64 {
    unix_secs(SystemTime::now())
}

/// Milliseconds since the Unix epoch, now.
pub fn now_unix_millis() -> u128 {
    unix_millis(SystemTime::now())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn reads_a_moment_and_a_clock_before_the_epoch() {
        let t = UNIX_EPOCH + Duration::from_millis(1_234_567);
        assert_eq!(unix_secs(t), 1_234);
        assert_eq!(unix_millis(t), 1_234_567);
        let before = UNIX_EPOCH - Duration::from_secs(1);
        assert_eq!(unix_secs(before), 0);
        assert_eq!(unix_millis(before), 0);
    }
}

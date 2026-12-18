//! Per-user token-bucket rate limit of the MCP endpoint (MCP "Tools": servers MUST rate limit
//! tool invocations). Keys are user names; the table is bounded and idle buckets are dropped.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;

/// Maximum number of users tracked at once (older idle buckets are evicted first).
const MAX_USERS: usize = 10_000;

#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: f64,
    updated: Instant,
}

/// Token buckets, one per user.
#[derive(Debug, Default)]
pub struct RateLimiter {
    buckets: Mutex<HashMap<String, Bucket>>,
}

impl RateLimiter {
    /// Empty limiter. Written function.
    pub fn new() -> RateLimiter {
        RateLimiter::default()
    }

    /// Takes one token for `user` (`per_minute` sustained, `burst` capacity).
    ///
    /// # Errors
    ///
    /// The number of seconds after which a token will be available.
    pub fn check(&self, user: &str, per_minute: u32, burst: u32) -> Result<(), u64> {
        self.check_at(user, per_minute, burst, Instant::now())
    }

    fn check_at(&self, user: &str, per_minute: u32, burst: u32, now: Instant) -> Result<(), u64> {
        let rate = f64::from(per_minute.max(1)) / 60.0;
        let capacity = f64::from(burst.max(1));
        let mut buckets = self
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if buckets.len() >= MAX_USERS && !buckets.contains_key(user) {
            // Drop the buckets that are full again: they carry no information.
            buckets.retain(|_, b| {
                b.tokens + now.saturating_duration_since(b.updated).as_secs_f64() * rate < capacity
            });
            if buckets.len() >= MAX_USERS
                && let Some(oldest) = buckets
                    .iter()
                    .min_by_key(|(_, b)| b.updated)
                    .map(|(k, _)| k.clone())
            {
                buckets.remove(&oldest);
            }
        }
        let bucket = buckets.entry(user.to_owned()).or_insert(Bucket {
            tokens: capacity,
            updated: now,
        });
        let elapsed = now.saturating_duration_since(bucket.updated).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * rate).min(capacity);
        bucket.updated = now;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            Ok(())
        } else {
            let wait = ((1.0 - bucket.tokens) / rate).ceil();
            Err(if wait.is_finite() && wait > 0.0 {
                wait as u64
            } else {
                1
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    // MCP 2026-07-28: rate limit tool invocations
    // exigence: BRIEF-TEST-1
    #[test]
    fn burst_then_refill() {
        let limiter = RateLimiter::new();
        let t0 = Instant::now();
        assert!(limiter.check_at("alice", 60, 2, t0).is_ok());
        assert!(limiter.check_at("alice", 60, 2, t0).is_ok());
        assert_eq!(limiter.check_at("alice", 60, 2, t0), Err(1));
        // Another user has its own bucket.
        assert!(limiter.check_at("bob", 60, 2, t0).is_ok());
        // One token per second at 60/min.
        assert!(
            limiter
                .check_at("alice", 60, 2, t0 + Duration::from_secs(1))
                .is_ok()
        );
    }
}

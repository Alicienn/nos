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

    // exigence: BRIEF-TEST-1
    #[test]
    fn non_unit_refill_rate_and_retry_after_math() {
        let limiter = RateLimiter::new();
        let t0 = Instant::now();
        // 12 req/min = 0.2 token/s => 5 s per token (distinguishes / vs * and 1.0 - tokens).
        assert!(limiter.check_at("alice", 12, 2, t0).is_ok());
        assert!(limiter.check_at("alice", 12, 2, t0).is_ok());
        assert_eq!(limiter.check_at("alice", 12, 2, t0), Err(5));
        // After 2 s: 0.4 tokens accumulated => 0.6 remaining / 0.2 = 3 s wait.
        assert_eq!(
            limiter.check_at("alice", 12, 2, t0 + Duration::from_secs(2)),
            Err(3)
        );
        // After 5 s total: 1.0 token accumulated => allowed.
        assert!(
            limiter
                .check_at("alice", 12, 2, t0 + Duration::from_secs(5))
                .is_ok()
        );
    }

    // exigence: BRIEF-TEST-1
    #[test]
    fn eviction_drops_refilled_buckets_and_oldest_when_full() {
        let limiter = RateLimiter::new();
        let t0 = Instant::now();
        let t1 = t0 + Duration::from_secs(120);
        // Pre-fill MAX_USERS buckets: one active (0 tokens at t1), rest already refilled from t0.
        {
            let mut map = limiter
                .buckets
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            map.insert(
                "active".to_owned(),
                Bucket {
                    tokens: 0.0,
                    updated: t1,
                },
            );
            for i in 1..MAX_USERS {
                map.insert(
                    format!("idle-{i}"),
                    Bucket {
                        tokens: 0.0,
                        updated: t0,
                    },
                );
            }
        }
        // Existing user does not trigger eviction.
        assert!(limiter.check_at("active", 12, 2, t1).is_err());
        assert_eq!(
            limiter
                .buckets
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .len(),
            MAX_USERS
        );
        // New user triggers retention pass: idle buckets refilled by t1 are dropped, active stays.
        assert!(limiter.check_at("newcomer", 12, 2, t1).is_ok());
        let map = limiter
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert!(map.contains_key("active"));
        assert!(map.contains_key("newcomer"));
        assert_eq!(map.len(), 2);
        drop(map);

        // Now fill MAX_USERS with all-active buckets at t1 (with one strictly oldest at t1 - 1s).
        let t_old = t1 - Duration::from_secs(1);
        {
            let mut map = limiter
                .buckets
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            map.clear();
            map.insert(
                "oldest".to_owned(),
                Bucket {
                    tokens: 0.0,
                    updated: t_old,
                },
            );
            for i in 1..MAX_USERS {
                map.insert(
                    format!("busy-{i}"),
                    Bucket {
                        tokens: 0.0,
                        updated: t1,
                    },
                );
            }
        }
        assert!(limiter.check_at("overflow", 12, 5, t1).is_ok());
        let map = limiter
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert!(!map.contains_key("oldest"));
        assert!(map.contains_key("overflow"));
        assert_eq!(map.len(), MAX_USERS);
    }
}

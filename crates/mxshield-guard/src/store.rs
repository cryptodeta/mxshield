use std::collections::HashMap;
use std::sync::RwLock;

use async_trait::async_trait;
use mxshield_core::MxShieldError;
use redis::AsyncCommands;

/// Token-bucket state persisted in a `GuardStore`.
#[derive(Debug, Clone, Copy)]
pub struct BucketState {
    pub tokens: f64,
    pub last_refill_secs: u64,
}

/// Pluggable state backend for greylisting and rate limiting.
#[async_trait]
pub trait GuardStore: Send + Sync {
    /// Return the first-seen Unix timestamp for a greylist triplet, or insert now if absent.
    async fn get_or_insert_greylist(
        &self,
        key: &str,
        now_secs: u64,
        ttl_secs: u64,
    ) -> Result<u64, MxShieldError>;

    /// Atomically consume one token from a token bucket, returning true if allowed.
    async fn consume_rate_token(
        &self,
        key: &str,
        now_secs: u64,
        capacity: f64,
        refill_per_sec: f64,
    ) -> Result<bool, MxShieldError>;
}

/// Thread-safe in-memory `GuardStore` for standalone deployments and testing.
#[derive(Debug, Default)]
pub struct InMemoryGuardStore {
    greylist: RwLock<HashMap<String, (u64, u64)>>,
    buckets: RwLock<HashMap<String, BucketState>>,
}

#[async_trait]
impl GuardStore for InMemoryGuardStore {
    async fn get_or_insert_greylist(
        &self,
        key: &str,
        now_secs: u64,
        ttl_secs: u64,
    ) -> Result<u64, MxShieldError> {
        let mut guard = self
            .greylist
            .write()
            .map_err(|_| MxShieldError::Store("greylist lock poisoned".into()))?;
        if let Some(&(first_seen, expires_at)) = guard.get(key) {
            if now_secs <= expires_at {
                return Ok(first_seen);
            }
        }
        guard.insert(
            key.to_string(),
            (now_secs, now_secs.saturating_add(ttl_secs)),
        );
        Ok(now_secs)
    }

    async fn consume_rate_token(
        &self,
        key: &str,
        now_secs: u64,
        capacity: f64,
        refill_per_sec: f64,
    ) -> Result<bool, MxShieldError> {
        let mut guard = self
            .buckets
            .write()
            .map_err(|_| MxShieldError::Store("ratelimit lock poisoned".into()))?;
        let state = guard.entry(key.to_string()).or_insert(BucketState {
            tokens: capacity,
            last_refill_secs: now_secs,
        });

        let elapsed = now_secs.saturating_sub(state.last_refill_secs) as f64;
        if elapsed > 0.0 {
            state.tokens = (state.tokens + elapsed * refill_per_sec).min(capacity);
            state.last_refill_secs = now_secs;
        }

        if state.tokens >= 1.0 {
            state.tokens -= 1.0;
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

/// Valkey / Redis backed `GuardStore` for multi-node mail clusters.
#[derive(Debug, Clone)]
pub struct RedisGuardStore {
    client: redis::Client,
    key_prefix: String,
}

impl RedisGuardStore {
    /// Connect to a Valkey or Redis URL.
    pub fn new(redis_url: &str, key_prefix: impl Into<String>) -> Result<Self, MxShieldError> {
        let client = redis::Client::open(redis_url)
            .map_err(|err| MxShieldError::Store(format!("redis guard init failed: {err}")))?;
        Ok(Self {
            client,
            key_prefix: key_prefix.into(),
        })
    }
}

#[async_trait]
impl GuardStore for RedisGuardStore {
    async fn get_or_insert_greylist(
        &self,
        key: &str,
        now_secs: u64,
        ttl_secs: u64,
    ) -> Result<u64, MxShieldError> {
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|err| MxShieldError::Store(err.to_string()))?;
        let full_key = format!("{}:gl:{key}", self.key_prefix);
        let existing: Option<u64> = conn
            .get(&full_key)
            .await
            .map_err(|err| MxShieldError::Store(err.to_string()))?;
        if let Some(ts) = existing {
            return Ok(ts);
        }
        let _: () = conn
            .set_ex(&full_key, now_secs, ttl_secs)
            .await
            .map_err(|err| MxShieldError::Store(err.to_string()))?;
        Ok(now_secs)
    }

    async fn consume_rate_token(
        &self,
        key: &str,
        now_secs: u64,
        capacity: f64,
        refill_per_sec: f64,
    ) -> Result<bool, MxShieldError> {
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|err| MxShieldError::Store(err.to_string()))?;
        let full_key = format!("{}:rl:{key}", self.key_prefix);
        let tokens: Option<f64> = conn
            .hget(&full_key, "tokens")
            .await
            .map_err(|err| MxShieldError::Store(err.to_string()))?;
        let last: Option<u64> = conn
            .hget(&full_key, "last")
            .await
            .map_err(|err| MxShieldError::Store(err.to_string()))?;

        let mut cur_tokens = tokens.unwrap_or(capacity);
        let last_ts = last.unwrap_or(now_secs);
        let elapsed = now_secs.saturating_sub(last_ts) as f64;
        if elapsed > 0.0 {
            cur_tokens = (cur_tokens + elapsed * refill_per_sec).min(capacity);
        }

        let allowed = if cur_tokens >= 1.0 {
            cur_tokens -= 1.0;
            true
        } else {
            false
        };

        let mut pipe = redis::pipe();
        pipe.hset(&full_key, "tokens", cur_tokens)
            .hset(&full_key, "last", now_secs)
            .expire(&full_key, 3600);
        pipe.query_async::<()>(&mut conn)
            .await
            .map_err(|err| MxShieldError::Store(err.to_string()))?;

        Ok(allowed)
    }
}

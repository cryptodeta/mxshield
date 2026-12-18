use std::collections::{HashMap, VecDeque};
use std::sync::RwLock;
use std::time::Duration;

use async_trait::async_trait;
use mxshield_core::MxShieldError;
use redis::AsyncCommands;

const REDIS_TIMEOUT: Duration = Duration::from_secs(3);

/// Pluggable backend for greylisting, auto-whitelisting, sliding-window rate limiting,
/// and outbound reply-chain whitelisting.
#[async_trait]
pub trait GuardStore: Send + Sync {
    /// Record or inspect a greylist triplet key and return its first_seen unix timestamp.
    async fn touch_greylist(
        &self,
        key: &str,
        now_secs: u64,
        ttl_secs: u64,
    ) -> Result<u64, MxShieldError>;

    /// Increment the successful pass count for an (ip_prefix, sender_domain) auto-whitelist key.
    async fn increment_greylist_passes(
        &self,
        awl_key: &str,
        ttl_secs: u64,
    ) -> Result<u64, MxShieldError>;

    /// Get the current successful pass count for an auto-whitelist key.
    async fn get_greylist_passes(&self, awl_key: &str) -> Result<u64, MxShieldError>;

    /// Sliding-window rate limit check: returns true if allowed, false if rate-limited.
    async fn check_sliding_window(
        &self,
        key: &str,
        now_secs: u64,
        window_secs: u64,
        max_requests: u64,
    ) -> Result<bool, MxShieldError>;

    /// Record an outbound Message-ID so future replies to it are automatically whitelisted.
    async fn record_outbound_message_id(
        &self,
        message_id: &str,
        now_secs: u64,
        ttl_secs: u64,
    ) -> Result<(), MxShieldError>;

    /// Check whether a referenced Message-ID is a known outbound Message-ID.
    async fn is_known_outbound_message_id(
        &self,
        message_id: &str,
        now_secs: u64,
    ) -> Result<bool, MxShieldError>;
}

/// Thread-safe in-memory GuardStore for standalone deployments and testing.
#[derive(Debug, Default)]
pub struct InMemoryGuardStore {
    greylist: RwLock<HashMap<String, (u64, u64)>>,
    awl: RwLock<HashMap<String, u64>>,
    windows: RwLock<HashMap<String, VecDeque<u64>>>,
    outbound_ids: RwLock<HashMap<String, u64>>,
}

#[async_trait]
impl GuardStore for InMemoryGuardStore {
    async fn touch_greylist(
        &self,
        key: &str,
        now_secs: u64,
        ttl_secs: u64,
    ) -> Result<u64, MxShieldError> {
        let mut guard = self
            .greylist
            .write()
            .map_err(|_| MxShieldError::Store("in-memory greylist lock poisoned".into()))?;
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

    async fn increment_greylist_passes(
        &self,
        awl_key: &str,
        _ttl_secs: u64,
    ) -> Result<u64, MxShieldError> {
        let mut guard = self
            .awl
            .write()
            .map_err(|_| MxShieldError::Store("in-memory awl lock poisoned".into()))?;
        let count = guard.entry(awl_key.to_string()).or_insert(0);
        *count += 1;
        Ok(*count)
    }

    async fn get_greylist_passes(&self, awl_key: &str) -> Result<u64, MxShieldError> {
        let guard = self
            .awl
            .read()
            .map_err(|_| MxShieldError::Store("in-memory awl lock poisoned".into()))?;
        Ok(guard.get(awl_key).copied().unwrap_or(0))
    }

    async fn check_sliding_window(
        &self,
        key: &str,
        now_secs: u64,
        window_secs: u64,
        max_requests: u64,
    ) -> Result<bool, MxShieldError> {
        let mut guard = self
            .windows
            .write()
            .map_err(|_| MxShieldError::Store("in-memory rate-limit lock poisoned".into()))?;
        let queue = guard.entry(key.to_string()).or_default();
        let cutoff = now_secs.saturating_sub(window_secs);
        while let Some(&ts) = queue.front() {
            if ts < cutoff {
                queue.pop_front();
            } else {
                break;
            }
        }
        if (queue.len() as u64) < max_requests {
            queue.push_back(now_secs);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    async fn record_outbound_message_id(
        &self,
        message_id: &str,
        now_secs: u64,
        ttl_secs: u64,
    ) -> Result<(), MxShieldError> {
        let mut guard = self
            .outbound_ids
            .write()
            .map_err(|_| MxShieldError::Store("in-memory reply-whitelist lock poisoned".into()))?;
        guard.insert(message_id.to_string(), now_secs.saturating_add(ttl_secs));
        Ok(())
    }

    async fn is_known_outbound_message_id(
        &self,
        message_id: &str,
        now_secs: u64,
    ) -> Result<bool, MxShieldError> {
        let guard = self
            .outbound_ids
            .read()
            .map_err(|_| MxShieldError::Store("in-memory reply-whitelist lock poisoned".into()))?;
        Ok(guard.get(message_id).is_some_and(|&exp| now_secs <= exp))
    }
}

/// Valkey / Redis backed GuardStore using sorted sets for sliding-window rate limiting
/// and TTL-expiring keys for greylisting, auto-whitelisting, and reply-chain tracking.
#[derive(Debug, Clone)]
pub struct RedisGuardStore {
    client: redis::Client,
    key_prefix: String,
}

impl RedisGuardStore {
    /// Connect to a Valkey or Redis URL (e.g. redis://127.0.0.1:6379/0).
    pub fn new(redis_url: &str, key_prefix: impl Into<String>) -> Result<Self, MxShieldError> {
        let client = redis::Client::open(redis_url).map_err(|err| {
            MxShieldError::Store(format!("redis guard client init failed: {err}"))
        })?;
        Ok(Self {
            client,
            key_prefix: key_prefix.into(),
        })
    }

    async fn conn(&self) -> Result<redis::aio::MultiplexedConnection, MxShieldError> {
        tokio::time::timeout(
            REDIS_TIMEOUT,
            self.client.get_multiplexed_async_connection(),
        )
        .await
        .map_err(|_| MxShieldError::Store("redis guard connect timed out".into()))?
        .map_err(|err| MxShieldError::Store(format!("redis guard connect failed: {err}")))
    }
}

#[async_trait]
impl GuardStore for RedisGuardStore {
    async fn touch_greylist(
        &self,
        key: &str,
        now_secs: u64,
        ttl_secs: u64,
    ) -> Result<u64, MxShieldError> {
        let mut conn = self.conn().await?;
        let rkey = format!("{}:gl:{key}", self.key_prefix);
        let existing: Option<u64> = tokio::time::timeout(REDIS_TIMEOUT, conn.get(&rkey))
            .await
            .map_err(|_| MxShieldError::Store("redis greylist get timed out".into()))?
            .map_err(|err| MxShieldError::Store(format!("redis greylist get failed: {err}")))?;
        if let Some(first_seen) = existing {
            return Ok(first_seen);
        }
        let _: () = tokio::time::timeout(REDIS_TIMEOUT, conn.set_ex(&rkey, now_secs, ttl_secs))
            .await
            .map_err(|_| MxShieldError::Store("redis greylist set_ex timed out".into()))?
            .map_err(|err| MxShieldError::Store(format!("redis greylist set_ex failed: {err}")))?;
        Ok(now_secs)
    }

    async fn increment_greylist_passes(
        &self,
        awl_key: &str,
        ttl_secs: u64,
    ) -> Result<u64, MxShieldError> {
        let mut conn = self.conn().await?;
        let rkey = format!("{}:awl:{awl_key}", self.key_prefix);
        let val: u64 = tokio::time::timeout(REDIS_TIMEOUT, conn.incr(&rkey, 1_i64))
            .await
            .map_err(|_| MxShieldError::Store("redis awl incr timed out".into()))?
            .map_err(|err| MxShieldError::Store(format!("redis awl incr failed: {err}")))?;
        let _: () = tokio::time::timeout(
            REDIS_TIMEOUT,
            conn.expire(&rkey, i64::try_from(ttl_secs).unwrap_or(i64::MAX)),
        )
        .await
        .map_err(|_| MxShieldError::Store("redis awl expire timed out".into()))?
        .map_err(|err| MxShieldError::Store(format!("redis awl expire failed: {err}")))?;
        Ok(val)
    }

    async fn get_greylist_passes(&self, awl_key: &str) -> Result<u64, MxShieldError> {
        let mut conn = self.conn().await?;
        let rkey = format!("{}:awl:{awl_key}", self.key_prefix);
        let val: Option<u64> = tokio::time::timeout(REDIS_TIMEOUT, conn.get(&rkey))
            .await
            .map_err(|_| MxShieldError::Store("redis awl get timed out".into()))?
            .map_err(|err| MxShieldError::Store(format!("redis awl get failed: {err}")))?;
        Ok(val.unwrap_or(0))
    }

    async fn check_sliding_window(
        &self,
        key: &str,
        now_secs: u64,
        window_secs: u64,
        max_requests: u64,
    ) -> Result<bool, MxShieldError> {
        let mut conn = self.conn().await?;
        let rkey = format!("{}:rl:{key}", self.key_prefix);
        let cutoff = now_secs.saturating_sub(window_secs) as f64;
        let _: () = tokio::time::timeout(REDIS_TIMEOUT, conn.zrembyscore(&rkey, "-inf", cutoff))
            .await
            .map_err(|_| MxShieldError::Store("redis rl zrembyscore timed out".into()))?
            .map_err(|err| MxShieldError::Store(format!("redis rl zrembyscore failed: {err}")))?;

        let count: u64 = tokio::time::timeout(REDIS_TIMEOUT, conn.zcard(&rkey))
            .await
            .map_err(|_| MxShieldError::Store("redis rl zcard timed out".into()))?
            .map_err(|err| MxShieldError::Store(format!("redis rl zcard failed: {err}")))?;

        if count < max_requests {
            let member = format!("{now_secs}:{}", count + 1);
            let _: () =
                tokio::time::timeout(REDIS_TIMEOUT, conn.zadd(&rkey, member, now_secs as f64))
                    .await
                    .map_err(|_| MxShieldError::Store("redis rl zadd timed out".into()))?
                    .map_err(|err| MxShieldError::Store(format!("redis rl zadd failed: {err}")))?;
            let _: () = tokio::time::timeout(
                REDIS_TIMEOUT,
                conn.expire(&rkey, i64::try_from(window_secs).unwrap_or(i64::MAX)),
            )
            .await
            .map_err(|_| MxShieldError::Store("redis rl expire timed out".into()))?
            .map_err(|err| MxShieldError::Store(format!("redis rl expire failed: {err}")))?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    async fn record_outbound_message_id(
        &self,
        message_id: &str,
        _now_secs: u64,
        ttl_secs: u64,
    ) -> Result<(), MxShieldError> {
        let mut conn = self.conn().await?;
        let rkey = format!("{}:reply:{message_id}", self.key_prefix);
        let _: () = tokio::time::timeout(REDIS_TIMEOUT, conn.set_ex(&rkey, 1_u8, ttl_secs))
            .await
            .map_err(|_| MxShieldError::Store("redis reply set_ex timed out".into()))?
            .map_err(|err| MxShieldError::Store(format!("redis reply set_ex failed: {err}")))?;
        Ok(())
    }

    async fn is_known_outbound_message_id(
        &self,
        message_id: &str,
        _now_secs: u64,
    ) -> Result<bool, MxShieldError> {
        let mut conn = self.conn().await?;
        let rkey = format!("{}:reply:{message_id}", self.key_prefix);
        let exists: bool = tokio::time::timeout(REDIS_TIMEOUT, conn.exists(&rkey))
            .await
            .map_err(|_| MxShieldError::Store("redis reply exists timed out".into()))?
            .map_err(|err| MxShieldError::Store(format!("redis reply exists failed: {err}")))?;
        Ok(exists)
    }
}

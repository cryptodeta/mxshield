use std::collections::HashMap;
use std::sync::RwLock;

use async_trait::async_trait;
use mxshield_core::MxShieldError;
use redis::AsyncCommands;

/// Aggregate document counts stored in a Bayesian backend.
#[derive(Debug, Clone, Copy, Default)]
pub struct BayesTotals {
    pub spam_docs: u64,
    pub ham_docs: u64,
}

/// Per-token spam and ham occurrence counts.
#[derive(Debug, Clone, Copy, Default)]
pub struct TokenCounts {
    pub spam: u64,
    pub ham: u64,
}

/// Pluggable persistence backend for Bayesian token frequencies.
#[async_trait]
pub trait BayesStore: Send + Sync {
    /// Record a learned spam or ham document and increment its token counts.
    async fn learn(&self, is_spam: bool, tokens: &[String]) -> Result<BayesTotals, MxShieldError>;

    /// Fetch spam/ham counts for a batch of tokens.
    async fn get_token_counts(
        &self,
        tokens: &[String],
    ) -> Result<HashMap<String, TokenCounts>, MxShieldError>;

    /// Fetch total learned spam and ham document counts.
    async fn get_totals(&self) -> Result<BayesTotals, MxShieldError>;
}

/// Thread-safe in-memory `BayesStore` for standalone deployments and testing.
#[derive(Debug, Default)]
pub struct InMemoryBayesStore {
    inner: RwLock<InMemoryState>,
}

#[derive(Debug, Default)]
struct InMemoryState {
    totals: BayesTotals,
    tokens: HashMap<String, TokenCounts>,
}

#[async_trait]
impl BayesStore for InMemoryBayesStore {
    async fn learn(&self, is_spam: bool, tokens: &[String]) -> Result<BayesTotals, MxShieldError> {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| MxShieldError::Store("in-memory bayes lock poisoned".into()))?;
        if is_spam {
            guard.totals.spam_docs += 1;
        } else {
            guard.totals.ham_docs += 1;
        }
        for tok in tokens {
            let entry = guard.tokens.entry(tok.clone()).or_default();
            if is_spam {
                entry.spam += 1;
            } else {
                entry.ham += 1;
            }
        }
        Ok(guard.totals)
    }

    async fn get_token_counts(
        &self,
        tokens: &[String],
    ) -> Result<HashMap<String, TokenCounts>, MxShieldError> {
        let guard = self
            .inner
            .read()
            .map_err(|_| MxShieldError::Store("in-memory bayes lock poisoned".into()))?;
        let mut out = HashMap::with_capacity(tokens.len());
        for tok in tokens {
            if let Some(&counts) = guard.tokens.get(tok) {
                out.insert(tok.clone(), counts);
            }
        }
        Ok(out)
    }

    async fn get_totals(&self) -> Result<BayesTotals, MxShieldError> {
        let guard = self
            .inner
            .read()
            .map_err(|_| MxShieldError::Store("in-memory bayes lock poisoned".into()))?;
        Ok(guard.totals)
    }
}

/// Valkey / Redis backed `BayesStore` using hash maps for horizontal scalability.
#[derive(Debug, Clone)]
pub struct RedisBayesStore {
    client: redis::Client,
    key_prefix: String,
}

impl RedisBayesStore {
    /// Connect to a Valkey or Redis URL (e.g. <redis://127.0.0.1:6379/0>).
    pub fn new(redis_url: &str, key_prefix: impl Into<String>) -> Result<Self, MxShieldError> {
        let client = redis::Client::open(redis_url)
            .map_err(|err| MxShieldError::Store(format!("redis client init failed: {err}")))?;
        Ok(Self {
            client,
            key_prefix: key_prefix.into(),
        })
    }

    fn meta_key(&self) -> String {
        format!("{}:meta", self.key_prefix)
    }

    fn spam_key(&self) -> String {
        format!("{}:spam", self.key_prefix)
    }

    fn ham_key(&self) -> String {
        format!("{}:ham", self.key_prefix)
    }
}

#[async_trait]
impl BayesStore for RedisBayesStore {
    async fn learn(&self, is_spam: bool, tokens: &[String]) -> Result<BayesTotals, MxShieldError> {
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|err| MxShieldError::Store(err.to_string()))?;

        let meta_field = if is_spam { "spam_docs" } else { "ham_docs" };
        let token_hash = if is_spam {
            self.spam_key()
        } else {
            self.ham_key()
        };

        let mut pipe = redis::pipe();
        pipe.hincr(self.meta_key(), meta_field, 1u64);
        for tok in tokens {
            pipe.hincr(&token_hash, tok, 1u64);
        }
        pipe.query_async::<()>(&mut conn)
            .await
            .map_err(|err| MxShieldError::Store(err.to_string()))?;

        self.get_totals().await
    }

    async fn get_token_counts(
        &self,
        tokens: &[String],
    ) -> Result<HashMap<String, TokenCounts>, MxShieldError> {
        if tokens.is_empty() {
            return Ok(HashMap::new());
        }
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|err| MxShieldError::Store(err.to_string()))?;

        let spam_vals: Vec<Option<u64>> = conn
            .hget(self.spam_key(), tokens)
            .await
            .map_err(|err| MxShieldError::Store(err.to_string()))?;
        let ham_vals: Vec<Option<u64>> = conn
            .hget(self.ham_key(), tokens)
            .await
            .map_err(|err| MxShieldError::Store(err.to_string()))?;

        let mut out = HashMap::with_capacity(tokens.len());
        for (i, tok) in tokens.iter().enumerate() {
            let spam = spam_vals.get(i).copied().flatten().unwrap_or(0);
            let ham = ham_vals.get(i).copied().flatten().unwrap_or(0);
            if spam > 0 || ham > 0 {
                out.insert(tok.clone(), TokenCounts { spam, ham });
            }
        }
        Ok(out)
    }

    async fn get_totals(&self) -> Result<BayesTotals, MxShieldError> {
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|err| MxShieldError::Store(err.to_string()))?;
        let spam_docs: Option<u64> = conn
            .hget(self.meta_key(), "spam_docs")
            .await
            .map_err(|err| MxShieldError::Store(err.to_string()))?;
        let ham_docs: Option<u64> = conn
            .hget(self.meta_key(), "ham_docs")
            .await
            .map_err(|err| MxShieldError::Store(err.to_string()))?;
        Ok(BayesTotals {
            spam_docs: spam_docs.unwrap_or(0),
            ham_docs: ham_docs.unwrap_or(0),
        })
    }
}

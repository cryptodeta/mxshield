use std::collections::HashMap;
use std::sync::RwLock;
use std::time::Duration;

use async_trait::async_trait;
use mxshield_core::MxShieldError;
use redis::AsyncCommands;

/// Global Bayes namespace key.
pub const GLOBAL_SCOPE: &str = "global";

const REDIS_TIMEOUT: Duration = Duration::from_secs(3);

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

/// Pluggable persistence backend for Bayesian token frequencies (supports global & per-user scopes).
#[async_trait]
pub trait BayesStore: Send + Sync {
    /// Record a learned spam or ham document and increment its token counts in the given scope.
    async fn learn(
        &self,
        scope: &str,
        is_spam: bool,
        tokens: &[String],
    ) -> Result<BayesTotals, MxShieldError>;

    /// Fetch spam/ham counts for a batch of tokens in the given scope.
    async fn get_token_counts(
        &self,
        scope: &str,
        tokens: &[String],
    ) -> Result<HashMap<String, TokenCounts>, MxShieldError>;

    /// Fetch total learned spam and ham document counts in the given scope.
    async fn get_totals(&self, scope: &str) -> Result<BayesTotals, MxShieldError>;
}

/// Thread-safe in-memory BayesStore for standalone deployments and testing.
#[derive(Debug, Default)]
pub struct InMemoryBayesStore {
    scopes: RwLock<HashMap<String, InMemoryScope>>,
}

#[derive(Debug, Default)]
struct InMemoryScope {
    totals: BayesTotals,
    tokens: HashMap<String, TokenCounts>,
}

#[async_trait]
impl BayesStore for InMemoryBayesStore {
    async fn learn(
        &self,
        scope: &str,
        is_spam: bool,
        tokens: &[String],
    ) -> Result<BayesTotals, MxShieldError> {
        let mut guard = self
            .scopes
            .write()
            .map_err(|_| MxShieldError::Store("in-memory bayes lock poisoned".into()))?;
        let state = guard.entry(scope.to_string()).or_default();
        if is_spam {
            state.totals.spam_docs += 1;
        } else {
            state.totals.ham_docs += 1;
        }
        for tok in tokens {
            let entry = state.tokens.entry(tok.clone()).or_default();
            if is_spam {
                entry.spam += 1;
            } else {
                entry.ham += 1;
            }
        }
        Ok(state.totals)
    }

    async fn get_token_counts(
        &self,
        scope: &str,
        tokens: &[String],
    ) -> Result<HashMap<String, TokenCounts>, MxShieldError> {
        let guard = self
            .scopes
            .read()
            .map_err(|_| MxShieldError::Store("in-memory bayes lock poisoned".into()))?;
        let mut out = HashMap::with_capacity(tokens.len());
        if let Some(state) = guard.get(scope) {
            for tok in tokens {
                if let Some(&counts) = state.tokens.get(tok) {
                    out.insert(tok.clone(), counts);
                }
            }
        }
        Ok(out)
    }

    async fn get_totals(&self, scope: &str) -> Result<BayesTotals, MxShieldError> {
        let guard = self
            .scopes
            .read()
            .map_err(|_| MxShieldError::Store("in-memory bayes lock poisoned".into()))?;
        Ok(guard
            .get(scope)
            .map_or(BayesTotals::default(), |s| s.totals))
    }
}

/// Valkey / Redis backed BayesStore using hash maps for horizontal scalability.
#[derive(Debug, Clone)]
pub struct RedisBayesStore {
    client: redis::Client,
    key_prefix: String,
}

impl RedisBayesStore {
    /// Connect to a Valkey or Redis URL (e.g. redis://127.0.0.1:6379/0).
    pub fn new(redis_url: &str, key_prefix: impl Into<String>) -> Result<Self, MxShieldError> {
        let client = redis::Client::open(redis_url)
            .map_err(|err| MxShieldError::Store(format!("redis client init failed: {err}")))?;
        Ok(Self {
            client,
            key_prefix: key_prefix.into(),
        })
    }

    fn totals_key(&self, scope: &str) -> String {
        format!("{}:{scope}:totals", self.key_prefix)
    }

    fn spam_tokens_key(&self, scope: &str) -> String {
        format!("{}:{scope}:spam_tokens", self.key_prefix)
    }

    fn ham_tokens_key(&self, scope: &str) -> String {
        format!("{}:{scope}:ham_tokens", self.key_prefix)
    }

    async fn conn(&self) -> Result<redis::aio::MultiplexedConnection, MxShieldError> {
        tokio::time::timeout(
            REDIS_TIMEOUT,
            self.client.get_multiplexed_async_connection(),
        )
        .await
        .map_err(|_| MxShieldError::Store("redis connect timed out".into()))?
        .map_err(|err| MxShieldError::Store(format!("redis connect failed: {err}")))
    }
}

#[async_trait]
impl BayesStore for RedisBayesStore {
    async fn learn(
        &self,
        scope: &str,
        is_spam: bool,
        tokens: &[String],
    ) -> Result<BayesTotals, MxShieldError> {
        let mut conn = self.conn().await?;
        let totals_key = self.totals_key(scope);
        let token_key = if is_spam {
            self.spam_tokens_key(scope)
        } else {
            self.ham_tokens_key(scope)
        };
        let doc_field = if is_spam { "spam" } else { "ham" };

        let mut pipe = redis::pipe();
        pipe.hincr(&totals_key, doc_field, 1_i64);
        for tok in tokens {
            pipe.hincr(&token_key, tok, 1_i64);
        }
        tokio::time::timeout(REDIS_TIMEOUT, pipe.query_async::<()>(&mut conn))
            .await
            .map_err(|_| MxShieldError::Store("redis bayes learn timed out".into()))?
            .map_err(|err| MxShieldError::Store(format!("redis bayes learn failed: {err}")))?;

        self.get_totals(scope).await
    }

    async fn get_token_counts(
        &self,
        scope: &str,
        tokens: &[String],
    ) -> Result<HashMap<String, TokenCounts>, MxShieldError> {
        if tokens.is_empty() {
            return Ok(HashMap::new());
        }
        let mut conn = self.conn().await?;
        let spam_vals: Vec<Option<u64>> = tokio::time::timeout(
            REDIS_TIMEOUT,
            conn.hget(self.spam_tokens_key(scope), tokens),
        )
        .await
        .map_err(|_| MxShieldError::Store("redis bayes spam hget timed out".into()))?
        .map_err(|err| MxShieldError::Store(format!("redis bayes spam hget failed: {err}")))?;

        let ham_vals: Vec<Option<u64>> =
            tokio::time::timeout(REDIS_TIMEOUT, conn.hget(self.ham_tokens_key(scope), tokens))
                .await
                .map_err(|_| MxShieldError::Store("redis bayes ham hget timed out".into()))?
                .map_err(|err| {
                    MxShieldError::Store(format!("redis bayes ham hget failed: {err}"))
                })?;

        let mut out = HashMap::with_capacity(tokens.len());
        for (idx, tok) in tokens.iter().enumerate() {
            let spam = spam_vals.get(idx).copied().flatten().unwrap_or(0);
            let ham = ham_vals.get(idx).copied().flatten().unwrap_or(0);
            if spam > 0 || ham > 0 {
                out.insert(tok.clone(), TokenCounts { spam, ham });
            }
        }
        Ok(out)
    }

    async fn get_totals(&self, scope: &str) -> Result<BayesTotals, MxShieldError> {
        let mut conn = self.conn().await?;
        let (spam_docs, ham_docs): (Option<u64>, Option<u64>) = tokio::time::timeout(
            REDIS_TIMEOUT,
            conn.hget(self.totals_key(scope), &["spam", "ham"]),
        )
        .await
        .map_err(|_| MxShieldError::Store("redis bayes totals timed out".into()))?
        .map_err(|err| MxShieldError::Store(format!("redis bayes totals failed: {err}")))?;

        Ok(BayesTotals {
            spam_docs: spam_docs.unwrap_or(0),
            ham_docs: ham_docs.unwrap_or(0),
        })
    }
}

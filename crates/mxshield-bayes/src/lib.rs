//! Statistical Bayesian spam/ham classifier with pluggable in-memory and Valkey/Redis storage.

pub mod store;

use std::collections::HashSet;
use std::sync::Arc;

use async_trait::async_trait;
use mxshield_core::config::BayesConfig;
use mxshield_core::{MxShieldError, ParsedMessage, Rule, ScanContext, SymbolHit};
use serde::{Deserialize, Serialize};

pub use store::{BayesStore, BayesTotals, InMemoryBayesStore, RedisBayesStore, TokenCounts};

/// Classification result returned by `BayesClassifier::classify`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BayesVerdict {
    /// Spam probability in [0.0, 1.0].
    pub probability: f64,
    /// Whether the classifier has met the minimum learning threshold.
    pub confident: bool,
    /// Number of tokens considered during classification.
    pub tokens_evaluated: usize,
}

/// Extract normalized, deduplicated feature tokens from an email message.
pub fn tokenize_message(msg: &ParsedMessage) -> Vec<String> {
    let mut set = HashSet::new();

    if let Some(domain) = msg.from_domain() {
        set.insert(format!("from:{domain}"));
    }

    if let Some(subject) = msg.subject.as_deref() {
        for word in split_words(subject) {
            set.insert(format!("subj:{word}"));
        }
    }

    let body = msg.combined_text();
    for word in split_words(&body) {
        set.insert(word);
    }

    let mut tokens: Vec<String> = set.into_iter().collect();
    tokens.sort();
    tokens.truncate(512);
    tokens
}

fn split_words(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_alphanumeric() && c != '\'' && c != '-')
        .filter_map(|raw| {
            let clean = raw.trim_matches(['\'', '-']).to_ascii_lowercase();
            if clean.len() >= 3 && clean.len() <= 32 {
                Some(clean)
            } else {
                None
            }
        })
        .collect()
}

/// Statistical Bayesian spam/ham classifier using Robinson-smoothed log-odds.
pub struct BayesClassifier {
    store: Arc<dyn BayesStore>,
    min_learns: u64,
}

impl std::fmt::Debug for BayesClassifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BayesClassifier")
            .field("min_learns", &self.min_learns)
            .finish_non_exhaustive()
    }
}

impl BayesClassifier {
    /// Create a new classifier backed by the given `BayesStore`.
    pub fn new(store: Arc<dyn BayesStore>, min_learns: u64) -> Self {
        Self { store, min_learns }
    }

    /// Learn a message as spam and return the number of extracted tokens.
    pub async fn learn_spam(&self, msg: &ParsedMessage) -> Result<usize, MxShieldError> {
        let tokens = tokenize_message(msg);
        self.store.learn(true, &tokens).await?;
        Ok(tokens.len())
    }

    /// Learn a message as ham (legitimate mail) and return the number of extracted tokens.
    pub async fn learn_ham(&self, msg: &ParsedMessage) -> Result<usize, MxShieldError> {
        let tokens = tokenize_message(msg);
        self.store.learn(false, &tokens).await?;
        Ok(tokens.len())
    }

    /// Classify a message, returning its estimated spam probability in [0.0, 1.0].
    pub async fn classify(&self, msg: &ParsedMessage) -> Result<BayesVerdict, MxShieldError> {
        let totals = self.store.get_totals().await?;
        if totals.spam_docs < self.min_learns || totals.ham_docs < self.min_learns {
            return Ok(BayesVerdict {
                probability: 0.5,
                confident: false,
                tokens_evaluated: 0,
            });
        }

        let tokens = tokenize_message(msg);
        let counts = self.store.get_token_counts(&tokens).await?;

        let spam_total = totals.spam_docs as f64;
        let ham_total = totals.ham_docs as f64;

        // Score tokens by distance from neutral 0.5 and take the top 24 most informative
        let mut scored: Vec<f64> = counts
            .values()
            .filter_map(|tc| {
                let n = (tc.spam + tc.ham) as f64;
                if n == 0.0 {
                    return None;
                }
                let p_spam = (tc.spam as f64 / spam_total).min(1.0);
                let p_ham = (tc.ham as f64 / ham_total).min(1.0);
                let raw_p = p_spam / (p_spam + p_ham);
                // Robinson smoothing with strength s = 1.0, assumed prior x = 0.5
                let smoothed = (0.5 + n * raw_p) / (1.0 + n);
                Some(smoothed.clamp(0.01, 0.99))
            })
            .collect();

        if scored.is_empty() {
            return Ok(BayesVerdict {
                probability: 0.5,
                confident: true,
                tokens_evaluated: 0,
            });
        }

        scored.sort_by(|a, b| {
            (b - 0.5)
                .abs()
                .partial_cmp(&(a - 0.5).abs())
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        scored.truncate(24);

        let log_odds: f64 = scored.iter().map(|&p| (p / (1.0 - p)).ln()).sum();
        let probability = 1.0 / (1.0 + (-log_odds).exp());

        Ok(BayesVerdict {
            probability,
            confident: true,
            tokens_evaluated: scored.len(),
        })
    }
}

/// Rule integrating `BayesClassifier` into the mxshield `ScoringEngine`.
#[derive(Debug)]
pub struct BayesRule {
    config: BayesConfig,
    classifier: Arc<BayesClassifier>,
}

impl BayesRule {
    /// Create a new Bayesian scoring rule.
    pub fn new(config: BayesConfig, classifier: Arc<BayesClassifier>) -> Self {
        Self { config, classifier }
    }
}

#[async_trait]
impl Rule for BayesRule {
    fn name(&self) -> &'static str {
        "bayes"
    }

    async fn evaluate(&self, ctx: &ScanContext) -> Result<Vec<SymbolHit>, MxShieldError> {
        if !self.config.enabled {
            return Ok(Vec::new());
        }

        let verdict = self.classifier.classify(&ctx.message).await?;
        if !verdict.confident {
            return Ok(Vec::new());
        }

        let mut hits = Vec::new();
        if verdict.probability >= 0.80 {
            let scale = (verdict.probability - 0.5) * 2.0;
            let score = ((self.config.spam_weight * scale) * 100.0).round() / 100.0;
            hits.push(
                SymbolHit::new("BAYES_SPAM", score, "Bayesian classifier indicates spam")
                    .with_option(format!("{:.1}%", verdict.probability * 100.0)),
            );
        } else if verdict.probability <= 0.20 {
            let scale = (0.5 - verdict.probability) * 2.0;
            let score = ((self.config.ham_weight * scale) * 100.0).round() / 100.0;
            hits.push(
                SymbolHit::new("BAYES_HAM", score, "Bayesian classifier indicates ham")
                    .with_option(format!("{:.1}%", (1.0 - verdict.probability) * 100.0)),
            );
        }

        Ok(hits)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn learns_and_classifies_spam_vs_ham() {
        let store = Arc::new(InMemoryBayesStore::default());
        let classifier = BayesClassifier::new(store, 2);

        let spam1 = ParsedMessage::parse(
            b"From: promo@lottery.biz\r\nSubject: Win free crypto jackpot now\r\n\r\nClaim your free crypto jackpot bonus prize today!",
        )
        .expect("parse");
        let spam2 = ParsedMessage::parse(
            b"From: deals@lottery.biz\r\nSubject: Free bonus lottery prize\r\n\r\nUrgent claim free jackpot crypto reward now!",
        )
        .expect("parse");

        let ham1 = ParsedMessage::parse(
            b"From: alice@engineering.org\r\nSubject: Rust workspace release checklist\r\n\r\nPlease review the pull request and cargo clippy lints.",
        )
        .expect("parse");
        let ham2 = ParsedMessage::parse(
            b"From: bob@engineering.org\r\nSubject: Architecture review meeting notes\r\n\r\nAttached are the meeting notes from our sprint planning review.",
        )
        .expect("parse");

        classifier.learn_spam(&spam1).await.expect("learn spam 1");
        classifier.learn_spam(&spam2).await.expect("learn spam 2");
        classifier.learn_ham(&ham1).await.expect("learn ham 1");
        classifier.learn_ham(&ham2).await.expect("learn ham 2");

        let test_spam = ParsedMessage::parse(
            b"From: win@lottery.biz\r\nSubject: Claim your free crypto prize\r\n\r\nJackpot bonus reward waiting!",
        )
        .expect("parse");
        let test_ham = ParsedMessage::parse(
            b"From: dev@engineering.org\r\nSubject: Pull request review notes\r\n\r\nLet us check the cargo workspace lints in sprint planning.",
        )
        .expect("parse");

        let spam_v = classifier
            .classify(&test_spam)
            .await
            .expect("classify spam");
        let ham_v = classifier.classify(&test_ham).await.expect("classify ham");

        assert!(spam_v.confident);
        assert!(
            spam_v.probability > 0.85,
            "expected high spam prob, got {}",
            spam_v.probability
        );
        assert!(ham_v.confident);
        assert!(
            ham_v.probability < 0.20,
            "expected low spam prob, got {}",
            ham_v.probability
        );
    }
}

//! Live Valkey / Redis integration test for RedisBayesStore learn, classify, and TTL/LRU expiry.
//!
//! Run in CI or locally with:
//! VALKEY_URL=redis://127.0.0.1:6379/0 cargo test -p mxshield-bayes -- --ignored

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use mxshield::bayes::{BayesClassifier, BayesStore, RedisBayesStore};
use mxshield::core::config::BayesConfig;
use mxshield::core::ParsedMessage;

#[tokio::test]
#[ignore = "requires live Valkey/Redis via VALKEY_URL or REDIS_URL"]
async fn live_valkey_bayes_learn_classify_and_expiry() {
    let url = std::env::var("VALKEY_URL")
        .or_else(|_| std::env::var("REDIS_URL"))
        .unwrap_or_else(|_| "redis://127.0.0.1:6379/0".into());

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let prefix = format!("mxshield:test:bayes:{nonce}");

    let store = Arc::new(RedisBayesStore::new(&url, &prefix).expect("redis client"));
    let cfg = BayesConfig {
        enabled: true,
        min_learns: 2,
        spam_weight: 5.0,
        ham_weight: -2.0,
        token_ttl_secs: 60,
        max_tokens_per_scope: 1000,
        ..BayesConfig::default()
    };
    let classifier = BayesClassifier::new(cfg, Arc::clone(&store) as Arc<dyn BayesStore>);

    let spam_samples = [
        "From: a@bad.xyz\r\nSubject: Free Crypto Jackpot\r\n\r\nClaim free bitcoin jackpot casino bonus now!",
        "From: b@bad.xyz\r\nSubject: Casino Prize Winner\r\n\r\nUrgent free bitcoin jackpot bonus claim immediately!",
    ];
    let ham_samples = [
        "From: dev@corp.org\r\nSubject: Architecture Review\r\n\r\nQuarterly rust database migration notes and sprint plan.",
        "From: ops@corp.org\r\nSubject: Deployment Checklist\r\n\r\nPostgres backup verification and kubernetes rollout notes.",
    ];

    for raw in spam_samples {
        let msg = ParsedMessage::parse(raw.as_bytes()).expect("parse spam");
        classifier.learn_spam(&msg, None).await.expect("learn spam");
    }
    for raw in ham_samples {
        let msg = ParsedMessage::parse(raw.as_bytes()).expect("parse ham");
        classifier.learn_ham(&msg, None).await.expect("learn ham");
    }

    let totals = store.get_totals("global").await.expect("totals");
    assert_eq!(totals.spam_docs, 2);
    assert_eq!(totals.ham_docs, 2);

    let test_spam = ParsedMessage::parse(
        b"From: c@bad.xyz\r\nSubject: Jackpot\r\n\r\nClaim your free bitcoin jackpot bonus now!",
    )
    .expect("parse");
    let spam_verdict = classifier
        .classify(&test_spam, None)
        .await
        .expect("classify spam");
    assert!(
        spam_verdict.sufficient_data,
        "expected sufficient bayes data"
    );
    assert!(
        spam_verdict.probability > 0.75,
        "expected spam probability > 0.75, got {}",
        spam_verdict.probability
    );

    let test_ham = ParsedMessage::parse(
        b"From: eng@corp.org\r\nSubject: Sprint\r\n\r\nQuarterly rust database migration checklist and backup notes.",
    )
    .expect("parse");
    let ham_verdict = classifier
        .classify(&test_ham, None)
        .await
        .expect("classify ham");
    assert!(
        ham_verdict.sufficient_data,
        "expected sufficient bayes data"
    );
    assert!(
        ham_verdict.probability < 0.25,
        "expected ham probability < 0.25, got {}",
        ham_verdict.probability
    );

    let future_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
        + 3600;
    let expired = store
        .expire_tokens("global", future_ts, 60, 1000)
        .await
        .expect("expire tokens");
    assert!(expired > 0, "expected expired tokens > 0, got {expired}");
}

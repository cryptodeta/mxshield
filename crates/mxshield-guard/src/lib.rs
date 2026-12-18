//! Greylisting, token-bucket rate limiting, and dynamic allow/block lists.

pub mod store;

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use mxshield_core::config::GuardConfig;
use mxshield_core::{MxShieldError, Rule, ScanContext, SymbolHit};

pub use store::{BucketState, GuardStore, InMemoryGuardStore, RedisGuardStore};

/// Result of evaluating a greylisting triplet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GreylistDecision {
    /// First time seen or delay window not yet elapsed -> defer (4xx).
    Defer,
    /// Triplet has aged past the configured delay -> allow through.
    Pass,
}

/// Evaluate greylist status for (`client_ip`, sender, recipient) at a given timestamp.
pub async fn check_greylist_at(
    store: &dyn GuardStore,
    ip: IpAddr,
    sender: &str,
    recipient: &str,
    now_secs: u64,
    delay_secs: u64,
    expiry_secs: u64,
) -> Result<GreylistDecision, MxShieldError> {
    let ip_prefix = match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            format!("{a}.{b}.{c}.0/24")
        }
        IpAddr::V6(v6) => format!("{v6}"),
    };
    let key = format!(
        "{}|{}|{}",
        ip_prefix,
        sender.to_ascii_lowercase(),
        recipient.to_ascii_lowercase()
    );
    let first_seen = store
        .get_or_insert_greylist(&key, now_secs, expiry_secs)
        .await?;
    if now_secs.saturating_sub(first_seen) >= delay_secs {
        Ok(GreylistDecision::Pass)
    } else {
        Ok(GreylistDecision::Defer)
    }
}

/// Evaluate per-key token-bucket rate limit at a given timestamp.
pub async fn check_rate_limit_at(
    store: &dyn GuardStore,
    key: &str,
    now_secs: u64,
    capacity: f64,
    refill_per_sec: f64,
) -> Result<bool, MxShieldError> {
    store
        .consume_rate_token(key, now_secs, capacity, refill_per_sec)
        .await
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// `ScoringEngine` Rule combining allow/block lists, rate limiting, and greylisting.
pub struct GuardRule {
    config: GuardConfig,
    store: Arc<dyn GuardStore>,
}

impl std::fmt::Debug for GuardRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuardRule")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl GuardRule {
    /// Construct a new `GuardRule` with the provided configuration and state store.
    pub fn new(config: GuardConfig, store: Arc<dyn GuardStore>) -> Self {
        Self { config, store }
    }

    fn is_ip_listed(list: &[String], ip: IpAddr) -> bool {
        let ip_str = ip.to_string();
        list.iter().any(|entry| entry.trim() == ip_str)
    }

    fn is_domain_listed(list: &[String], domain: &str) -> bool {
        let dom = domain.to_ascii_lowercase();
        list.iter()
            .any(|entry| entry.trim().eq_ignore_ascii_case(&dom))
    }
}

#[async_trait]
impl Rule for GuardRule {
    fn name(&self) -> &'static str {
        "guard"
    }

    async fn evaluate(&self, ctx: &ScanContext) -> Result<Vec<SymbolHit>, MxShieldError> {
        if !self.config.enabled {
            return Ok(Vec::new());
        }

        // 1. Dynamic allowlist (IP or sender domain)
        if let Some(ip) = ctx.client_ip {
            if Self::is_ip_listed(&self.config.allow_ips, ip) {
                return Ok(vec![SymbolHit::new(
                    "GUARD_ALLOWLIST",
                    -10.0,
                    "Client IP matched allowlist",
                )
                .with_option(ip.to_string())]);
            }
        }
        if let Some(dom) = ctx.sender_domain() {
            if Self::is_domain_listed(&self.config.allow_domains, &dom) {
                return Ok(vec![SymbolHit::new(
                    "GUARD_ALLOWLIST",
                    -10.0,
                    "Sender domain matched allowlist",
                )
                .with_option(dom)]);
            }
        }

        // 2. Dynamic blocklist (IP or sender domain)
        if let Some(ip) = ctx.client_ip {
            if Self::is_ip_listed(&self.config.block_ips, ip) {
                return Ok(vec![SymbolHit::new(
                    "GUARD_BLOCKLIST",
                    20.0,
                    "Client IP matched blocklist",
                )
                .with_option(ip.to_string())]);
            }
        }
        if let Some(dom) = ctx.sender_domain() {
            if Self::is_domain_listed(&self.config.block_domains, &dom) {
                return Ok(vec![SymbolHit::new(
                    "GUARD_BLOCKLIST",
                    20.0,
                    "Sender domain matched blocklist",
                )
                .with_option(dom)]);
            }
        }

        let now = current_unix_secs();
        let mut hits = Vec::new();

        // 3. Per-IP token-bucket rate limiting
        if let Some(ip) = ctx.client_ip {
            let allowed = check_rate_limit_at(
                self.store.as_ref(),
                &format!("ip:{ip}"),
                now,
                self.config.rate_limit_capacity,
                self.config.rate_limit_refill_per_sec,
            )
            .await?;
            if !allowed {
                hits.push(
                    SymbolHit::new(
                        "GUARD_RATE_LIMITED",
                        8.0,
                        "Client IP exceeded token-bucket rate limit",
                    )
                    .with_option(ip.to_string()),
                );
            }
        }

        // 4. Greylisting for unauthenticated external senders
        if !ctx.authenticated && self.config.greylist_delay_secs > 0 {
            if let (Some(ip), Some(sender), Some(rcpt)) = (
                ctx.client_ip,
                ctx.envelope_from.as_deref(),
                ctx.envelope_to.first().map(String::as_str),
            ) {
                let decision = check_greylist_at(
                    self.store.as_ref(),
                    ip,
                    sender,
                    rcpt,
                    now,
                    self.config.greylist_delay_secs,
                    self.config.greylist_expiry_secs,
                )
                .await?;
                if decision == GreylistDecision::Defer {
                    hits.push(
                        SymbolHit::new(
                            "GUARD_GREYLIST_DEFER",
                            0.0,
                            "Unknown sender triplet deferred by greylisting",
                        )
                        .with_option(format!("{ip} {sender} -> {rcpt}")),
                    );
                }
            }
        }

        Ok(hits)
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[tokio::test]
    async fn greylist_defers_first_attempt_and_passes_after_delay() {
        let store = InMemoryGuardStore::default();
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 12));

        let d1 = check_greylist_at(&store, ip, "a@foo.test", "b@bar.test", 1000, 300, 3600)
            .await
            .expect("d1");
        assert_eq!(d1, GreylistDecision::Defer);

        let d2 = check_greylist_at(&store, ip, "a@foo.test", "b@bar.test", 1100, 300, 3600)
            .await
            .expect("d2");
        assert_eq!(d2, GreylistDecision::Defer);

        let d3 = check_greylist_at(&store, ip, "a@foo.test", "b@bar.test", 1301, 300, 3600)
            .await
            .expect("d3");
        assert_eq!(d3, GreylistDecision::Pass);
    }

    #[tokio::test]
    async fn token_bucket_enforces_capacity_and_refills() {
        let store = InMemoryGuardStore::default();
        assert!(check_rate_limit_at(&store, "ip:1.2.3.4", 100, 2.0, 0.5)
            .await
            .expect("t1"));
        assert!(check_rate_limit_at(&store, "ip:1.2.3.4", 100, 2.0, 0.5)
            .await
            .expect("t2"));
        assert!(!check_rate_limit_at(&store, "ip:1.2.3.4", 100, 2.0, 0.5)
            .await
            .expect("t3 blocked"));
        // After 2 seconds at 0.5/s -> +1 token refilled
        assert!(check_rate_limit_at(&store, "ip:1.2.3.4", 102, 2.0, 0.5)
            .await
            .expect("t4 refilled"));
    }

    #[tokio::test]
    async fn guard_rule_respects_allowlist_and_blocklist() {
        let store = Arc::new(InMemoryGuardStore::default());
        let cfg = GuardConfig {
            allow_domains: vec!["trusted.org".into()],
            block_ips: vec!["203.0.113.99".into()],
            ..GuardConfig::default()
        };
        let rule = GuardRule::new(cfg, store);

        let mut allowed_ctx =
            ScanContext::from_raw(b"From: hi@trusted.org\r\nSubject: Hi\r\n\r\nOk".to_vec())
                .expect("parse");
        allowed_ctx.envelope_from = Some("hi@trusted.org".into());
        let hits = rule.evaluate(&allowed_ctx).await.expect("eval");
        assert!(hits.iter().any(|h| h.name == "GUARD_ALLOWLIST"));

        let mut blocked_ctx =
            ScanContext::from_raw(b"From: bad@spam.test\r\nSubject: Spam\r\n\r\nBuy".to_vec())
                .expect("parse");
        blocked_ctx.client_ip = Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99)));
        let hits = rule.evaluate(&blocked_ctx).await.expect("eval");
        assert!(hits.iter().any(|h| h.name == "GUARD_BLOCKLIST"));
    }
}

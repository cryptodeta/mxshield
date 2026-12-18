//! Greylisting (with IP-prefix triplets and auto-whitelisting), sliding-window
//! rate limiting, outbound reply-chain whitelisting, and allow/block lists for mxshield.

pub mod multimap;
pub mod store;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use mxshield_core::config::GuardConfig;
use mxshield_core::mime::extract_email_domain;
use mxshield_core::{MxShieldError, Rule, ScanContext, SymbolHit};
use serde::{Deserialize, Serialize};

pub use multimap::{domain_matches_pattern, ip_matches_pattern, MultimapEngine, MultimapRule};
pub use store::{GuardStore, InMemoryGuardStore, RedisGuardStore};

/// Outcome of a greylisting check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GreylistDecision {
    /// Triplet has not waited long enough; temporarily defer (4xx).
    Defer,
    /// Triplet passed the delay window or is auto-whitelisted.
    Pass,
}

/// Mask an IP address to its configured IPv4/IPv6 network prefix (e.g. /24 or /48).
pub fn ip_prefix(ip: IpAddr, v4_bits: u8, v6_bits: u8) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let bits = v4_bits.min(32);
            let mask = if bits == 0 {
                0
            } else {
                u32::MAX.checked_shl(u32::from(32 - bits)).unwrap_or(0)
            };
            let net = Ipv4Addr::from(u32::from(v4) & mask);
            format!("{net}/{bits}")
        }
        IpAddr::V6(v6) => {
            let bits = v6_bits.min(128);
            let mask = if bits == 0 {
                0
            } else {
                u128::MAX.checked_shl(u32::from(128 - bits)).unwrap_or(0)
            };
            let net = Ipv6Addr::from(u128::from(v6) & mask);
            format!("{net}/{bits}")
        }
    }
}

/// Normalize an RFC 5322 Message-ID by stripping surrounding angle brackets and whitespace.
pub fn normalize_message_id(raw: &str) -> String {
    raw.trim()
        .trim_start_matches('<')
        .trim_end_matches('>')
        .trim()
        .to_ascii_lowercase()
}

/// Evaluate greylisting at a specific unix timestamp with auto-whitelist support.
pub async fn check_greylist_at(
    store: &dyn GuardStore,
    ip: IpAddr,
    sender: &str,
    recipient: &str,
    now_secs: u64,
    config: &GuardConfig,
) -> Result<GreylistDecision, MxShieldError> {
    let prefix = ip_prefix(ip, config.ip_prefix_v4, config.ip_prefix_v6);
    let sender_lc = sender.trim().to_ascii_lowercase();
    let rcpt_lc = recipient.trim().to_ascii_lowercase();
    let sender_dom = extract_email_domain(&sender_lc).unwrap_or_else(|| sender_lc.clone());
    let awl_key = format!("{prefix}|{sender_dom}");

    // Auto-whitelist check
    if config.greylist_auto_whitelist_after > 0
        && store.get_greylist_passes(&awl_key).await? >= config.greylist_auto_whitelist_after
    {
        return Ok(GreylistDecision::Pass);
    }

    let triplet = format!("{prefix}|{sender_lc}|{rcpt_lc}");
    let first_seen = store
        .touch_greylist(&triplet, now_secs, config.greylist_expiry_secs)
        .await?;

    if now_secs.saturating_sub(first_seen) >= config.greylist_delay_secs {
        let _ = store
            .increment_greylist_passes(&awl_key, config.greylist_expiry_secs * 7)
            .await;
        Ok(GreylistDecision::Pass)
    } else {
        Ok(GreylistDecision::Defer)
    }
}

/// Register an outbound Message-ID so replies referencing it are automatically whitelisted.
pub async fn register_outbound_message_id(
    store: &dyn GuardStore,
    message_id: &str,
    ttl_secs: u64,
) -> Result<(), MxShieldError> {
    let norm = normalize_message_id(message_id);
    if !norm.is_empty() {
        store
            .record_outbound_message_id(&norm, current_unix_secs(), ttl_secs)
            .await?;
    }
    Ok(())
}

/// Check if In-Reply-To or References match any known outbound Message-ID.
pub async fn is_reply_whitelisted(
    store: &dyn GuardStore,
    in_reply_to: Option<&str>,
    references: &[String],
) -> Result<bool, MxShieldError> {
    let now = current_unix_secs();
    if let Some(irt) = in_reply_to {
        let norm = normalize_message_id(irt);
        if !norm.is_empty() && store.is_known_outbound_message_id(&norm, now).await? {
            return Ok(true);
        }
    }
    for r in references {
        let norm = normalize_message_id(r);
        if !norm.is_empty() && store.is_known_outbound_message_id(&norm, now).await? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// ScoringEngine Rule combining allow/block lists, reply-chain whitelisting,
/// sliding-window rate limiting, and greylisting.
pub struct GuardRule {
    config: GuardConfig,
    store: Arc<dyn GuardStore>,
    multimaps: MultimapEngine,
}

impl std::fmt::Debug for GuardRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuardRule")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl GuardRule {
    /// Construct a new GuardRule with the provided configuration and state store.
    pub fn new(config: GuardConfig, store: Arc<dyn GuardStore>) -> Self {
        let multimaps = MultimapEngine::new(&config.multimaps);
        Self {
            config,
            store,
            multimaps,
        }
    }

    /// Borrow the underlying GuardStore.
    pub fn store(&self) -> &Arc<dyn GuardStore> {
        &self.store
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

    #[tracing::instrument(skip(self, ctx), fields(client_ip = ?ctx.client_ip))]
    async fn evaluate(&self, ctx: &ScanContext) -> Result<Vec<SymbolHit>, MxShieldError> {
        if !self.config.enabled {
            return Ok(Vec::new());
        }

        // 1. Dynamic allowlist
        if let Some(ip) = ctx.client_ip {
            if Self::is_ip_listed(&self.config.allow_ips, ip) {
                return Ok(vec![SymbolHit::new(
                    "GUARD_ALLOWLIST",
                    -10.0,
                    format!("Client IP {ip} is on allowlist"),
                )]);
            }
        }
        if let Some(dom) = ctx.sender_domain() {
            if Self::is_domain_listed(&self.config.allow_domains, &dom) {
                return Ok(vec![SymbolHit::new(
                    "GUARD_ALLOWLIST",
                    -10.0,
                    format!("Sender domain {dom} is on allowlist"),
                )]);
            }
        }

        // 2. Dynamic blocklist
        if let Some(ip) = ctx.client_ip {
            if Self::is_ip_listed(&self.config.block_ips, ip) {
                return Ok(vec![SymbolHit::new(
                    "GUARD_BLOCKLIST",
                    20.0,
                    format!("Client IP {ip} is on blocklist"),
                )]);
            }
        }
        if let Some(dom) = ctx.sender_domain() {
            if Self::is_domain_listed(&self.config.block_domains, &dom) {
                return Ok(vec![SymbolHit::new(
                    "GUARD_BLOCKLIST",
                    20.0,
                    format!("Sender domain {dom} is on blocklist"),
                )]);
            }
        }

        let mut hits = self.multimaps.evaluate_sync(ctx);
        let now = current_unix_secs();

        // 3. Outbound reply-chain whitelisting
        let reply_whitelisted = is_reply_whitelisted(
            self.store.as_ref(),
            ctx.message.in_reply_to.as_deref(),
            &ctx.message.references,
        )
        .await?;
        if reply_whitelisted {
            hits.push(SymbolHit::new(
                "REPLY_WHITELIST",
                -4.0,
                "Message is a reply to a previously sent outbound Message-ID",
            ));
        }

        // 4. Sliding-window rate limiting (per-IP and per-sender)
        if let Some(ip) = ctx.client_ip {
            let allowed = self
                .store
                .check_sliding_window(
                    &format!("ip:{ip}"),
                    now,
                    self.config.rate_limit_window_secs,
                    self.config.rate_limit_max_requests,
                )
                .await?;
            if !allowed {
                hits.push(SymbolHit::new(
                    "GUARD_RATE_LIMITED",
                    8.0,
                    format!("Client IP {ip} exceeded sliding-window rate limit"),
                ));
            }
        }
        if let Some(sender) = ctx.envelope_from.as_deref() {
            let allowed = self
                .store
                .check_sliding_window(
                    &format!("sender:{}", sender.to_ascii_lowercase()),
                    now,
                    self.config.rate_limit_window_secs,
                    self.config.rate_limit_max_requests,
                )
                .await?;
            if !allowed {
                hits.push(SymbolHit::new(
                    "GUARD_RATE_LIMITED",
                    8.0,
                    format!("Sender {sender} exceeded sliding-window rate limit"),
                ));
            }
        }

        // 5. Greylisting (skipped for authenticated or reply-whitelisted mail)
        if !ctx.authenticated && !reply_whitelisted {
            if let (Some(ip), Some(sender), Some(rcpt)) = (
                ctx.client_ip,
                ctx.envelope_from.as_deref(),
                ctx.envelope_to.first().map(String::as_str),
            ) {
                match check_greylist_at(self.store.as_ref(), ip, sender, rcpt, now, &self.config)
                    .await?
                {
                    GreylistDecision::Defer => hits.push(SymbolHit::new(
                        "GUARD_GREYLIST_DEFER",
                        2.5,
                        "Unknown (ip_prefix, sender, recipient) triplet deferred by greylisting",
                    )),
                    GreylistDecision::Pass => {}
                }
            }
        }

        Ok(hits)
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::*;

    #[tokio::test]
    async fn greylist_triplet_defers_passes_and_auto_whitelists() {
        let store = InMemoryGuardStore::default();
        let cfg = GuardConfig {
            greylist_delay_secs: 300,
            greylist_auto_whitelist_after: 2,
            ..GuardConfig::default()
        };
        let ip1 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
        let ip2_same_24 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99));

        assert_eq!(
            check_greylist_at(&store, ip1, "a@partner.org", "u1@me.org", 1000, &cfg)
                .await
                .expect("gl"),
            GreylistDecision::Defer
        );
        // Same /24 after delay passes (pass #1)
        assert_eq!(
            check_greylist_at(
                &store,
                ip2_same_24,
                "a@partner.org",
                "u1@me.org",
                1301,
                &cfg
            )
            .await
            .expect("gl"),
            GreylistDecision::Pass
        );
        // Second recipient passes after delay (pass #2 -> auto-whitelists /24 + partner.org)
        assert_eq!(
            check_greylist_at(&store, ip1, "b@partner.org", "u2@me.org", 2000, &cfg)
                .await
                .expect("gl"),
            GreylistDecision::Defer
        );
        assert_eq!(
            check_greylist_at(&store, ip1, "b@partner.org", "u2@me.org", 2305, &cfg)
                .await
                .expect("gl"),
            GreylistDecision::Pass
        );
        // Brand-new recipient from same /24 + partner.org passes immediately via AWL!
        assert_eq!(
            check_greylist_at(
                &store,
                ip2_same_24,
                "c@partner.org",
                "u3@me.org",
                3000,
                &cfg
            )
            .await
            .expect("gl"),
            GreylistDecision::Pass
        );
    }

    #[tokio::test]
    async fn sliding_window_rate_limiter_enforces_and_recovers() {
        let store = InMemoryGuardStore::default();
        assert!(store
            .check_sliding_window("ip:1.2.3.4", 100, 60, 2)
            .await
            .expect("rl"));
        assert!(store
            .check_sliding_window("ip:1.2.3.4", 110, 60, 2)
            .await
            .expect("rl"));
        assert!(!store
            .check_sliding_window("ip:1.2.3.4", 120, 60, 2)
            .await
            .expect("rl"));
        // After window expires
        assert!(store
            .check_sliding_window("ip:1.2.3.4", 170, 60, 2)
            .await
            .expect("rl"));
    }

    #[tokio::test]
    async fn outbound_reply_chain_whitelists_incoming_reply() {
        let store = Arc::new(InMemoryGuardStore::default());
        register_outbound_message_id(store.as_ref(), "<out-123@me.org>", 3600)
            .await
            .expect("reg");

        let raw = b"From: partner@ext.org\r\nTo: me@me.org\r\nIn-Reply-To: <out-123@me.org>\r\nSubject: Re: Quote\r\n\r\nThanks!\r\n";
        let mut ctx = ScanContext::from_raw(raw.to_vec()).expect("parse");
        ctx.client_ip = Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55)));
        ctx.envelope_from = Some("partner@ext.org".into());
        ctx.envelope_to = vec!["me@me.org".into()];

        let rule = GuardRule::new(GuardConfig::default(), store);
        let hits = rule.evaluate(&ctx).await.expect("eval");
        assert!(hits.iter().any(|h| h.name == "REPLY_WHITELIST"));
        assert!(!hits.iter().any(|h| h.name == "GUARD_GREYLIST_DEFER"));
    }

    #[tokio::test]
    async fn dynamic_multimap_file_reload_cidr_domain_and_header_matching() {
        use mxshield_core::config::{MultimapConfig, MultimapKind};

        let unique = format!(
            "mxshield_multimap_{}_{}.map",
            std::process::id(),
            current_unix_secs()
        );
        let map_path = std::env::temp_dir().join(unique);
        std::fs::write(&map_path, "# bad domains\nspammer.example 7.5\n").expect("write map");

        let configs = vec![
            MultimapConfig {
                name: "bad_domains".into(),
                kind: MultimapKind::Domain,
                header_name: None,
                path: Some(map_path.to_string_lossy().into_owned()),
                entries: Vec::new(),
                symbol: "MM_BAD_DOMAIN".into(),
                score: 5.0,
                description: "Domain matched dynamic file map".into(),
            },
            MultimapConfig {
                name: "bad_cidr".into(),
                kind: MultimapKind::Ip,
                header_name: None,
                path: None,
                entries: vec!["198.51.100.0/24".into()],
                symbol: "MM_BAD_IP".into(),
                score: 6.0,
                description: "IP matched CIDR map".into(),
            },
            MultimapConfig {
                name: "bad_mailer".into(),
                kind: MultimapKind::Header,
                header_name: Some("x-mailer".into()),
                path: None,
                entries: vec!["bulkmailer".into()],
                symbol: "MM_BULK_MAILER".into(),
                score: 3.0,
                description: "Header matched multimap".into(),
            },
        ];

        let rule = MultimapRule::new(&configs);
        let raw = b"From: promo@sub.spammer.example\r\nX-Mailer: BulkMailer 9000\r\nSubject: Hi\r\n\r\nBody";
        let mut ctx = ScanContext::from_raw(raw.to_vec()).expect("parse");
        ctx.client_ip = Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)));

        let hits = rule.evaluate(&ctx).await.expect("eval");
        assert!(hits
            .iter()
            .any(|h| h.name == "MM_BAD_DOMAIN" && (h.score - 7.5).abs() < 0.01));
        assert!(hits.iter().any(|h| h.name == "MM_BAD_IP"));
        assert!(hits.iter().any(|h| h.name == "MM_BULK_MAILER"));

        // Hot-reload file with a new domain (bump mtime by sleeping 10ms + rewriting)
        std::thread::sleep(std::time::Duration::from_millis(15));
        std::fs::write(&map_path, "fresh-evil.example 9.0\n").expect("rewrite map");
        let raw2 = b"From: a@fresh-evil.example\r\nSubject: Hi\r\n\r\nBody";
        let ctx2 = ScanContext::from_raw(raw2.to_vec()).expect("parse");
        let hits2 = rule.evaluate(&ctx2).await.expect("eval");
        assert!(hits2
            .iter()
            .any(|h| h.name == "MM_BAD_DOMAIN" && (h.score - 9.0).abs() < 0.01));

        let _ = std::fs::remove_file(&map_path);
    }
}

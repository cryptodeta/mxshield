//! Email authentication (SPF, DKIM, DMARC, ARC) and DNSBL/RBL/SURBL reputation checks.

pub mod dns;

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use async_trait::async_trait;
use base64::Engine as _;
use mxshield_core::config::AuthConfig;
use mxshield_core::{MxShieldError, Rule, ScanContext, SymbolHit};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub use dns::{DnsResolver, HickoryDnsResolver, MockDnsResolver};

/// Standardized authentication outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthOutcome {
    Pass,
    Fail,
    SoftFail,
    Neutral,
    None,
}

/// Evaluate SPF (RFC 7208) for the given sender domain and client IP.
pub async fn evaluate_spf(
    resolver: &dyn DnsResolver,
    domain: &str,
    client_ip: IpAddr,
) -> Result<AuthOutcome, MxShieldError> {
    evaluate_spf_depth(resolver, domain, client_ip, 0).await
}

async fn evaluate_spf_depth(
    resolver: &dyn DnsResolver,
    domain: &str,
    client_ip: IpAddr,
    depth: usize,
) -> Result<AuthOutcome, MxShieldError> {
    if depth > 10 {
        return Ok(AuthOutcome::Neutral);
    }
    let records = resolver.lookup_txt(domain).await?;
    let Some(spf) = records
        .iter()
        .find(|r| r.trim_start().to_ascii_lowercase().starts_with("v=spf1"))
    else {
        return Ok(AuthOutcome::None);
    };

    for token in spf.split_whitespace().skip(1) {
        let (qualifier, mech) = match token.as_bytes().first() {
            Some(b'+') => (AuthOutcome::Pass, &token[1..]),
            Some(b'-') => (AuthOutcome::Fail, &token[1..]),
            Some(b'~') => (AuthOutcome::SoftFail, &token[1..]),
            Some(b'?') => (AuthOutcome::Neutral, &token[1..]),
            _ => (AuthOutcome::Pass, token),
        };

        let lower = mech.to_ascii_lowercase();
        if lower == "all" {
            return Ok(qualifier);
        } else if let Some(cidr) = lower.strip_prefix("ip4:") {
            if let IpAddr::V4(v4) = client_ip {
                if ipv4_matches_cidr(v4, cidr) {
                    return Ok(qualifier);
                }
            }
        } else if let Some(inc) = lower.strip_prefix("include:") {
            let sub = Box::pin(evaluate_spf_depth(resolver, inc, client_ip, depth + 1)).await?;
            if sub == AuthOutcome::Pass {
                return Ok(qualifier);
            }
        }
    }

    Ok(AuthOutcome::Neutral)
}

/// Check whether an IPv4 address belongs to an IPv4 address or CIDR block.
pub fn ipv4_matches_cidr(ip: Ipv4Addr, cidr: &str) -> bool {
    if let Some((net_str, prefix_str)) = cidr.split_once('/') {
        let Ok(net) = net_str.parse::<Ipv4Addr>() else {
            return false;
        };
        let Ok(prefix) = prefix_str.parse::<u32>() else {
            return false;
        };
        if prefix == 0 {
            return true;
        }
        if prefix > 32 {
            return false;
        }
        let mask = !0u32 << (32 - prefix);
        (u32::from(ip) & mask) == (u32::from(net) & mask)
    } else {
        cidr.parse::<Ipv4Addr>().is_ok_and(|target| target == ip)
    }
}

/// Parsed DKIM-Signature tag-value fields.
#[derive(Debug, Clone)]
pub struct DkimInfo {
    pub domain: String,
    pub selector: String,
    pub body_hash: String,
    pub outcome: AuthOutcome,
}

/// Evaluate DKIM-Signature header presence, DNS key lookup, and SHA-256 body hash verification.
pub async fn evaluate_dkim(
    resolver: &dyn DnsResolver,
    ctx: &ScanContext,
) -> Result<Option<DkimInfo>, MxShieldError> {
    let Some(sig_hdr) = ctx.message.header("DKIM-Signature") else {
        return Ok(None);
    };
    let tags = parse_tag_list(sig_hdr);
    let (Some(domain), Some(selector), Some(bh)) = (
        tags.get("d").cloned(),
        tags.get("s").cloned(),
        tags.get("bh").cloned(),
    ) else {
        return Ok(Some(DkimInfo {
            domain: String::new(),
            selector: String::new(),
            body_hash: String::new(),
            outcome: AuthOutcome::Fail,
        }));
    };

    let key_domain = format!("{selector}._domainkey.{domain}");
    let txt_records = resolver.lookup_txt(&key_domain).await?;
    let has_key = txt_records.iter().any(|r| {
        let key_tags = parse_tag_list(r);
        key_tags.get("p").is_some_and(|p| !p.is_empty())
    });

    if !has_key {
        return Ok(Some(DkimInfo {
            domain,
            selector,
            body_hash: bh,
            outcome: AuthOutcome::Fail,
        }));
    }

    // Compute SHA-256 over canonicalized raw body (simple canonicalization)
    let mut hasher = Sha256::new();
    let canon = canonicalize_body_simple(&ctx.message.raw_body);
    hasher.update(&canon);
    let computed_bh = base64::engine::general_purpose::STANDARD.encode(hasher.finalize());

    let outcome = if computed_bh == bh.trim() {
        AuthOutcome::Pass
    } else {
        AuthOutcome::Fail
    };

    Ok(Some(DkimInfo {
        domain,
        selector,
        body_hash: bh,
        outcome,
    }))
}

fn canonicalize_body_simple(raw: &[u8]) -> Vec<u8> {
    let mut end = raw.len();
    while end >= 2 && &raw[end - 2..end] == b"\r\n" {
        end -= 2;
    }
    let mut out = raw[..end].to_vec();
    out.extend_from_slice(b"\r\n");
    out
}

/// Evaluate DMARC policy (RFC 7489) given the header From domain and SPF/DKIM results.
pub async fn evaluate_dmarc(
    resolver: &dyn DnsResolver,
    from_domain: &str,
    spf_domain: Option<&str>,
    spf_outcome: AuthOutcome,
    dkim: Option<&DkimInfo>,
) -> Result<(AuthOutcome, Option<String>), MxShieldError> {
    let lookup = format!("_dmarc.{from_domain}");
    let records = resolver.lookup_txt(&lookup).await?;
    let Some(rec) = records
        .iter()
        .find(|r| r.trim_start().to_ascii_lowercase().starts_with("v=dmarc1"))
    else {
        return Ok((AuthOutcome::None, None));
    };

    let tags = parse_tag_list(rec);
    let policy = tags.get("p").cloned();

    let spf_aligned = spf_outcome == AuthOutcome::Pass
        && spf_domain.is_some_and(|d| domains_aligned(from_domain, d));
    let dkim_aligned = dkim.is_some_and(|info| {
        info.outcome == AuthOutcome::Pass && domains_aligned(from_domain, &info.domain)
    });

    let outcome = if spf_aligned || dkim_aligned {
        AuthOutcome::Pass
    } else {
        AuthOutcome::Fail
    };

    Ok((outcome, policy))
}

fn domains_aligned(a: &str, b: &str) -> bool {
    let a = a.to_ascii_lowercase();
    let b = b.to_ascii_lowercase();
    a == b || a.ends_with(&format!(".{b}")) || b.ends_with(&format!(".{a}"))
}

/// Evaluate ARC (RFC 8617) chain headers for structural validity and chain validation state.
pub fn evaluate_arc(ctx: &ScanContext) -> AuthOutcome {
    let seals = ctx.message.headers_named("ARC-Seal");
    let sigs = ctx.message.headers_named("ARC-Message-Signature");
    let aars = ctx.message.headers_named("ARC-Authentication-Results");

    if seals.is_empty() && sigs.is_empty() && aars.is_empty() {
        return AuthOutcome::None;
    }

    if seals.len() != sigs.len() || seals.len() != aars.len() {
        return AuthOutcome::Fail;
    }

    for seal in &seals {
        let tags = parse_tag_list(seal);
        if tags
            .get("cv")
            .is_some_and(|cv| cv.eq_ignore_ascii_case("fail"))
        {
            return AuthOutcome::Fail;
        }
    }

    AuthOutcome::Pass
}

/// Parse RFC 6376 / RFC 7489 semicolon-delimited tag=value lists.
pub fn parse_tag_list(input: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for part in input.split(';') {
        if let Some((k, v)) = part.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if !key.is_empty() {
                map.insert(key, val);
            }
        }
    }
    map
}

/// Reverse IPv4 octets for DNSBL queries (e.g. 1.2.3.4 -> 4.3.2.1.zen.spamhaus.org).
pub fn reverse_ipv4_for_dnsbl(ip: Ipv4Addr, zone: &str) -> String {
    let [a, b, c, d] = ip.octets();
    format!("{d}.{c}.{b}.{a}.{zone}")
}

/// Extract the host/domain portion from an HTTP(S) URL.
pub fn extract_url_host(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let host_port = rest.split('/').next()?;
    let host_only = host_port.rsplit('@').next()?;
    let host = host_only.split(':').next()?.trim().to_ascii_lowercase();
    if host.is_empty() {
        None
    } else {
        Some(host)
    }
}

/// Rule evaluating SPF, DKIM, DMARC, ARC, and DNSBL/SURBL reputation checks.
pub struct AuthAndReputationRule {
    config: AuthConfig,
    resolver: Arc<dyn DnsResolver>,
}

impl std::fmt::Debug for AuthAndReputationRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthAndReputationRule")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl AuthAndReputationRule {
    /// Create a new authentication and DNSBL rule with the given resolver.
    pub fn new(config: AuthConfig, resolver: Arc<dyn DnsResolver>) -> Self {
        Self { config, resolver }
    }
}

#[async_trait]
impl Rule for AuthAndReputationRule {
    fn name(&self) -> &'static str {
        "auth_and_reputation"
    }

    async fn evaluate(&self, ctx: &ScanContext) -> Result<Vec<SymbolHit>, MxShieldError> {
        if !self.config.enabled {
            return Ok(Vec::new());
        }

        let mut hits = Vec::new();
        let sender_domain = ctx.sender_domain();

        // 1. SPF
        let mut spf_outcome = AuthOutcome::None;
        if self.config.check_spf {
            if let (Some(ip), Some(dom)) = (ctx.client_ip, sender_domain.as_deref()) {
                spf_outcome = evaluate_spf(self.resolver.as_ref(), dom, ip).await?;
                match spf_outcome {
                    AuthOutcome::Pass => {
                        hits.push(
                            SymbolHit::new("SPF_PASS", -0.5, "SPF check passed").with_option(dom),
                        );
                    }
                    AuthOutcome::Fail => {
                        hits.push(
                            SymbolHit::new("SPF_FAIL", 5.0, "SPF hard fail").with_option(dom),
                        );
                    }
                    AuthOutcome::SoftFail => {
                        hits.push(
                            SymbolHit::new("SPF_SOFTFAIL", 2.0, "SPF soft fail").with_option(dom),
                        );
                    }
                    _ => {}
                }
            }
        }

        // 2. DKIM
        let mut dkim_info = None;
        if self.config.check_dkim {
            dkim_info = evaluate_dkim(self.resolver.as_ref(), ctx).await?;
            if let Some(ref info) = dkim_info {
                match info.outcome {
                    AuthOutcome::Pass => {
                        hits.push(
                            SymbolHit::new("DKIM_PASS", -0.5, "DKIM signature body hash verified")
                                .with_option(info.domain.clone()),
                        );
                    }
                    AuthOutcome::Fail => {
                        hits.push(
                            SymbolHit::new("DKIM_FAIL", 3.5, "DKIM signature verification failed")
                                .with_option(info.domain.clone()),
                        );
                    }
                    _ => {}
                }
            }
        }

        // 3. DMARC
        if self.config.check_dmarc {
            if let Some(from_dom) = ctx.message.from_domain() {
                let (dmarc_outcome, policy) = evaluate_dmarc(
                    self.resolver.as_ref(),
                    &from_dom,
                    sender_domain.as_deref(),
                    spf_outcome,
                    dkim_info.as_ref(),
                )
                .await?;
                match dmarc_outcome {
                    AuthOutcome::Pass => {
                        hits.push(
                            SymbolHit::new("DMARC_PASS", -0.5, "DMARC alignment passed")
                                .with_option(from_dom),
                        );
                    }
                    AuthOutcome::Fail => {
                        let weight = match policy.as_deref() {
                            Some("reject") => 6.0,
                            Some("quarantine") => 4.0,
                            _ => 2.0,
                        };
                        hits.push(
                            SymbolHit::new("DMARC_FAIL", weight, "DMARC alignment failed")
                                .with_option(format!(
                                    "{from_dom} (p={})",
                                    policy.as_deref().unwrap_or("none")
                                )),
                        );
                    }
                    _ => {}
                }
            }
        }

        // 4. ARC
        if self.config.check_arc {
            match evaluate_arc(ctx) {
                AuthOutcome::Pass => {
                    hits.push(SymbolHit::new("ARC_PASS", -0.2, "ARC chain valid"));
                }
                AuthOutcome::Fail => {
                    hits.push(SymbolHit::new(
                        "ARC_FAIL",
                        2.5,
                        "ARC chain validation failed",
                    ));
                }
                _ => {}
            }
        }

        // 5. IP DNSBL / RBL
        if let Some(IpAddr::V4(v4)) = ctx.client_ip {
            for zone in &self.config.dnsbl_zones {
                let query = reverse_ipv4_for_dnsbl(v4, zone);
                if !self.resolver.lookup_a(&query).await?.is_empty() {
                    hits.push(
                        SymbolHit::new("DNSBL_LISTED", 6.5, "Client IP is listed on a DNSBL")
                            .with_option(format!("{v4} @ {zone}")),
                    );
                }
            }
        }

        // 6. URL SURBL
        for url in &ctx.message.urls {
            if let Some(host) = extract_url_host(url) {
                for zone in &self.config.surbl_zones {
                    let query = format!("{host}.{zone}");
                    if !self.resolver.lookup_a(&query).await?.is_empty() {
                        hits.push(
                            SymbolHit::new("SURBL_LISTED", 5.5, "Message URL host listed on SURBL")
                                .with_option(format!("{host} @ {zone}")),
                        );
                    }
                }
            }
        }

        Ok(hits)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn evaluates_spf_dkim_dmarc_and_dnsbl_with_mock_dns() {
        let dns = Arc::new(MockDnsResolver::default());
        dns.add_txt("example.com", vec!["v=spf1 ip4:203.0.113.0/24 -all".into()]);
        dns.add_txt("_dmarc.example.com", vec!["v=DMARC1; p=reject".into()]);
        dns.add_a(
            "42.113.0.203.zen.spamhaus.org",
            vec![Ipv4Addr::new(127, 0, 0, 2)],
        );

        let raw = concat!(
            "From: sender@example.com\r\n",
            "To: rcpt@example.org\r\n",
            "Subject: Test\r\n",
            "\r\n",
            "Hello world\r\n"
        );
        let mut ctx = ScanContext::from_raw(raw.as_bytes().to_vec()).expect("parse");
        ctx.client_ip = Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42)));
        ctx.envelope_from = Some("sender@example.com".into());

        let cfg = AuthConfig {
            dnsbl_zones: vec!["zen.spamhaus.org".into()],
            surbl_zones: vec![],
            ..AuthConfig::default()
        };
        let rule = AuthAndReputationRule::new(cfg, dns);
        let hits = rule.evaluate(&ctx).await.expect("eval");

        assert!(hits.iter().any(|h| h.name == "SPF_PASS"));
        assert!(hits.iter().any(|h| h.name == "DMARC_PASS"));
        assert!(hits.iter().any(|h| h.name == "DNSBL_LISTED"));
    }

    #[tokio::test]
    async fn detects_spf_and_dmarc_fail() {
        let dns = Arc::new(MockDnsResolver::default());
        dns.add_txt("bank.example", vec!["v=spf1 ip4:198.51.100.1 -all".into()]);
        dns.add_txt("_dmarc.bank.example", vec!["v=DMARC1; p=reject".into()]);

        let raw = b"From: security@bank.example\r\nTo: victim@example.org\r\nSubject: Urgent\r\n\r\nVerify now";
        let mut ctx = ScanContext::from_raw(raw.to_vec()).expect("parse");
        ctx.client_ip = Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99)));
        ctx.envelope_from = Some("security@bank.example".into());

        let cfg = AuthConfig {
            dnsbl_zones: vec![],
            surbl_zones: vec![],
            ..AuthConfig::default()
        };
        let rule = AuthAndReputationRule::new(cfg, dns);
        let hits = rule.evaluate(&ctx).await.expect("eval");

        assert!(hits.iter().any(|h| h.name == "SPF_FAIL"));
        assert!(hits
            .iter()
            .any(|h| h.name == "DMARC_FAIL" && (h.score - 6.0).abs() < 0.01));
    }
}

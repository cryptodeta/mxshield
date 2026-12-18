//! Email authentication (SPF RFC 7208, DKIM RFC 6376, DMARC RFC 7489, ARC RFC 8617)
//! and parallel DNSBL/RBL/URIBL reputation checks for mxshield.

pub mod arc;
pub mod dkim;
pub mod dmarc;
pub mod dns;
pub mod dnsbl;
pub mod spf;

use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use mxshield_core::config::AuthConfig;
use mxshield_core::{MxShieldError, Rule, ScanContext, SymbolHit};

pub use arc::{sign_arc_set, verify_arc, ArcResult};
pub use dkim::{
    verify_dkim, verify_dkim_at, Canonicalization, DkimPublicKey, DkimResult, DkimSigner,
    DkimSigningKey, DkimStatus, SigningAlgorithm,
};
pub use dmarc::{
    domains_aligned, evaluate_dmarc, organizational_domain, AlignmentMode, DmarcEvaluation,
    DmarcPolicy, DmarcRecord, DmarcRuaEvent,
};
pub use dns::{DnsResolver, HickoryDnsResolver, MockDnsResolver, DEFAULT_DNS_TIMEOUT};
pub use dnsbl::{check_dnsbl_parallel, check_uribl_parallel, reverse_ipv4, reverse_ipv6};
pub use spf::{evaluate_spf, evaluate_spf_full, SpfResult};

/// ScoringEngine Rule evaluating SPF, DKIM, DMARC, ARC, DNSBL, and URIBL.
pub struct AuthAndReputationRule {
    config: AuthConfig,
    dns: Arc<dyn DnsResolver>,
    rua_events: RwLock<Vec<DmarcRuaEvent>>,
}

impl std::fmt::Debug for AuthAndReputationRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthAndReputationRule")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl AuthAndReputationRule {
    /// Construct an AuthAndReputationRule backed by the provided DnsResolver.
    pub fn new(config: AuthConfig, dns: Arc<dyn DnsResolver>) -> Self {
        Self {
            config,
            dns,
            rua_events: RwLock::new(Vec::new()),
        }
    }

    /// Drain collected DMARC RUA aggregate report events for export.
    pub fn drain_rua_events(&self) -> Vec<DmarcRuaEvent> {
        self.rua_events
            .write()
            .map(|mut guard| std::mem::take(&mut *guard))
            .unwrap_or_default()
    }
}

#[async_trait]
impl Rule for AuthAndReputationRule {
    fn name(&self) -> &'static str {
        "auth_and_reputation"
    }

    #[tracing::instrument(skip(self, ctx), fields(client_ip = ?ctx.client_ip, from = ?ctx.message.from_domain()))]
    async fn evaluate(&self, ctx: &ScanContext) -> Result<Vec<SymbolHit>, MxShieldError> {
        if !self.config.enabled {
            return Ok(Vec::new());
        }

        let mut hits = Vec::new();
        let sender_domain = ctx.sender_domain();
        let from_domain = ctx.message.from_domain();

        // 1. SPF (RFC 7208)
        let mut spf_result = SpfResult::None;
        if self.config.check_spf {
            if let (Some(ip), Some(dom)) = (ctx.client_ip, sender_domain.as_deref()) {
                let sender = ctx.envelope_from.as_deref().unwrap_or("postmaster@unknown");
                let helo = ctx.helo.as_deref().unwrap_or(dom);
                spf_result = evaluate_spf_full(self.dns.as_ref(), ip, dom, sender, helo).await;
                match spf_result {
                    SpfResult::Pass => hits.push(
                        SymbolHit::new("SPF_PASS", -0.5, "SPF validation passed").with_option(dom),
                    ),
                    SpfResult::Fail => hits.push(
                        SymbolHit::new("SPF_FAIL", 4.0, "SPF hard fail (-all)").with_option(dom),
                    ),
                    SpfResult::SoftFail => hits.push(
                        SymbolHit::new("SPF_SOFTFAIL", 2.0, "SPF soft fail (~all)")
                            .with_option(dom),
                    ),
                    SpfResult::PermError => hits.push(
                        SymbolHit::new("SPF_PERMERROR", 1.5, "SPF permanent DNS/syntax error")
                            .with_option(dom),
                    ),
                    SpfResult::TempError => hits.push(
                        SymbolHit::new("SPF_TEMPERROR", 0.5, "SPF temporary DNS error")
                            .with_option(dom),
                    ),
                    SpfResult::Neutral | SpfResult::None => {}
                }
            }
        }

        // 2. DKIM (RFC 6376)
        let mut dkim_results = Vec::new();
        if self.config.check_dkim {
            dkim_results = verify_dkim(self.dns.as_ref(), &ctx.raw_message).await;
            let any_pass = dkim_results.iter().any(|r| r.status == DkimStatus::Pass);
            if any_pass {
                for r in dkim_results.iter().filter(|r| r.status == DkimStatus::Pass) {
                    hits.push(
                        SymbolHit::new("DKIM_PASS", -0.5, "Valid DKIM cryptographic signature")
                            .with_option(format!("{}:{}", r.domain, r.algorithm)),
                    );
                }
            } else if !dkim_results.is_empty() {
                for r in &dkim_results {
                    let reason = r.reason.as_deref().unwrap_or("verification failed");
                    hits.push(
                        SymbolHit::new("DKIM_FAIL", 2.5, format!("DKIM failure: {reason}"))
                            .with_option(r.domain.clone()),
                    );
                }
            }
        }

        // 3. DMARC (RFC 7489)
        if self.config.check_dmarc {
            if let Some(fdom) = from_domain.as_deref() {
                let eval = evaluate_dmarc(
                    self.dns.as_ref(),
                    fdom,
                    sender_domain.as_deref(),
                    spf_result,
                    &dkim_results,
                    ctx.client_ip,
                    self.config.dmarc_emit_rua_events,
                )
                .await;

                if let Some(evt) = eval.rua_event {
                    if let Ok(mut guard) = self.rua_events.write() {
                        guard.push(evt);
                    }
                }

                if eval.record.is_some() {
                    if eval.pass {
                        hits.push(
                            SymbolHit::new("DMARC_PASS", -0.5, "DMARC alignment passed")
                                .with_option(fdom),
                        );
                    } else {
                        let score = match eval.applied_policy {
                            DmarcPolicy::Reject => 6.0,
                            DmarcPolicy::Quarantine => 4.0,
                            DmarcPolicy::None => 1.0,
                        };
                        hits.push(
                            SymbolHit::new(
                                "DMARC_FAIL",
                                score,
                                format!("DMARC failed with policy {:?}", eval.applied_policy),
                            )
                            .with_option(fdom),
                        );
                    }
                }
            }
        }

        // 4. ARC (RFC 8617)
        if self.config.check_arc {
            match verify_arc(self.dns.as_ref(), &ctx.raw_message).await {
                ArcResult::Pass => hits.push(SymbolHit::new(
                    "ARC_PASS",
                    -0.3,
                    "Valid ARC authenticated received chain",
                )),
                ArcResult::Fail => hits.push(SymbolHit::new(
                    "ARC_FAIL",
                    2.0,
                    "ARC chain cryptographic or sequence validation failed",
                )),
                ArcResult::None => {}
            }
        }

        // 5. Parallel DNSBL (IPv4 & IPv6)
        if let Some(ip) = ctx.client_ip {
            let dnsbl_hits = check_dnsbl_parallel(
                Arc::clone(&self.dns),
                ip,
                &self.config.dnsbl_zones,
                &self.config.dnsbl_weights,
            )
            .await;
            hits.extend(dnsbl_hits);
        }

        // 6. Parallel URIBL / SURBL
        let uribl_hits = check_uribl_parallel(
            Arc::clone(&self.dns),
            &ctx.message.urls,
            &self.config.surbl_zones,
            &self.config.uribl_weights,
        )
        .await;
        hits.extend(uribl_hits);

        Ok(hits)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::Arc;

    use rand::rngs::OsRng;
    use rsa::RsaPrivateKey;

    use super::*;

    #[tokio::test]
    async fn spf_recursive_include_ip4_ip6_mx_and_10_lookup_permerror() {
        let dns = MockDnsResolver::default();
        dns.add_txt(
            "example.com",
            vec!["v=spf1 include:_spf.partner.example ip6:2001:db8::/32 mx -all".into()],
        );
        dns.add_txt(
            "_spf.partner.example",
            vec!["v=spf1 ip4:203.0.113.0/24 ~all".into()],
        );
        dns.add_mx("example.com", vec!["mail.example.com".into()]);
        dns.add_a("mail.example.com", vec![Ipv4Addr::new(198, 51, 100, 10)]);

        assert_eq!(
            evaluate_spf(
                &dns,
                IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42)),
                "example.com"
            )
            .await,
            SpfResult::Pass
        );
        assert_eq!(
            evaluate_spf(
                &dns,
                IpAddr::V6("2001:db8::1234".parse::<Ipv6Addr>().expect("v6")),
                "example.com"
            )
            .await,
            SpfResult::Pass
        );
        assert_eq!(
            evaluate_spf(
                &dns,
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
                "example.com"
            )
            .await,
            SpfResult::Pass
        );
        assert_eq!(
            evaluate_spf(&dns, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), "example.com").await,
            SpfResult::Fail
        );

        // 11-deep include chain must hit the RFC 7208 10-DNS-lookup PermError limit.
        for i in 0..12 {
            dns.add_txt(
                format!("chain{i}.example"),
                vec![format!("v=spf1 include:chain{}.example -all", i + 1)],
            );
        }
        dns.add_txt(
            "chain12.example",
            vec!["v=spf1 ip4:198.51.100.1 -all".into()],
        );
        assert_eq!(
            evaluate_spf(
                &dns,
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
                "chain0.example"
            )
            .await,
            SpfResult::PermError
        );
    }

    #[tokio::test]
    async fn real_ed25519_and_rsa_dkim_roundtrip_tamper_and_dmarc_alignment() {
        let dns = Arc::new(MockDnsResolver::default());
        let raw_msg = concat!(
            "From: Alice <alice@mail.example.com>\r\n",
            "To: Bob <bob@example.org>\r\n",
            "Subject: Quarterly Financials\r\n",
            "Date: Fri, 18 Dec 2026 12:00:00 +0000\r\n",
            "Message-ID: <msg1@mail.example.com>\r\n",
            "\r\n",
            "Hello Bob,\r\nHere are the Q4 numbers.\r\n"
        )
        .as_bytes();

        // Ed25519 sign + verify
        let ed_key = DkimSigningKey::Ed25519(ed25519_dalek::SigningKey::generate(&mut OsRng));
        dns.add_txt(
            "ed1._domainkey.example.com",
            vec![ed_key.dns_txt_record().expect("txt")],
        );
        let ed_signer = DkimSigner::new("example.com", "ed1", ed_key);
        let ed_signed = ed_signer
            .sign_message(raw_msg, 1_700_000_000)
            .expect("sign ed");

        let res = verify_dkim_at(dns.as_ref(), &ed_signed, 1_700_000_010).await;
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].status, DkimStatus::Pass);
        assert_eq!(res[0].algorithm, "ed25519-sha256");

        // Tamper body -> Fail
        let mut tampered = ed_signed.clone();
        tampered.extend_from_slice(b"TAMPERED");
        let res_tampered = verify_dkim_at(dns.as_ref(), &tampered, 1_700_000_010).await;
        assert_eq!(res_tampered[0].status, DkimStatus::Fail);

        // RSA-2048 sign + verify
        let rsa_priv = RsaPrivateKey::new(&mut OsRng, 2048).expect("rsa keygen");
        let rsa_key = DkimSigningKey::Rsa(Box::new(rsa_priv));
        dns.add_txt(
            "rsa1._domainkey.example.com",
            vec![rsa_key.dns_txt_record().expect("txt")],
        );
        let rsa_signer = DkimSigner::new("example.com", "rsa1", rsa_key);
        let rsa_signed = rsa_signer
            .sign_message(raw_msg, 1_700_000_000)
            .expect("sign rsa");

        let rsa_res = verify_dkim_at(dns.as_ref(), &rsa_signed, 1_700_000_010).await;
        assert_eq!(rsa_res.len(), 1);
        assert_eq!(rsa_res[0].status, DkimStatus::Pass);
        assert_eq!(rsa_res[0].algorithm, "rsa-sha256");

        // DMARC org-domain fallback + relaxed alignment + RUA event emission
        dns.add_txt(
            "_dmarc.example.com",
            vec!["v=DMARC1; p=reject; adkim=r; rua=mailto:dmarc@example.com".into()],
        );
        let dmarc = evaluate_dmarc(
            dns.as_ref(),
            "mail.example.com",
            None,
            SpfResult::None,
            &rsa_res,
            Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))),
            true,
        )
        .await;
        assert!(dmarc.pass);
        assert!(dmarc.dkim_aligned);
        assert!(dmarc.rua_event.is_some());

        // Strict adkim=s must fail when From is mail.example.com and d=example.com
        dns.add_txt(
            "_dmarc.example.com",
            vec!["v=DMARC1; p=reject; adkim=s; rua=mailto:dmarc@example.com".into()],
        );
        let dmarc_strict = evaluate_dmarc(
            dns.as_ref(),
            "mail.example.com",
            None,
            SpfResult::None,
            &rsa_res,
            Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))),
            true,
        )
        .await;
        assert!(!dmarc_strict.pass);
        assert_eq!(dmarc_strict.applied_policy, DmarcPolicy::Reject);
    }

    #[tokio::test]
    async fn arc_chain_sign_and_verify_pass_and_tamper_fail() {
        let dns = MockDnsResolver::default();
        let key = DkimSigningKey::Ed25519(ed25519_dalek::SigningKey::generate(&mut OsRng));
        dns.add_txt(
            "arc1._domainkey.relay.example",
            vec![key.dns_txt_record().expect("txt")],
        );

        let raw =
            b"From: a@example.com\r\nTo: b@example.org\r\nSubject: Forwarded\r\n\r\nBody text\r\n";
        let sealed = sign_arc_set(
            raw,
            "relay.example",
            "arc1",
            "spf=pass",
            &key,
            1_700_000_000,
        )
        .expect("arc sign");

        assert_eq!(verify_arc(&dns, &sealed).await, ArcResult::Pass);

        let mut tampered = sealed.clone();
        tampered.extend_from_slice(b"extra");
        assert_eq!(verify_arc(&dns, &tampered).await, ArcResult::Fail);
    }

    #[tokio::test]
    async fn dnsbl_ipv4_ipv6_and_uribl_parallel_checks() {
        let dns = Arc::new(MockDnsResolver::default());
        dns.add_a(
            "42.113.0.203.zen.spamhaus.org",
            vec![Ipv4Addr::new(127, 0, 0, 2)],
        );
        dns.add_a(
            "evil-phish.example.multi.surbl.org",
            vec![Ipv4Addr::new(127, 0, 0, 64)],
        );

        let v6: Ipv6Addr = "2001:db8::1".parse().expect("v6");
        let rev6 = reverse_ipv6(v6);
        dns.add_a(
            format!("{rev6}.zen.spamhaus.org"),
            vec![Ipv4Addr::new(127, 0, 0, 2)],
        );

        let mut weights = HashMap::new();
        weights.insert("zen.spamhaus.org".into(), 6.5);

        let v4_hits = check_dnsbl_parallel(
            Arc::clone(&dns) as Arc<dyn DnsResolver>,
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42)),
            &["zen.spamhaus.org".into()],
            &weights,
        )
        .await;
        assert_eq!(v4_hits.len(), 1);
        assert!((v4_hits[0].score - 6.5).abs() < 0.01);

        let v6_hits = check_dnsbl_parallel(
            Arc::clone(&dns) as Arc<dyn DnsResolver>,
            IpAddr::V6(v6),
            &["zen.spamhaus.org".into()],
            &weights,
        )
        .await;
        assert_eq!(v6_hits.len(), 1);

        let uri_hits = check_uribl_parallel(
            dns as Arc<dyn DnsResolver>,
            &["https://evil-phish.example/login".into()],
            &["multi.surbl.org".into()],
            &HashMap::new(),
        )
        .await;
        assert_eq!(uri_hits.len(), 1);
        assert_eq!(uri_hits[0].name, "URIBL_LISTED");
    }
}

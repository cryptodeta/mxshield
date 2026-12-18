//! DMARC (RFC 7489) policy lookup, organizational domain fallback,
//! strict & relaxed SPF/DKIM alignment, and structured RUA aggregate report event emission.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::dkim::{DkimResult, DkimStatus};
use crate::dns::DnsResolver;
use crate::spf::SpfResult;

/// DMARC policy (p= / sp=).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DmarcPolicy {
    None,
    Quarantine,
    Reject,
}

impl DmarcPolicy {
    fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "none" => Some(Self::None),
            "quarantine" => Some(Self::Quarantine),
            "reject" => Some(Self::Reject),
            _ => None,
        }
    }
}

/// DMARC identifier alignment mode (adkim= / aspf=).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AlignmentMode {
    Relaxed,
    Strict,
}

impl AlignmentMode {
    fn parse(s: &str) -> Self {
        if s.trim().eq_ignore_ascii_case("s") {
            Self::Strict
        } else {
            Self::Relaxed
        }
    }
}

/// Parsed _dmarc.<domain> TXT record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmarcRecord {
    pub policy: DmarcPolicy,
    pub subdomain_policy: Option<DmarcPolicy>,
    pub adkim: AlignmentMode,
    pub aspf: AlignmentMode,
    pub pct: u8,
    pub rua: Vec<String>,
    pub ruf: Vec<String>,
}

/// Structured DMARC RUA aggregate report event emitted for downstream collectors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmarcRuaEvent {
    pub from_domain: String,
    pub org_domain: String,
    pub source_ip: Option<IpAddr>,
    pub disposition: DmarcPolicy,
    pub dmarc_pass: bool,
    pub spf_result: SpfResult,
    pub spf_aligned: bool,
    pub dkim_aligned: bool,
    pub rua_uris: Vec<String>,
    pub timestamp_unix: u64,
}

/// Full DMARC evaluation outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmarcEvaluation {
    pub pass: bool,
    pub policy: DmarcPolicy,
    pub applied_policy: DmarcPolicy,
    pub spf_aligned: bool,
    pub dkim_aligned: bool,
    pub org_domain: String,
    pub record: Option<DmarcRecord>,
    pub rua_event: Option<DmarcRuaEvent>,
}

/// Extract the organizational domain (eTLD+1) handling common two-label public suffixes.
pub fn organizational_domain(domain: &str) -> String {
    let clean = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = clean.split('.').filter(|l| !l.is_empty()).collect();
    if labels.len() <= 2 {
        return labels.join(".");
    }
    let last_two = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
    let is_two_label_tld = matches!(
        last_two.as_str(),
        "co.uk"
            | "org.uk"
            | "ac.uk"
            | "gov.uk"
            | "com.au"
            | "net.au"
            | "org.au"
            | "com.bd"
            | "net.bd"
            | "org.bd"
            | "gov.bd"
            | "co.jp"
            | "or.jp"
            | "ne.jp"
            | "co.in"
            | "org.in"
            | "com.br"
            | "com.sg"
            | "co.nz"
            | "co.za"
            | "com.mx"
            | "com.tr"
            | "com.cn"
            | "com.hk"
            | "com.tw"
    );
    let keep = if is_two_label_tld && labels.len() >= 3 {
        3
    } else {
        2
    };
    labels[labels.len() - keep..].join(".")
}

/// Check identifier alignment per RFC 7489 §3.1.
pub fn domains_aligned(header_from_domain: &str, auth_domain: &str, mode: AlignmentMode) -> bool {
    let a = header_from_domain
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let b = auth_domain.trim_end_matches('.').to_ascii_lowercase();
    match mode {
        AlignmentMode::Strict => a == b,
        AlignmentMode::Relaxed => organizational_domain(&a) == organizational_domain(&b),
    }
}

/// Parse a v=DMARC1 TXT record string.
pub fn parse_dmarc_record(txt: &str) -> Option<DmarcRecord> {
    let mut version_ok = false;
    let mut policy: Option<DmarcPolicy> = None;
    let mut subdomain_policy: Option<DmarcPolicy> = None;
    let mut adkim = AlignmentMode::Relaxed;
    let mut aspf = AlignmentMode::Relaxed;
    let mut pct: u8 = 100;
    let mut rua = Vec::new();
    let mut ruf = Vec::new();

    for part in txt.split(';') {
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        match key.as_str() {
            "v" => version_ok = val.eq_ignore_ascii_case("DMARC1"),
            "p" => policy = DmarcPolicy::parse(val),
            "sp" => subdomain_policy = DmarcPolicy::parse(val),
            "adkim" => adkim = AlignmentMode::parse(val),
            "aspf" => aspf = AlignmentMode::parse(val),
            "pct" => {
                if let Ok(n) = val.parse::<u8>() {
                    pct = n.min(100);
                }
            }
            "rua" => {
                rua = val
                    .split(',')
                    .map(|u| u.trim().to_string())
                    .filter(|u| !u.is_empty())
                    .collect();
            }
            "ruf" => {
                ruf = val
                    .split(',')
                    .map(|u| u.trim().to_string())
                    .filter(|u| !u.is_empty())
                    .collect();
            }
            _ => {}
        }
    }

    if !version_ok {
        return None;
    }

    Some(DmarcRecord {
        policy: policy?,
        subdomain_policy,
        adkim,
        aspf,
        pct,
        rua,
        ruf,
    })
}

/// Evaluate DMARC (RFC 7489) against _dmarc.<from_domain> with organizational domain fallback.
pub async fn evaluate_dmarc(
    dns: &dyn DnsResolver,
    from_domain: &str,
    spf_domain: Option<&str>,
    spf_result: SpfResult,
    dkim_results: &[DkimResult],
    source_ip: Option<IpAddr>,
    emit_rua: bool,
) -> DmarcEvaluation {
    let from_lc = from_domain.trim_end_matches('.').to_ascii_lowercase();
    let org_dom = organizational_domain(&from_lc);

    let mut found_record: Option<DmarcRecord> = None;
    let mut used_org_fallback = false;

    if let Ok(txts) = dns.lookup_txt(&format!("_dmarc.{from_lc}")).await {
        for txt in txts {
            if let Some(rec) = parse_dmarc_record(&txt) {
                found_record = Some(rec);
                break;
            }
        }
    }

    if found_record.is_none() && org_dom != from_lc {
        if let Ok(txts) = dns.lookup_txt(&format!("_dmarc.{org_dom}")).await {
            for txt in txts {
                if let Some(rec) = parse_dmarc_record(&txt) {
                    found_record = Some(rec);
                    used_org_fallback = true;
                    break;
                }
            }
        }
    }

    let Some(record) = found_record else {
        return DmarcEvaluation {
            pass: false,
            policy: DmarcPolicy::None,
            applied_policy: DmarcPolicy::None,
            spf_aligned: false,
            dkim_aligned: false,
            org_domain: org_dom,
            record: None,
            rua_event: None,
        };
    };

    let spf_aligned = spf_result == SpfResult::Pass
        && spf_domain.is_some_and(|sd| domains_aligned(&from_lc, sd, record.aspf));

    let dkim_aligned = dkim_results.iter().any(|r| {
        r.status == DkimStatus::Pass && domains_aligned(&from_lc, &r.domain, record.adkim)
    });

    let pass = spf_aligned || dkim_aligned;
    let effective_policy = if used_org_fallback {
        record.subdomain_policy.unwrap_or(record.policy)
    } else {
        record.policy
    };

    let applied_policy = if pass {
        DmarcPolicy::None
    } else {
        effective_policy
    };

    let rua_event = if emit_rua && !record.rua.is_empty() {
        Some(DmarcRuaEvent {
            from_domain: from_lc,
            org_domain: org_dom.clone(),
            source_ip,
            disposition: applied_policy,
            dmarc_pass: pass,
            spf_result,
            spf_aligned,
            dkim_aligned,
            rua_uris: record.rua.clone(),
            timestamp_unix: crate::dkim::unix_now(),
        })
    } else {
        None
    };

    DmarcEvaluation {
        pass,
        policy: effective_policy,
        applied_policy,
        spf_aligned,
        dkim_aligned,
        org_domain: org_dom,
        record: Some(record),
        rua_event,
    }
}

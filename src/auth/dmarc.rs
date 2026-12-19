//! DMARC (RFC 7489) policy lookup, Public Suffix List organizational domain matching,
//! strict & relaxed SPF/DKIM alignment, `sp=` subdomain policy, `pct=` sampling,
//! and RFC 7489 XML aggregate RUA report generation.

use std::collections::BTreeMap;
use std::io::Write;
use std::net::IpAddr;

use flate2::write::GzEncoder;
use flate2::Compression;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::auth::dkim::{DkimResult, DkimStatus};
use crate::auth::dns::DnsResolver;
use crate::auth::spf::SpfResult;

/// DMARC policy (p= / sp=).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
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

    /// Lowercase RFC 7489 string value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Quarantine => "quarantine",
            Self::Reject => "reject",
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

    /// Single-letter RFC 7489 XML representation (`"s"` or `"r"`).
    pub fn as_short_str(self) -> &'static str {
        match self {
            Self::Strict => "s",
            Self::Relaxed => "r",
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
    pub sampled_out: bool,
    pub spf_aligned: bool,
    pub dkim_aligned: bool,
    pub org_domain: String,
    pub record: Option<DmarcRecord>,
    pub rua_event: Option<DmarcRuaEvent>,
}

/// Metadata identifying the reporting organization in an RFC 7489 aggregate XML report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuaReportMetadata {
    pub org_name: String,
    pub email: String,
    pub report_id: String,
    pub begin_unix: u64,
    pub end_unix: u64,
}

/// Multi-label public suffixes (ICANN + major private hosting suffixes) for RFC 7489 §3.2 PSL matching.
const TWO_LABEL_PUBLIC_SUFFIXES: &[&str] = &[
    // United Kingdom
    "co.uk",
    "org.uk",
    "ac.uk",
    "gov.uk",
    "me.uk",
    "net.uk",
    "ltd.uk",
    "plc.uk",
    "sch.uk",
    // Australia & New Zealand
    "com.au",
    "net.au",
    "org.au",
    "edu.au",
    "gov.au",
    "asn.au",
    "id.au",
    "co.nz",
    "net.nz",
    "org.nz",
    "govt.nz",
    "ac.nz",
    "gen.nz",
    "geek.nz",
    // Bangladesh & South Asia
    "com.bd",
    "net.bd",
    "org.bd",
    "gov.bd",
    "edu.bd",
    "ac.bd",
    "mil.bd",
    "co.in",
    "net.in",
    "org.in",
    "gov.in",
    "ac.in",
    "edu.in",
    "res.in",
    "firm.in",
    "com.pk",
    "net.pk",
    "org.pk",
    "gov.pk",
    "edu.pk",
    "com.lk",
    "org.lk",
    "gov.lk",
    "edu.lk",
    "com.np",
    "org.np",
    "gov.np",
    "edu.np",
    // East & Southeast Asia
    "co.jp",
    "or.jp",
    "ne.jp",
    "ac.jp",
    "go.jp",
    "ed.jp",
    "gr.jp",
    "lg.jp",
    "co.kr",
    "or.kr",
    "ne.kr",
    "go.kr",
    "ac.kr",
    "re.kr",
    "com.cn",
    "net.cn",
    "org.cn",
    "gov.cn",
    "edu.cn",
    "ac.cn",
    "com.hk",
    "org.hk",
    "gov.hk",
    "edu.hk",
    "net.hk",
    "com.tw",
    "org.tw",
    "gov.tw",
    "edu.tw",
    "net.tw",
    "com.sg",
    "org.sg",
    "gov.sg",
    "edu.sg",
    "net.sg",
    "com.my",
    "org.my",
    "gov.my",
    "edu.my",
    "net.my",
    "co.th",
    "or.th",
    "go.th",
    "ac.th",
    "in.th",
    "com.vn",
    "org.vn",
    "gov.vn",
    "edu.vn",
    "net.vn",
    "co.id",
    "or.id",
    "go.id",
    "ac.id",
    "web.id",
    "my.id",
    "com.ph",
    "org.ph",
    "gov.ph",
    "edu.ph",
    "net.ph",
    // Americas
    "com.br",
    "net.br",
    "org.br",
    "gov.br",
    "edu.br",
    "ind.br",
    "inf.br",
    "com.mx",
    "org.mx",
    "gob.mx",
    "edu.mx",
    "net.mx",
    "com.ar",
    "org.ar",
    "gob.ar",
    "edu.ar",
    "net.ar",
    "com.co",
    "org.co",
    "gov.co",
    "edu.co",
    "net.co",
    "com.pe",
    "org.pe",
    "gob.pe",
    "edu.pe",
    "com.ve",
    "org.ve",
    "gob.ve",
    "com.uy",
    "org.uy",
    "gub.uy",
    // Europe, Middle East & Africa
    "co.za",
    "org.za",
    "gov.za",
    "ac.za",
    "net.za",
    "web.za",
    "co.il",
    "org.il",
    "gov.il",
    "ac.il",
    "net.il",
    "com.tr",
    "org.tr",
    "gov.tr",
    "edu.tr",
    "net.tr",
    "gen.tr",
    "biz.tr",
    "com.ua",
    "org.ua",
    "gov.ua",
    "edu.ua",
    "net.ua",
    "kiev.ua",
    "com.pl",
    "org.pl",
    "gov.pl",
    "edu.pl",
    "net.pl",
    "waw.pl",
    "com.es",
    "org.es",
    "gob.es",
    "edu.es",
    "nom.es",
    "asso.fr",
    "com.fr",
    "gouv.fr",
    "tm.fr",
    "co.at",
    "or.at",
    "gv.at",
    "ac.at",
    "com.pt",
    "org.pt",
    "gov.pt",
    "edu.pt",
    "com.gr",
    "org.gr",
    "gov.gr",
    "edu.gr",
    "net.gr",
    "com.eg",
    "org.eg",
    "gov.eg",
    "edu.eg",
    "com.ng",
    "org.ng",
    "gov.ng",
    "edu.ng",
    "co.ke",
    "or.ke",
    "go.ke",
    "ac.ke",
    "com.sa",
    "org.sa",
    "gov.sa",
    "edu.sa",
    "net.sa",
    "co.ae",
    "org.ae",
    "gov.ae",
    "ac.ae",
    "net.ae",
    // Well-known private PSL multi-tenant suffixes
    "github.io",
    "gitlab.io",
    "pages.dev",
    "workers.dev",
    "herokuapp.com",
    "appspot.com",
    "cloudfront.net",
    "azurewebsites.net",
    "s3.amazonaws.com",
];

const THREE_LABEL_PUBLIC_SUFFIXES: &[&str] = &[
    "uk.co.uk",
    "pvt.k12.ma.us",
    "compute.amazonaws.com",
    "s3-website.amazonaws.com",
];

/// Extract the organizational domain (eTLD+1) per RFC 7489 §3.2 using Public Suffix List matching.
pub fn organizational_domain(domain: &str) -> String {
    let clean = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = clean.split('.').filter(|l| !l.is_empty()).collect();
    if labels.len() <= 2 {
        return labels.join(".");
    }

    if labels.len() >= 4 {
        let last_three = format!(
            "{}.{}.{}",
            labels[labels.len() - 3],
            labels[labels.len() - 2],
            labels[labels.len() - 1]
        );
        if THREE_LABEL_PUBLIC_SUFFIXES.contains(&last_three.as_str()) {
            return labels[labels.len() - 4..].join(".");
        }
    }

    let last_two = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
    let keep = if TWO_LABEL_PUBLIC_SUFFIXES.contains(&last_two.as_str()) && labels.len() >= 3 {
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

/// Apply RFC 7489 §6.6.4 `pct=` sampling downgrade when `sample_bucket >= pct`.
///
/// `sample_bucket` is in `0..100`. If `pct == 100`, policy is never downgraded.
/// If sampled out (`sample_bucket >= pct`):
/// - `Reject` downgrades to `Quarantine`
/// - `Quarantine` downgrades to `None`
/// - `None` remains `None`
pub fn apply_pct_sampling(policy: DmarcPolicy, pct: u8, sample_bucket: u8) -> (DmarcPolicy, bool) {
    if pct >= 100 || policy == DmarcPolicy::None {
        return (policy, false);
    }
    if sample_bucket < pct {
        return (policy, false);
    }
    let downgraded = match policy {
        DmarcPolicy::Reject => DmarcPolicy::Quarantine,
        DmarcPolicy::Quarantine | DmarcPolicy::None => DmarcPolicy::None,
    };
    (downgraded, true)
}

fn compute_sample_bucket(from_domain: &str, source_ip: Option<IpAddr>, timestamp_unix: u64) -> u8 {
    let mut hasher = Sha256::new();
    hasher.update(from_domain.as_bytes());
    if let Some(ip) = source_ip {
        hasher.update(ip.to_string().as_bytes());
    }
    hasher.update(timestamp_unix.to_be_bytes());
    let digest = hasher.finalize();
    digest[0] % 100
}

/// Evaluate DMARC (RFC 7489) against _dmarc.<from_domain> with organizational domain fallback,
/// `sp=` subdomain policy, and `pct=` sampling.
pub async fn evaluate_dmarc(
    dns: &dyn DnsResolver,
    from_domain: &str,
    spf_domain: Option<&str>,
    spf_result: SpfResult,
    dkim_results: &[DkimResult],
    source_ip: Option<IpAddr>,
    emit_rua: bool,
) -> DmarcEvaluation {
    let now = crate::auth::dkim::unix_now();
    let bucket = compute_sample_bucket(from_domain, source_ip, now);
    evaluate_dmarc_with_sample(
        dns,
        from_domain,
        spf_domain,
        spf_result,
        dkim_results,
        source_ip,
        emit_rua,
        bucket,
    )
    .await
}

/// Evaluate DMARC (RFC 7489) using an explicit deterministic `sample_bucket` (`0..100`) for `pct=` sampling.
#[allow(clippy::too_many_arguments)]
pub async fn evaluate_dmarc_with_sample(
    dns: &dyn DnsResolver,
    from_domain: &str,
    spf_domain: Option<&str>,
    spf_result: SpfResult,
    dkim_results: &[DkimResult],
    source_ip: Option<IpAddr>,
    emit_rua: bool,
    sample_bucket: u8,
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
            sampled_out: false,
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
    let effective_policy = if used_org_fallback || org_dom != from_lc {
        record.subdomain_policy.unwrap_or(record.policy)
    } else {
        record.policy
    };

    let (applied_policy, sampled_out) = if pass {
        (DmarcPolicy::None, false)
    } else {
        apply_pct_sampling(effective_policy, record.pct, sample_bucket % 100)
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
            timestamp_unix: crate::auth::dkim::unix_now(),
        })
    } else {
        None
    };

    DmarcEvaluation {
        pass,
        policy: effective_policy,
        applied_policy,
        sampled_out,
        spf_aligned,
        dkim_aligned,
        org_domain: org_dom,
        record: Some(record),
        rua_event,
    }
}

fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn spf_result_xml(res: SpfResult) -> &'static str {
    match res {
        SpfResult::Pass => "pass",
        SpfResult::Fail => "fail",
        SpfResult::SoftFail => "softfail",
        SpfResult::Neutral => "neutral",
        SpfResult::TempError => "temperror",
        SpfResult::PermError => "permerror",
        SpfResult::None => "none",
    }
}

/// Generate an RFC 7489 §7.2 compliant DMARC aggregate XML report (`<feedback>`)
/// by aggregating `events` by `(source_ip, disposition, dkim_aligned, spf_aligned, from_domain)`.
pub fn generate_rua_aggregate_xml(
    metadata: &RuaReportMetadata,
    published_domain: &str,
    published_policy: &DmarcRecord,
    events: &[DmarcRuaEvent],
) -> String {
    use std::fmt::Write as _;

    #[derive(PartialEq, Eq, PartialOrd, Ord)]
    struct RowKey {
        source_ip: String,
        disposition: DmarcPolicy,
        dkim_aligned: bool,
        spf_aligned: bool,
        from_domain: String,
        spf_xml: &'static str,
    }

    let mut counts: BTreeMap<RowKey, u64> = BTreeMap::new();
    for evt in events {
        let key = RowKey {
            source_ip: evt
                .source_ip
                .map_or_else(|| "0.0.0.0".to_string(), |ip| ip.to_string()),
            disposition: evt.disposition,
            dkim_aligned: evt.dkim_aligned,
            spf_aligned: evt.spf_aligned,
            from_domain: evt.from_domain.clone(),
            spf_xml: spf_result_xml(evt.spf_result),
        };
        *counts.entry(key).or_insert(0) += 1;
    }

    let sp = published_policy
        .subdomain_policy
        .unwrap_or(published_policy.policy);

    let mut xml = String::with_capacity(1024 + counts.len() * 384);
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    xml.push_str("<feedback>\n");
    xml.push_str("  <report_metadata>\n");
    let _ = writeln!(
        xml,
        "    <org_name>{}</org_name>",
        xml_escape(&metadata.org_name)
    );
    let _ = writeln!(xml, "    <email>{}</email>", xml_escape(&metadata.email));
    let _ = writeln!(
        xml,
        "    <report_id>{}</report_id>",
        xml_escape(&metadata.report_id)
    );
    xml.push_str("    <date_range>\n");
    let _ = writeln!(xml, "      <begin>{}</begin>", metadata.begin_unix);
    let _ = writeln!(xml, "      <end>{}</end>", metadata.end_unix);
    xml.push_str("    </date_range>\n");
    xml.push_str("  </report_metadata>\n");

    xml.push_str("  <policy_published>\n");
    let _ = writeln!(xml, "    <domain>{}</domain>", xml_escape(published_domain));
    let _ = writeln!(
        xml,
        "    <adkim>{}</adkim>",
        published_policy.adkim.as_short_str()
    );
    let _ = writeln!(
        xml,
        "    <aspf>{}</aspf>",
        published_policy.aspf.as_short_str()
    );
    let _ = writeln!(xml, "    <p>{}</p>", published_policy.policy.as_str());
    let _ = writeln!(xml, "    <sp>{}</sp>", sp.as_str());
    let _ = writeln!(xml, "    <pct>{}</pct>", published_policy.pct);
    xml.push_str("  </policy_published>\n");

    for (key, count) in counts {
        let dkim_eval = if key.dkim_aligned { "pass" } else { "fail" };
        let spf_eval = if key.spf_aligned { "pass" } else { "fail" };
        xml.push_str("  <record>\n");
        xml.push_str("    <row>\n");
        let _ = writeln!(
            xml,
            "      <source_ip>{}</source_ip>",
            xml_escape(&key.source_ip)
        );
        let _ = writeln!(xml, "      <count>{count}</count>");
        xml.push_str("      <policy_evaluated>\n");
        let _ = writeln!(
            xml,
            "        <disposition>{}</disposition>",
            key.disposition.as_str()
        );
        let _ = writeln!(xml, "        <dkim>{dkim_eval}</dkim>");
        let _ = writeln!(xml, "        <spf>{spf_eval}</spf>");
        xml.push_str("      </policy_evaluated>\n");
        xml.push_str("    </row>\n");
        xml.push_str("    <identifiers>\n");
        let _ = writeln!(
            xml,
            "      <header_from>{}</header_from>",
            xml_escape(&key.from_domain)
        );
        xml.push_str("    </identifiers>\n");
        xml.push_str("    <auth_results>\n");
        xml.push_str("      <dkim>\n");
        let _ = writeln!(
            xml,
            "        <domain>{}</domain>",
            xml_escape(&key.from_domain)
        );
        let _ = writeln!(xml, "        <result>{dkim_eval}</result>");
        xml.push_str("      </dkim>\n");
        xml.push_str("      <spf>\n");
        let _ = writeln!(
            xml,
            "        <domain>{}</domain>",
            xml_escape(&key.from_domain)
        );
        let _ = writeln!(xml, "        <result>{}</result>", key.spf_xml);
        xml.push_str("      </spf>\n");
        xml.push_str("    </auth_results>\n");
        xml.push_str("  </record>\n");
    }

    xml.push_str("</feedback>\n");
    xml
}

/// Generate a gzip-compressed RFC 7489 DMARC aggregate XML report ready for SMTP attachment delivery.
pub fn generate_rua_aggregate_xml_gz(
    metadata: &RuaReportMetadata,
    published_domain: &str,
    published_policy: &DmarcRecord,
    events: &[DmarcRuaEvent],
) -> Result<Vec<u8>, std::io::Error> {
    let xml = generate_rua_aggregate_xml(metadata, published_domain, published_policy, events);
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(xml.as_bytes())?;
    encoder.finish()
}

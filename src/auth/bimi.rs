//! BIMI (Brand Indicators for Message Identification, draft-ietf-brand-indicators-for-message-identification).
//!
//! Performs DNS `<selector>._bimi.<domain>` TXT lookup with organizational domain fallback,
//! enforces DMARC `p=quarantine|reject` + `pct=100` preconditions, validates HTTPS SVG Tiny PS
//! indicator URLs and VMC authority URLs, and emits `bimi=pass|none|fail` results.

use serde::{Deserialize, Serialize};

use crate::auth::dmarc::{organizational_domain, DmarcEvaluation, DmarcPolicy};
use crate::auth::dns::DnsResolver;

/// Default BIMI selector when no `BIMI-Selector` header is present.
pub const DEFAULT_BIMI_SELECTOR: &str = "default";

/// BIMI evaluation status (aligned with RFC 8601 Authentication-Results `bimi=`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BimiStatus {
    /// Valid BIMI record found and DMARC enforcement precondition satisfied.
    Pass,
    /// No BIMI record found or sender did not publish one.
    None,
    /// BIMI record is malformed, fails URL/VMC validation, or requires VMC without `a=`.
    Fail,
    /// Domain explicitly declined BIMI (`v=BIMI1; l=; a=;`).
    Declined,
    /// DMARC did not pass with an enforcing policy (`quarantine`/`reject` at `pct=100`).
    Skipped,
    /// Transient DNS lookup failure.
    TempError,
}

impl BimiStatus {
    /// RFC 8601 `Authentication-Results` method result token.
    pub fn as_auth_result(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::None => "none",
            Self::Fail => "fail",
            Self::Declined => "declined",
            Self::Skipped => "skipped",
            Self::TempError => "temperror",
        }
    }
}

/// Parsed `v=BIMI1` TXT record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BimiRecord {
    pub logo_url: Option<String>,
    pub authority_url: Option<String>,
    pub declined: bool,
}

/// Complete BIMI evaluation outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BimiEvaluation {
    pub status: BimiStatus,
    pub domain: String,
    pub selector: String,
    pub record: Option<BimiRecord>,
    pub reason: Option<String>,
}

/// Extract a custom selector from a `BIMI-Selector: v=BIMI1; s=<selector>` header value.
pub fn parse_bimi_selector_header(header_value: &str) -> Option<String> {
    let mut version_ok = false;
    let mut selector: Option<String> = None;

    for part in header_value.split(';') {
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        match key.as_str() {
            "v" => version_ok = val.eq_ignore_ascii_case("BIMI1"),
            "s" if !val.is_empty()
                && val
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') =>
            {
                selector = Some(val.to_ascii_lowercase());
            }
            _ => {}
        }
    }

    if version_ok {
        selector
    } else {
        None
    }
}

/// Parse a `v=BIMI1` DNS TXT record string.
pub fn parse_bimi_record(txt: &str) -> Option<BimiRecord> {
    let mut version_ok = false;
    let mut saw_l = false;
    let mut logo_url: Option<String> = None;
    let mut authority_url: Option<String> = None;

    for part in txt.split(';') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        match key.as_str() {
            "v" => version_ok = val.eq_ignore_ascii_case("BIMI1"),
            "l" => {
                saw_l = true;
                if !val.is_empty() {
                    logo_url = Some(val.to_string());
                }
            }
            "a" if !val.is_empty() && !val.eq_ignore_ascii_case("self") => {
                authority_url = Some(val.to_string());
            }
            _ => {}
        }
    }

    if !version_ok {
        return None;
    }

    let declined = saw_l && logo_url.is_none() && authority_url.is_none();
    Some(BimiRecord {
        logo_url,
        authority_url,
        declined,
    })
}

/// Validate a BIMI HTTPS indicator or VMC URL (rejecting non-HTTPS, localhost/IP literals, and wrong extensions).
pub fn validate_bimi_url(url: &str, expected_extension: &str) -> Result<(), String> {
    let lower = url.trim().to_ascii_lowercase();
    let Some(rest) = lower.strip_prefix("https://") else {
        return Err("BIMI URL must use https:// scheme".into());
    };
    let host_and_path = rest.split(['?', '#']).next().unwrap_or(rest);
    let Some((host_port, path)) = host_and_path.split_once('/') else {
        return Err("BIMI URL must include a resource path".into());
    };
    let host = host_port.split(':').next().unwrap_or("");
    if host.is_empty()
        || !host.contains('.')
        || host == "localhost"
        || std::path::Path::new(host).extension().is_some_and(|ext| {
            ext.eq_ignore_ascii_case("local") || ext.eq_ignore_ascii_case("internal")
        })
        || host.parse::<std::net::IpAddr>().is_ok()
    {
        return Err(format!(
            "BIMI URL host '{host}' is not a valid public domain"
        ));
    }
    if !path.ends_with(expected_extension) {
        return Err(format!(
            "BIMI URL path '/{path}' must end with {expected_extension}"
        ));
    }
    Ok(())
}

/// Validate an SVG payload against the SVG Tiny PS (Portable/Secure) profile required by BIMI.
pub fn validate_svg_tiny_ps(svg: &str) -> Result<(), String> {
    let lower = svg.to_ascii_lowercase();
    if !lower.contains("<svg") {
        return Err("missing <svg> root element".into());
    }
    if !lower.contains("baseprofile=\"tiny-ps\"") && !lower.contains("baseprofile='tiny-ps'") {
        return Err("SVG must declare baseProfile=\"tiny-ps\"".into());
    }
    if !lower.contains("version=\"1.2\"") && !lower.contains("version='1.2'") {
        return Err("SVG Tiny PS requires version=\"1.2\"".into());
    }
    if !lower.contains("<title") {
        return Err("SVG Tiny PS requires a <title> element".into());
    }
    for forbidden in [
        "<script",
        "javascript:",
        "onload=",
        "onclick=",
        "onerror=",
        "<foreignobject",
        "<iframe",
        "xlink:href=\"http",
        "href=\"http",
    ] {
        if lower.contains(forbidden) {
            return Err(format!(
                "SVG contains forbidden active/external construct: {forbidden}"
            ));
        }
    }
    Ok(())
}

/// Check whether a `DmarcEvaluation` satisfies BIMI's DMARC enforcement precondition:
/// DMARC passed AND effective policy is `quarantine` or `reject` AND `pct == 100`.
pub fn dmarc_meets_bimi_precondition(dmarc: &DmarcEvaluation) -> bool {
    if !dmarc.pass {
        return false;
    }
    let Some(rec) = &dmarc.record else {
        return false;
    };
    let enforcing_policy = matches!(dmarc.policy, DmarcPolicy::Quarantine | DmarcPolicy::Reject);
    enforcing_policy && rec.pct == 100
}

/// Evaluate BIMI for `from_domain` given the message's `DmarcEvaluation`.
pub async fn evaluate_bimi(
    dns: &dyn DnsResolver,
    from_domain: &str,
    selector: Option<&str>,
    dmarc: &DmarcEvaluation,
    require_vmc: bool,
) -> BimiEvaluation {
    let from_lc = from_domain.trim_end_matches('.').to_ascii_lowercase();
    let sel = selector
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_BIMI_SELECTOR.to_string());

    if !dmarc_meets_bimi_precondition(dmarc) {
        return BimiEvaluation {
            status: BimiStatus::Skipped,
            domain: from_lc,
            selector: sel,
            record: None,
            reason: Some(
                "DMARC enforcement precondition (pass + quarantine/reject + pct=100) not met"
                    .into(),
            ),
        };
    }

    let org_dom = organizational_domain(&from_lc);
    let primary_query = format!("{sel}._bimi.{from_lc}");
    let mut found_record: Option<BimiRecord> = None;
    let mut query_domain = from_lc.clone();

    match dns.lookup_txt(&primary_query).await {
        Ok(txts) => {
            for txt in txts {
                if let Some(rec) = parse_bimi_record(&txt) {
                    found_record = Some(rec);
                    break;
                }
            }
        }
        Err(err) => {
            return BimiEvaluation {
                status: BimiStatus::TempError,
                domain: from_lc,
                selector: sel,
                record: None,
                reason: Some(format!("DNS lookup error: {err}")),
            };
        }
    }

    // Fallback to default._bimi.<org_domain> per BIMI specification §4.2
    if found_record.is_none() && (org_dom != from_lc || sel != DEFAULT_BIMI_SELECTOR) {
        let fallback_query = format!("{DEFAULT_BIMI_SELECTOR}._bimi.{org_dom}");
        match dns.lookup_txt(&fallback_query).await {
            Ok(txts) => {
                for txt in txts {
                    if let Some(rec) = parse_bimi_record(&txt) {
                        found_record = Some(rec);
                        query_domain.clone_from(&org_dom);
                        break;
                    }
                }
            }
            Err(err) => {
                return BimiEvaluation {
                    status: BimiStatus::TempError,
                    domain: org_dom,
                    selector: DEFAULT_BIMI_SELECTOR.to_string(),
                    record: None,
                    reason: Some(format!("DNS fallback lookup error: {err}")),
                };
            }
        }
    }

    let Some(record) = found_record else {
        return BimiEvaluation {
            status: BimiStatus::None,
            domain: from_lc,
            selector: sel,
            record: None,
            reason: None,
        };
    };

    if record.declined {
        return BimiEvaluation {
            status: BimiStatus::Declined,
            domain: query_domain,
            selector: sel,
            record: Some(record),
            reason: Some("Domain explicitly declined BIMI".into()),
        };
    }

    let Some(logo) = record.logo_url.as_deref() else {
        return BimiEvaluation {
            status: BimiStatus::Fail,
            domain: query_domain,
            selector: sel,
            record: Some(record),
            reason: Some("BIMI record missing l= indicator URL".into()),
        };
    };

    if let Err(err) = validate_bimi_url(logo, ".svg") {
        return BimiEvaluation {
            status: BimiStatus::Fail,
            domain: query_domain,
            selector: sel,
            record: Some(record),
            reason: Some(err),
        };
    }

    if let Some(auth) = record.authority_url.as_deref() {
        if let Err(err) = validate_bimi_url(auth, ".pem") {
            return BimiEvaluation {
                status: BimiStatus::Fail,
                domain: query_domain,
                selector: sel,
                record: Some(record),
                reason: Some(err),
            };
        }
    } else if require_vmc {
        return BimiEvaluation {
            status: BimiStatus::Fail,
            domain: query_domain,
            selector: sel,
            record: Some(record),
            reason: Some("VMC authority (a=) required by policy but absent".into()),
        };
    }

    BimiEvaluation {
        status: BimiStatus::Pass,
        domain: query_domain,
        selector: sel,
        record: Some(record),
        reason: None,
    }
}

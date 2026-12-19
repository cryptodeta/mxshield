//! ARC (Authenticated Received Chain, RFC 8617) chain parser and cryptographic verifier.

use std::collections::BTreeMap;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde::{Deserialize, Serialize};

use crate::auth::dkim::{
    body_hash, canonicalize_header, fetch_key, header_hash_input, parse_canon, parse_tag_list,
    select_headers, split_message, strip_b_value, verify_signature, Canonicalization,
    DkimSigningKey, RawHeader, SigningAlgorithm,
};
use crate::auth::dns::DnsResolver;

/// Maximum ARC instance count per RFC 8617 §4.1.
pub const MAX_ARC_INSTANCES: usize = 50;

/// RFC 8617 ARC chain validation status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ArcResult {
    Pass,
    Fail,
    None,
}

#[derive(Debug)]
struct ArcSet<'a> {
    aar: Option<&'a RawHeader>,
    ams: Option<&'a RawHeader>,
    seal: Option<&'a RawHeader>,
}

fn tag<'a>(tags: &'a [(String, String)], name: &str) -> Option<&'a str> {
    tags.iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

fn parse_instance(value: &str) -> Option<usize> {
    let tags = parse_tag_list(value);
    tag(&tags, "i")?.parse::<usize>().ok()
}

/// Verify the ARC (RFC 8617) chain present in a raw RFC 5322 message.
pub async fn verify_arc(dns: &dyn DnsResolver, raw: &[u8]) -> ArcResult {
    let (headers, body) = split_message(raw);
    let mut sets: BTreeMap<usize, ArcSet<'_>> = BTreeMap::new();

    for h in &headers {
        let kind = if h.is("ARC-Authentication-Results") {
            0
        } else if h.is("ARC-Message-Signature") {
            1
        } else if h.is("ARC-Seal") {
            2
        } else {
            continue;
        };

        let Some(inst) = parse_instance(&h.value) else {
            return ArcResult::Fail;
        };
        if inst == 0 || inst > MAX_ARC_INSTANCES {
            return ArcResult::Fail;
        }
        let entry = sets.entry(inst).or_insert(ArcSet {
            aar: None,
            ams: None,
            seal: None,
        });
        match kind {
            0 => {
                if entry.aar.is_some() {
                    return ArcResult::Fail;
                }
                entry.aar = Some(h);
            }
            1 => {
                if entry.ams.is_some() {
                    return ArcResult::Fail;
                }
                entry.ams = Some(h);
            }
            2 => {
                if entry.seal.is_some() {
                    return ArcResult::Fail;
                }
                entry.seal = Some(h);
            }
            _ => {}
        }
    }

    if sets.is_empty() {
        return ArcResult::None;
    }

    let max_i = sets.len();
    for i in 1..=max_i {
        let Some(set) = sets.get(&i) else {
            return ArcResult::Fail;
        };
        if set.aar.is_none() || set.ams.is_none() || set.seal.is_none() {
            return ArcResult::Fail;
        }
    }

    let Some(latest_ams) = sets.get(&max_i).and_then(|s| s.ams) else {
        return ArcResult::Fail;
    };
    if !verify_ams(dns, &headers, &body, latest_ams).await {
        return ArcResult::Fail;
    }

    for i in 1..=max_i {
        let Some(seal) = sets.get(&i).and_then(|s| s.seal) else {
            return ArcResult::Fail;
        };
        let tags = parse_tag_list(&seal.value);
        let cv = tag(&tags, "cv").unwrap_or("").to_ascii_lowercase();
        if i == 1 && cv != "none" {
            return ArcResult::Fail;
        }
        if i > 1 && cv != "pass" {
            return ArcResult::Fail;
        }
        if !verify_seal(dns, &sets, i, seal).await {
            return ArcResult::Fail;
        }
    }

    ArcResult::Pass
}

async fn verify_ams(
    dns: &dyn DnsResolver,
    headers: &[RawHeader],
    body: &[u8],
    ams: &RawHeader,
) -> bool {
    let tags = parse_tag_list(&ams.value);
    let (Some(d), Some(s), Some(a), Some(bh), Some(b), Some(h)) = (
        tag(&tags, "d"),
        tag(&tags, "s"),
        tag(&tags, "a"),
        tag(&tags, "bh"),
        tag(&tags, "b"),
        tag(&tags, "h"),
    ) else {
        return false;
    };
    let Some(alg) = SigningAlgorithm::parse(a) else {
        return false;
    };
    let Some((hc, bc)) = parse_canon(tag(&tags, "c")) else {
        return false;
    };
    let Ok(computed_bh) = body_hash(body, bc, None) else {
        return false;
    };
    if computed_bh != bh {
        return false;
    }
    let Ok(sig_bytes) = B64.decode(b) else {
        return false;
    };
    let Ok(record) = fetch_key(dns, s, d).await else {
        return false;
    };
    let Some(key) = record.key else {
        return false;
    };
    let signed_names: Vec<String> = h
        .split(':')
        .map(|n| n.trim().to_string())
        .filter(|n| !n.is_empty())
        .collect();
    let selected = select_headers(headers, &signed_names, Some(ams));
    let data = header_hash_input(&selected, ams, hc);
    verify_signature(&key, alg, &data, &sig_bytes)
}

async fn verify_seal(
    dns: &dyn DnsResolver,
    sets: &BTreeMap<usize, ArcSet<'_>>,
    inst: usize,
    seal: &RawHeader,
) -> bool {
    let tags = parse_tag_list(&seal.value);
    let (Some(d), Some(s), Some(a), Some(b)) = (
        tag(&tags, "d"),
        tag(&tags, "s"),
        tag(&tags, "a"),
        tag(&tags, "b"),
    ) else {
        return false;
    };
    let Some(alg) = SigningAlgorithm::parse(a) else {
        return false;
    };
    let Ok(sig_bytes) = B64.decode(b) else {
        return false;
    };
    let Ok(record) = fetch_key(dns, s, d).await else {
        return false;
    };
    let Some(key) = record.key else {
        return false;
    };

    let data = arc_seal_hash_input(sets, inst, seal);
    verify_signature(&key, alg, &data, &sig_bytes)
}

fn arc_seal_hash_input(
    sets: &BTreeMap<usize, ArcSet<'_>>,
    inst: usize,
    current_seal: &RawHeader,
) -> Vec<u8> {
    let mut data = String::new();
    for k in 1..=inst {
        if let Some(set) = sets.get(&k) {
            if let Some(aar) = set.aar {
                data.push_str(&canonicalize_header(aar, Canonicalization::Relaxed));
            }
            if let Some(ams) = set.ams {
                data.push_str(&canonicalize_header(ams, Canonicalization::Relaxed));
            }
            if k < inst {
                if let Some(prev_seal) = set.seal {
                    data.push_str(&canonicalize_header(prev_seal, Canonicalization::Relaxed));
                }
            }
        }
    }
    let stripped = RawHeader {
        name: current_seal.name.clone(),
        value: strip_b_value(&current_seal.value),
    };
    let canon = canonicalize_header(&stripped, Canonicalization::Relaxed);
    data.push_str(canon.trim_end_matches("\r\n"));
    data.into_bytes()
}

/// Sign and prepend an ARC set (i=1, cv=none) to a message (useful for relays and tests).
pub fn sign_arc_set(
    raw: &[u8],
    domain: &str,
    selector: &str,
    auth_results: &str,
    key: &DkimSigningKey,
    now: u64,
) -> Result<Vec<u8>, String> {
    let (headers, body) = split_message(raw);
    let bh = body_hash(&body, Canonicalization::Relaxed, None).map_err(str::to_string)?;
    let signed_headers = ["from", "to", "subject", "date", "message-id"];
    let present: Vec<String> = signed_headers
        .iter()
        .filter(|n| headers.iter().any(|h| h.is(n)))
        .map(|s| (*s).to_string())
        .collect();

    let aar = RawHeader {
        name: "ARC-Authentication-Results".into(),
        value: format!(" i=1; {domain}; {auth_results}"),
    };

    let mut ams_val = format!(
        " i=1; a={}; c=relaxed/relaxed; d={domain}; s={selector}; t={now}; h={}; bh={bh}; b=",
        key.algorithm().as_str(),
        present.join(":")
    );
    let ams_stub = RawHeader {
        name: "ARC-Message-Signature".into(),
        value: ams_val.clone(),
    };
    let selected = select_headers(&headers, &present, None);
    let ams_data = header_hash_input(&selected, &ams_stub, Canonicalization::Relaxed);
    ams_val.push_str(&B64.encode(key.sign(&ams_data)?));
    let ams = RawHeader {
        name: "ARC-Message-Signature".into(),
        value: ams_val,
    };

    let mut seal_val = format!(
        " i=1; a={}; t={now}; cv=none; d={domain}; s={selector}; b=",
        key.algorithm().as_str()
    );
    let seal_stub = RawHeader {
        name: "ARC-Seal".into(),
        value: seal_val.clone(),
    };
    let mut sets = BTreeMap::new();
    sets.insert(
        1,
        ArcSet {
            aar: Some(&aar),
            ams: Some(&ams),
            seal: Some(&seal_stub),
        },
    );
    let seal_data = arc_seal_hash_input(&sets, 1, &seal_stub);
    seal_val.push_str(&B64.encode(key.sign(&seal_data)?));

    let mut out = format!(
        "ARC-Seal:{seal_val}\r\nARC-Message-Signature:{}\r\nARC-Authentication-Results:{}\r\n",
        ams.value, aar.value
    )
    .into_bytes();
    out.extend_from_slice(raw);
    Ok(out)
}

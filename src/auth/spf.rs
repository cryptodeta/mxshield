use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;

use serde::{Deserialize, Serialize};

use crate::auth::dns::DnsResolver;

/// RFC 7208 strict maximum DNS-querying mechanisms/modifiers per evaluation.
pub const SPF_MAX_DNS_LOOKUPS: usize = 10;

/// RFC 7208 §4.6.4 maximum void (NXDOMAIN / empty) lookups before PermError.
pub const SPF_MAX_VOID_LOOKUPS: usize = 2;

/// RFC 7208 SPF evaluation result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SpfResult {
    Pass,
    Fail,
    SoftFail,
    Neutral,
    None,
    TempError,
    PermError,
}

/// Evaluation context carrying RFC 7208 macro values and lookup counters.
#[derive(Debug, Clone)]
struct SpfState {
    ip: IpAddr,
    sender: String,
    helo: String,
    dns_lookups: usize,
    void_lookups: usize,
}

impl SpfState {
    fn bump_dns_lookup(&mut self) -> Result<(), SpfResult> {
        self.dns_lookups += 1;
        if self.dns_lookups > SPF_MAX_DNS_LOOKUPS {
            return Err(SpfResult::PermError);
        }
        Ok(())
    }

    fn bump_void_lookup(&mut self) -> Result<(), SpfResult> {
        self.void_lookups += 1;
        if self.void_lookups > SPF_MAX_VOID_LOOKUPS {
            return Err(SpfResult::PermError);
        }
        Ok(())
    }
}

/// Evaluate SPF (RFC 7208) for a client IP and sender domain.
pub async fn evaluate_spf(dns: &dyn DnsResolver, ip: IpAddr, domain: &str) -> SpfResult {
    evaluate_spf_full(dns, ip, domain, &format!("postmaster@{domain}"), domain).await
}

/// Evaluate SPF (RFC 7208) with full envelope sender and HELO identity for macro expansion.
pub async fn evaluate_spf_full(
    dns: &dyn DnsResolver,
    ip: IpAddr,
    domain: &str,
    sender: &str,
    helo: &str,
) -> SpfResult {
    let mut state = SpfState {
        ip,
        sender: sender.to_string(),
        helo: helo.to_string(),
        dns_lookups: 0,
        void_lookups: 0,
    };
    eval_domain(dns, domain, &mut state).await
}

fn eval_domain<'a>(
    dns: &'a dyn DnsResolver,
    domain: &'a str,
    state: &'a mut SpfState,
) -> Pin<Box<dyn Future<Output = SpfResult> + Send + 'a>> {
    Box::pin(async move {
        let Ok(records) = dns.lookup_txt(domain).await else {
            return SpfResult::TempError;
        };

        let spf_records: Vec<&String> = records
            .iter()
            .filter(|r| {
                let lower = r.trim().to_ascii_lowercase();
                lower == "v=spf1" || lower.starts_with("v=spf1 ")
            })
            .collect();

        if spf_records.is_empty() {
            return SpfResult::None;
        }
        if spf_records.len() > 1 {
            // RFC 7208 §3.2: multiple SPF records -> PermError
            return SpfResult::PermError;
        }

        let spf = spf_records[0];
        let mut redirect_target: Option<String> = None;

        for raw_term in spf.split_whitespace().skip(1) {
            // Handle modifiers (redirect=, exp=)
            if let Some(target) = raw_term
                .strip_prefix("redirect=")
                .or_else(|| raw_term.strip_prefix("REDIRECT="))
            {
                if redirect_target.is_some() {
                    return SpfResult::PermError;
                }
                redirect_target = Some(expand_macros(target, domain, state));
                continue;
            }
            if raw_term.to_ascii_lowercase().starts_with("exp=") {
                continue;
            }

            let (qualifier, mech) = parse_qualifier(raw_term);
            let lower = mech.to_ascii_lowercase();

            if lower == "all" {
                return qualifier;
            } else if let Some(cidr) = strip_prefix_ci(mech, "ip4:") {
                if let IpAddr::V4(v4) = state.ip {
                    match match_ipv4_cidr(v4, cidr) {
                        Some(true) => return qualifier,
                        Some(false) => {}
                        None => return SpfResult::PermError,
                    }
                }
            } else if let Some(cidr) = strip_prefix_ci(mech, "ip6:") {
                if let IpAddr::V6(v6) = state.ip {
                    match match_ipv6_cidr(v6, cidr) {
                        Some(true) => return qualifier,
                        Some(false) => {}
                        None => return SpfResult::PermError,
                    }
                }
            } else if let Some(inc) = strip_prefix_ci(mech, "include:") {
                if let Err(e) = state.bump_dns_lookup() {
                    return e;
                }
                let target = expand_macros(inc, domain, state);
                match eval_domain(dns, &target, state).await {
                    SpfResult::Pass => return qualifier,
                    SpfResult::Fail | SpfResult::SoftFail | SpfResult::Neutral => {}
                    SpfResult::TempError => return SpfResult::TempError,
                    SpfResult::PermError | SpfResult::None => return SpfResult::PermError,
                }
            } else if lower == "a" || lower.starts_with("a:") || lower.starts_with("a/") {
                if let Err(e) = state.bump_dns_lookup() {
                    return e;
                }
                let Ok((target, v4_mask, v6_mask)) =
                    parse_domain_dual_cidr(&mech[1..], domain, state)
                else {
                    return SpfResult::PermError;
                };
                match check_host_ips(dns, &target, state.ip, v4_mask, v6_mask, state).await {
                    Ok(true) => return qualifier,
                    Ok(false) => {}
                    Err(e) => return e,
                }
            } else if lower == "mx" || lower.starts_with("mx:") || lower.starts_with("mx/") {
                if let Err(e) = state.bump_dns_lookup() {
                    return e;
                }
                let Ok((target, v4_mask, v6_mask)) =
                    parse_domain_dual_cidr(&mech[2..], domain, state)
                else {
                    return SpfResult::PermError;
                };
                let Ok(exchanges) = dns.lookup_mx(&target).await else {
                    return SpfResult::TempError;
                };
                if exchanges.is_empty() {
                    if let Err(e) = state.bump_void_lookup() {
                        return e;
                    }
                    continue;
                }
                // RFC 7208 §4.6.4: limit MX expansion to 10 names
                if exchanges.len() > SPF_MAX_DNS_LOOKUPS {
                    return SpfResult::PermError;
                }
                for mx_host in exchanges {
                    match check_host_ips(dns, &mx_host, state.ip, v4_mask, v6_mask, state).await {
                        Ok(true) => return qualifier,
                        Ok(false) => {}
                        Err(e) => return e,
                    }
                }
            } else if let Some(exists_dom) = strip_prefix_ci(mech, "exists:") {
                if let Err(e) = state.bump_dns_lookup() {
                    return e;
                }
                let target = expand_macros(exists_dom, domain, state);
                match dns.lookup_a(&target).await {
                    Ok(ips) if !ips.is_empty() => return qualifier,
                    Ok(_) => {
                        if let Err(e) = state.bump_void_lookup() {
                            return e;
                        }
                    }
                    Err(_) => return SpfResult::TempError,
                }
            } else if lower == "ptr" || lower.starts_with("ptr:") {
                if let Err(e) = state.bump_dns_lookup() {
                    return e;
                }
                let target = if let Some(rest) = strip_prefix_ci(mech, "ptr:") {
                    expand_macros(rest, domain, state)
                } else {
                    domain.to_ascii_lowercase()
                };
                let Ok(ptrs) = dns.lookup_ptr(state.ip).await else {
                    return SpfResult::TempError;
                };
                for ptr_name in ptrs.into_iter().take(10) {
                    let matches_domain = ptr_name.eq_ignore_ascii_case(&target)
                        || ptr_name
                            .to_ascii_lowercase()
                            .ends_with(&format!(".{}", target.to_ascii_lowercase()));
                    if !matches_domain {
                        continue;
                    }
                    if matches!(
                        check_host_ips(dns, &ptr_name, state.ip, 32, 128, state).await,
                        Ok(true)
                    ) {
                        return qualifier;
                    }
                }
            } else {
                // Unknown mechanism -> PermError per RFC 7208
                return SpfResult::PermError;
            }
        }

        if let Some(redir) = redirect_target {
            if let Err(e) = state.bump_dns_lookup() {
                return e;
            }
            return match eval_domain(dns, &redir, state).await {
                SpfResult::None => SpfResult::PermError,
                other => other,
            };
        }

        SpfResult::Neutral
    })
}

async fn check_host_ips(
    dns: &dyn DnsResolver,
    host: &str,
    client_ip: IpAddr,
    v4_mask: u8,
    v6_mask: u8,
    state: &mut SpfState,
) -> Result<bool, SpfResult> {
    match client_ip {
        IpAddr::V4(v4) => {
            let ips = dns.lookup_a(host).await.map_err(|_| SpfResult::TempError)?;
            if ips.is_empty() {
                state.bump_void_lookup()?;
                return Ok(false);
            }
            Ok(ips.into_iter().any(|net| ipv4_in_prefix(v4, net, v4_mask)))
        }
        IpAddr::V6(v6) => {
            let ips = dns
                .lookup_aaaa(host)
                .await
                .map_err(|_| SpfResult::TempError)?;
            if ips.is_empty() {
                state.bump_void_lookup()?;
                return Ok(false);
            }
            Ok(ips.into_iter().any(|net| ipv6_in_prefix(v6, net, v6_mask)))
        }
    }
}

fn parse_qualifier(term: &str) -> (SpfResult, &str) {
    if let Some(rest) = term.strip_prefix('+') {
        (SpfResult::Pass, rest)
    } else if let Some(rest) = term.strip_prefix('-') {
        (SpfResult::Fail, rest)
    } else if let Some(rest) = term.strip_prefix('~') {
        (SpfResult::SoftFail, rest)
    } else if let Some(rest) = term.strip_prefix('?') {
        (SpfResult::Neutral, rest)
    } else {
        (SpfResult::Pass, term)
    }
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

fn parse_domain_dual_cidr(
    spec: &str,
    default_domain: &str,
    state: &SpfState,
) -> Result<(String, u8, u8), ()> {
    let mut v4_mask: u8 = 32;
    let mut v6_mask: u8 = 128;

    let (domain_part, cidr_part) = if let Some(rest) = spec.strip_prefix(':') {
        if let Some((d, c)) = rest.split_once('/') {
            (expand_macros(d, default_domain, state), Some(c))
        } else {
            (expand_macros(rest, default_domain, state), None)
        }
    } else if let Some(c) = spec.strip_prefix('/') {
        (default_domain.to_ascii_lowercase(), Some(c))
    } else if spec.is_empty() {
        (default_domain.to_ascii_lowercase(), None)
    } else {
        return Err(());
    };

    if let Some(cidr) = cidr_part {
        if let Some((c4, c6)) = cidr.split_once("//") {
            if !c4.is_empty() {
                v4_mask = c4.parse::<u8>().map_err(|_| ())?;
                if v4_mask > 32 {
                    return Err(());
                }
            }
            if !c6.is_empty() {
                v6_mask = c6.parse::<u8>().map_err(|_| ())?;
                if v6_mask > 128 {
                    return Err(());
                }
            }
        } else if let Some(c6) = cidr.strip_prefix('/') {
            v6_mask = c6.parse::<u8>().map_err(|_| ())?;
            if v6_mask > 128 {
                return Err(());
            }
        } else {
            v4_mask = cidr.parse::<u8>().map_err(|_| ())?;
            if v4_mask > 32 {
                return Err(());
            }
        }
    }

    Ok((domain_part, v4_mask, v6_mask))
}

fn expand_macros(template: &str, domain: &str, state: &SpfState) -> String {
    if !template.contains('%') {
        return template.to_ascii_lowercase();
    }
    let (local, sender_dom) = state
        .sender
        .split_once('@')
        .unwrap_or(("postmaster", domain));
    let ip_str = match state.ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            let mut nibbles = Vec::with_capacity(32);
            for byte in v6.octets() {
                nibbles.push(format!("{:x}", byte >> 4));
                nibbles.push(format!("{:x}", byte & 0x0f));
            }
            nibbles.join(".")
        }
    };
    let v_str = match state.ip {
        IpAddr::V4(_) => "in-addr",
        IpAddr::V6(_) => "ip6",
    };

    let mut out = String::with_capacity(template.len() + 16);
    let bytes = template.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 1 < bytes.len() {
            match bytes[i + 1] {
                b'%' => {
                    out.push('%');
                    i += 2;
                }
                b'_' => {
                    out.push(' ');
                    i += 2;
                }
                b'-' => {
                    out.push_str("%20");
                    i += 2;
                }
                b'{' => {
                    if let Some(end_rel) = template[i + 2..].find('}') {
                        let inner = &template[i + 2..i + 2 + end_rel];
                        let letter = inner.chars().next().unwrap_or(' ').to_ascii_lowercase();
                        let val = match letter {
                            's' => state.sender.as_str(),
                            'l' => local,
                            'o' => sender_dom,
                            'd' => domain,
                            'i' => ip_str.as_str(),
                            'v' => v_str,
                            'h' => state.helo.as_str(),
                            _ => "",
                        };
                        let reverse = inner[1..].contains('r');
                        if reverse {
                            let rev: Vec<&str> = val.split('.').rev().collect();
                            out.push_str(&rev.join("."));
                        } else {
                            out.push_str(val);
                        }
                        i += 3 + end_rel;
                    } else {
                        out.push('%');
                        i += 1;
                    }
                }
                _ => {
                    out.push('%');
                    i += 1;
                }
            }
        } else {
            out.push(bytes[i] as char);
            i += 1;
        }
    }
    out.to_ascii_lowercase()
}

/// Check if an IPv4 address falls inside a CIDR string (e.g. "203.0.113.0/24").
pub fn match_ipv4_cidr(ip: Ipv4Addr, cidr: &str) -> Option<bool> {
    let (addr_str, prefix) = match cidr.split_once('/') {
        Some((a, p)) => {
            let bits = p.parse::<u8>().ok()?;
            if bits > 32 {
                return None;
            }
            (a, bits)
        }
        None => (cidr, 32),
    };
    let net: Ipv4Addr = addr_str.parse().ok()?;
    Some(ipv4_in_prefix(ip, net, prefix))
}

fn ipv4_in_prefix(ip: Ipv4Addr, net: Ipv4Addr, prefix: u8) -> bool {
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX.checked_shl(u32::from(32 - prefix)).unwrap_or(0)
    };
    (u32::from(ip) & mask) == (u32::from(net) & mask)
}

/// Check if an IPv6 address falls inside a CIDR string (e.g. "2001:db8::/32").
pub fn match_ipv6_cidr(ip: Ipv6Addr, cidr: &str) -> Option<bool> {
    let (addr_str, prefix) = match cidr.split_once('/') {
        Some((a, p)) => {
            let bits = p.parse::<u8>().ok()?;
            if bits > 128 {
                return None;
            }
            (a, bits)
        }
        None => (cidr, 128),
    };
    let net: Ipv6Addr = addr_str.parse().ok()?;
    Some(ipv6_in_prefix(ip, net, prefix))
}

fn ipv6_in_prefix(ip: Ipv6Addr, net: Ipv6Addr, prefix: u8) -> bool {
    let mask = if prefix == 0 {
        0
    } else {
        u128::MAX.checked_shl(u32::from(128 - prefix)).unwrap_or(0)
    };
    (u128::from(ip) & mask) == (u128::from(net) & mask)
}

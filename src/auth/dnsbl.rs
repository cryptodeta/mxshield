use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use crate::core::SymbolHit;
use tokio::task::JoinSet;

use crate::auth::dns::DnsResolver;

/// Format an IPv4 address in reverse-octet notation for DNSBL queries.
pub fn reverse_ipv4(ip: Ipv4Addr) -> String {
    let o = ip.octets();
    format!("{}.{}.{}.{}", o[3], o[2], o[1], o[0])
}

/// Format an IPv6 address in 32-nibble reversed notation for DNSBL queries (RFC 5782 §2.4).
pub fn reverse_ipv6(ip: Ipv6Addr) -> String {
    let mut nibbles = Vec::with_capacity(32);
    for &byte in ip.octets().iter().rev() {
        nibbles.push(format!("{:x}", byte & 0x0f));
        nibbles.push(format!("{:x}", byte >> 4));
    }
    nibbles.join(".")
}

/// Check an IPv4 or IPv6 address against all configured DNSBL zones in parallel.
pub async fn check_dnsbl_parallel<S: std::hash::BuildHasher>(
    dns: Arc<dyn DnsResolver>,
    ip: IpAddr,
    zones: &[String],
    weights: &HashMap<String, f64, S>,
) -> Vec<SymbolHit> {
    if zones.is_empty() {
        return Vec::new();
    }
    let reversed = match ip {
        IpAddr::V4(v4) => reverse_ipv4(v4),
        IpAddr::V6(v6) => reverse_ipv6(v6),
    };

    let mut set = JoinSet::new();
    for zone in zones {
        let dns = Arc::clone(&dns);
        let zone = zone.clone();
        let query = format!("{reversed}.{zone}");
        let weight = weights.get(&zone).copied().unwrap_or(5.0);
        set.spawn(async move {
            match dns.lookup_a(&query).await {
                Ok(addrs) if !addrs.is_empty() => Some(
                    SymbolHit::new(
                        "DNSBL_LISTED",
                        weight,
                        format!("Client IP listed on DNSBL {zone}"),
                    )
                    .with_option(zone),
                ),
                _ => None,
            }
        });
    }

    let mut hits = Vec::new();
    while let Some(res) = set.join_next().await {
        if let Ok(Some(hit)) = res {
            hits.push(hit);
        }
    }
    hits
}

/// Check extracted URL domains against all configured URIBL/SURBL zones in parallel.
pub async fn check_uribl_parallel<S: std::hash::BuildHasher>(
    dns: Arc<dyn DnsResolver>,
    urls: &[String],
    zones: &[String],
    weights: &HashMap<String, f64, S>,
) -> Vec<SymbolHit> {
    if zones.is_empty() || urls.is_empty() {
        return Vec::new();
    }

    let mut seen_domains = HashSet::new();
    for url in urls {
        if let Some(host) = extract_url_host(url) {
            seen_domains.insert(host);
        }
    }

    let mut set = JoinSet::new();
    for host in seen_domains {
        for zone in zones {
            let dns = Arc::clone(&dns);
            let host = host.clone();
            let zone = zone.clone();
            let query = format!("{host}.{zone}");
            let weight = weights.get(&zone).copied().unwrap_or(4.5);
            set.spawn(async move {
                match dns.lookup_a(&query).await {
                    Ok(addrs) if !addrs.is_empty() => Some(
                        SymbolHit::new(
                            "URIBL_LISTED",
                            weight,
                            format!("URL domain {host} listed on URIBL {zone}"),
                        )
                        .with_option(format!("{host}@{zone}")),
                    ),
                    _ => None,
                }
            });
        }
    }

    let mut hits = Vec::new();
    while let Some(res) = set.join_next().await {
        if let Ok(Some(hit)) = res {
            hits.push(hit);
        }
    }
    hits
}

/// Extract normalized lowercase hostname from a URL string.
pub fn extract_url_host(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let host_port = rest.split(['/', '?', '#']).next()?;
    let host = host_port.split('@').next_back()?;
    let host = host.split(':').next()?;
    let clean = host.trim_matches('.').to_ascii_lowercase();
    if clean.contains('.') && !clean.is_empty() {
        Some(clean)
    } else {
        None
    }
}

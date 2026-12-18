//! Dynamic file-backed and inline multimap rules modeled on Rspamd `multimap.lua`.
//!
//! Supports hot-reloading map files on `mtime` change, IPv4/IPv6 CIDR prefixes,
//! exact & subdomain domain matching, sender/recipient email matching, header matching,
//! and optional per-entry score overrides (`<pattern> <score>`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::RwLock;
use std::time::SystemTime;

use async_trait::async_trait;
use mxshield_core::config::{MultimapConfig, MultimapKind};
use mxshield_core::{MxShieldError, Rule, ScanContext, SymbolHit};

#[derive(Debug, Clone)]
struct MapEntry {
    pattern: String,
    score_override: Option<f64>,
}

#[derive(Debug)]
struct LoadedMap {
    config: MultimapConfig,
    last_mtime: Option<SystemTime>,
    entries: Vec<MapEntry>,
}

impl LoadedMap {
    fn from_config(config: MultimapConfig) -> Self {
        let mut map = Self {
            config,
            last_mtime: None,
            entries: Vec::new(),
        };
        map.reload_force();
        map
    }

    fn reload_if_changed(&mut self) {
        let Some(ref path) = self.config.path else {
            return;
        };
        let Ok(meta) = std::fs::metadata(path) else {
            return;
        };
        let Ok(mtime) = meta.modified() else {
            return;
        };
        if self.last_mtime != Some(mtime) {
            self.reload_force();
        }
    }

    fn reload_force(&mut self) {
        let mut parsed = Vec::new();
        for line in &self.config.entries {
            if let Some(entry) = parse_map_line(line) {
                parsed.push(entry);
            }
        }
        if let Some(ref path) = self.config.path {
            let path_buf = PathBuf::from(path);
            if let Ok(meta) = std::fs::metadata(&path_buf) {
                self.last_mtime = meta.modified().ok();
            }
            if let Ok(contents) = std::fs::read_to_string(&path_buf) {
                for line in contents.lines() {
                    if let Some(entry) = parse_map_line(line) {
                        parsed.push(entry);
                    }
                }
            }
        }
        self.entries = parsed;
    }

    fn match_context(&self, ctx: &ScanContext) -> Option<(String, f64)> {
        match self.config.kind {
            MultimapKind::Ip => {
                let ip = ctx.client_ip?;
                for entry in &self.entries {
                    if ip_matches_pattern(ip, &entry.pattern) {
                        return Some((
                            entry.pattern.clone(),
                            entry.score_override.unwrap_or(self.config.score),
                        ));
                    }
                }
                None
            }
            MultimapKind::Domain => {
                let dom = ctx.sender_domain()?;
                for entry in &self.entries {
                    if domain_matches_pattern(&dom, &entry.pattern) {
                        return Some((dom, entry.score_override.unwrap_or(self.config.score)));
                    }
                }
                None
            }
            MultimapKind::From => {
                let sender = ctx
                    .envelope_from
                    .as_deref()
                    .or_else(|| ctx.message.header("from"))?
                    .to_ascii_lowercase();
                for entry in &self.entries {
                    if sender.contains(&entry.pattern) {
                        return Some((
                            entry.pattern.clone(),
                            entry.score_override.unwrap_or(self.config.score),
                        ));
                    }
                }
                None
            }
            MultimapKind::Rcpt => {
                for rcpt in &ctx.envelope_to {
                    let rcpt_lc = rcpt.to_ascii_lowercase();
                    for entry in &self.entries {
                        if rcpt_lc.contains(&entry.pattern) {
                            return Some((
                                rcpt.clone(),
                                entry.score_override.unwrap_or(self.config.score),
                            ));
                        }
                    }
                }
                None
            }
            MultimapKind::Header => {
                let hdr_name = self.config.header_name.as_deref()?;
                let val = ctx.message.header(hdr_name)?.to_ascii_lowercase();
                for entry in &self.entries {
                    if val.contains(&entry.pattern) {
                        return Some((
                            format!("{hdr_name}:{}", entry.pattern),
                            entry.score_override.unwrap_or(self.config.score),
                        ));
                    }
                }
                None
            }
            MultimapKind::SubjectContains => {
                let subj = ctx.message.subject.as_deref()?.to_ascii_lowercase();
                for entry in &self.entries {
                    if subj.contains(&entry.pattern) {
                        return Some((
                            entry.pattern.clone(),
                            entry.score_override.unwrap_or(self.config.score),
                        ));
                    }
                }
                None
            }
        }
    }
}

fn parse_map_line(raw: &str) -> Option<MapEntry> {
    let without_comment = raw.split('#').next().unwrap_or("").trim();
    if without_comment.is_empty() {
        return None;
    }
    let mut parts = without_comment.split_whitespace();
    let pat = parts.next()?.to_ascii_lowercase();
    let score_override = parts.next().and_then(|s| s.parse::<f64>().ok());
    Some(MapEntry {
        pattern: pat,
        score_override,
    })
}

/// Match an IP address against an exact IP or CIDR prefix (IPv4 or IPv6).
pub fn ip_matches_pattern(ip: IpAddr, pattern: &str) -> bool {
    let pat = pattern.trim();
    if let Some((net_str, prefix_str)) = pat.split_once('/') {
        let Ok(prefix_len) = prefix_str.parse::<u8>() else {
            return false;
        };
        match (ip, net_str.parse::<IpAddr>()) {
            (IpAddr::V4(addr), Ok(IpAddr::V4(net))) => {
                let bits = prefix_len.min(32);
                let mask = if bits == 0 {
                    0u32
                } else {
                    u32::MAX.checked_shl(u32::from(32 - bits)).unwrap_or(0)
                };
                (u32::from(addr) & mask) == (u32::from(net) & mask)
            }
            (IpAddr::V6(addr), Ok(IpAddr::V6(net))) => {
                let bits = prefix_len.min(128);
                let mask = if bits == 0 {
                    0u128
                } else {
                    u128::MAX.checked_shl(u32::from(128 - bits)).unwrap_or(0)
                };
                (u128::from(addr) & mask) == (u128::from(net) & mask)
            }
            _ => false,
        }
    } else {
        pat.parse::<IpAddr>().is_ok_and(|target| target == ip)
    }
}

/// Match a domain against an exact domain or parent domain suffix (e.g. `.example.com` or `example.com`).
pub fn domain_matches_pattern(domain: &str, pattern: &str) -> bool {
    let dom = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let pat = pattern
        .trim()
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if pat.is_empty() {
        return false;
    }
    dom == pat || dom.ends_with(&format!(".{pat}"))
}

/// Dynamic reloadable multimap engine evaluating multiple map definitions per message.
#[derive(Debug)]
pub struct MultimapEngine {
    maps: RwLock<Vec<LoadedMap>>,
}

impl MultimapEngine {
    /// Construct a `MultimapEngine` from a slice of `MultimapConfig` definitions.
    pub fn new(configs: &[MultimapConfig]) -> Self {
        let loaded = configs
            .iter()
            .cloned()
            .map(LoadedMap::from_config)
            .collect();
        Self {
            maps: RwLock::new(loaded),
        }
    }

    /// Check all file-backed maps for `mtime` changes and reload any modified files.
    pub fn reload_if_changed(&self) {
        if let Ok(mut guard) = self.maps.write() {
            for map in guard.iter_mut() {
                map.reload_if_changed();
            }
        }
    }

    /// Evaluate all configured multimaps against `ctx` and return matched `SymbolHit`s.
    pub fn evaluate_sync(&self, ctx: &ScanContext) -> Vec<SymbolHit> {
        self.reload_if_changed();
        let Ok(guard) = self.maps.read() else {
            return Vec::new();
        };
        let mut hits = Vec::new();
        for map in guard.iter() {
            if let Some((matched, score)) = map.match_context(ctx) {
                hits.push(
                    SymbolHit::new(
                        map.config.symbol.clone(),
                        score,
                        map.config.description.clone(),
                    )
                    .with_option(matched),
                );
            }
        }
        hits
    }
}

/// `ScoringEngine` Rule wrapper around `MultimapEngine`.
#[derive(Debug)]
pub struct MultimapRule {
    engine: MultimapEngine,
}

impl MultimapRule {
    /// Build a `MultimapRule` from multimap definitions.
    pub fn new(configs: &[MultimapConfig]) -> Self {
        Self {
            engine: MultimapEngine::new(configs),
        }
    }
}

#[async_trait]
impl Rule for MultimapRule {
    fn name(&self) -> &'static str {
        "multimap"
    }

    async fn evaluate(&self, ctx: &ScanContext) -> Result<Vec<SymbolHit>, MxShieldError> {
        Ok(self.engine.evaluate_sync(ctx))
    }
}

// Keep Ipv4Addr/Ipv6Addr imports used cleanly in doctests/tests
#[allow(dead_code)]
fn _addr_type_check(_: Option<Ipv4Addr>, _: Option<Ipv6Addr>) {}

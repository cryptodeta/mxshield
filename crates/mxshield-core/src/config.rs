use std::collections::HashMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::MxShieldError;

/// Top-level configuration for an mxshield instance.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct MxShieldConfig {
    pub server: ServerConfig,
    pub thresholds: ThresholdsConfig,
    pub bayes: BayesConfig,
    pub auth: AuthConfig,
    pub inspect: InspectConfig,
    pub clamav: ClamAvConfig,
    pub guard: GuardConfig,
    /// Per-symbol weight overrides (symbol name -> score delta).
    pub weights: HashMap<String, f64>,
}

impl MxShieldConfig {
    /// Parse configuration from a TOML string.
    pub fn from_toml_str(input: &str) -> Result<Self, MxShieldError> {
        let cfg: Self =
            toml::from_str(input).map_err(|err| MxShieldError::Config(err.to_string()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Load configuration from a TOML file on disk.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, MxShieldError> {
        let raw = std::fs::read_to_string(path)?;
        Self::from_toml_str(&raw)
    }

    /// Validate that thresholds are monotonically non-decreasing.
    pub fn validate(&self) -> Result<(), MxShieldError> {
        let t = &self.thresholds;
        if !(t.add_header <= t.greylist && t.greylist <= t.soft_reject && t.soft_reject <= t.reject)
        {
            return Err(MxShieldError::Config(
                "thresholds must satisfy add_header <= greylist <= soft_reject <= reject".into(),
            ));
        }
        Ok(())
    }
}

/// HTTP server and daemon settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    pub bind: String,
    pub hostname: String,
    pub max_message_bytes: usize,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1:11333".into(),
            hostname: "mxshield.local".into(),
            max_message_bytes: 25 * 1024 * 1024,
        }
    }
}

/// Score thresholds mapping aggregate spam score to an Action.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ThresholdsConfig {
    pub add_header: f64,
    pub greylist: f64,
    pub soft_reject: f64,
    pub reject: f64,
}

impl Default for ThresholdsConfig {
    fn default() -> Self {
        Self {
            add_header: 4.0,
            greylist: 6.0,
            soft_reject: 10.0,
            reject: 15.0,
        }
    }
}

/// Statistical Bayesian classifier settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct BayesConfig {
    pub enabled: bool,
    pub min_learns: u64,
    pub spam_weight: f64,
    pub ham_weight: f64,
    pub redis_url: Option<String>,
    pub key_prefix: String,
}

impl Default for BayesConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            min_learns: 10,
            spam_weight: 5.0,
            ham_weight: -3.0,
            redis_url: None,
            key_prefix: "mxshield:bayes".into(),
        }
    }
}

/// Email authentication (SPF/DKIM/DMARC/ARC) and DNSBL settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AuthConfig {
    pub enabled: bool,
    pub check_spf: bool,
    pub check_dkim: bool,
    pub check_dmarc: bool,
    pub check_arc: bool,
    pub dnsbl_zones: Vec<String>,
    pub surbl_zones: Vec<String>,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            check_spf: true,
            check_dkim: true,
            check_dmarc: true,
            check_arc: true,
            dnsbl_zones: vec!["zen.spamhaus.org".into(), "bl.spamcop.net".into()],
            surbl_zones: vec!["multi.surbl.org".into()],
        }
    }
}

/// Attachment, OOXML/OLE2 macro, and URL phishing inspection settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct InspectConfig {
    pub enabled: bool,
    pub check_magic_mismatch: bool,
    pub check_ooxml_macros: bool,
    pub check_ole2_macros: bool,
    pub check_phishing_urls: bool,
    pub max_archive_entries: usize,
    pub max_compression_ratio: f64,
}

impl Default for InspectConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            check_magic_mismatch: true,
            check_ooxml_macros: true,
            check_ole2_macros: true,
            check_phishing_urls: true,
            max_archive_entries: 1000,
            max_compression_ratio: 100.0,
        }
    }
}

/// Optional `ClamAV` (clamd) TCP scanner settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ClamAvConfig {
    pub enabled: bool,
    pub address: String,
    pub timeout_ms: u64,
}

impl Default for ClamAvConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            address: "127.0.0.1:3310".into(),
            timeout_ms: 5000,
        }
    }
}

/// Greylisting, rate limiting, and allow/block list settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct GuardConfig {
    pub enabled: bool,
    pub greylist_delay_secs: u64,
    pub greylist_expiry_secs: u64,
    pub rate_limit_capacity: f64,
    pub rate_limit_refill_per_sec: f64,
    pub allow_ips: Vec<String>,
    pub allow_domains: Vec<String>,
    pub block_ips: Vec<String>,
    pub block_domains: Vec<String>,
}

impl Default for GuardConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            greylist_delay_secs: 300,
            greylist_expiry_secs: 86_400,
            rate_limit_capacity: 30.0,
            rate_limit_refill_per_sec: 0.5,
            allow_ips: vec!["127.0.0.1".into(), "::1".into()],
            allow_domains: Vec::new(),
            block_ips: Vec::new(),
            block_domains: Vec::new(),
        }
    }
}

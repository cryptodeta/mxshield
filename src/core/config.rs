use std::collections::HashMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::core::error::MxShieldError;
use crate::core::scoring::ForceActionRule;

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
    /// Policy force-action rules evaluated after all scoring rules.
    pub force_actions: Vec<ForceActionRule>,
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
        if !(t.add_header <= t.greylist
            && t.greylist <= t.soft_reject
            && t.soft_reject <= t.quarantine
            && t.quarantine <= t.reject)
        {
            return Err(MxShieldError::Config(
                "thresholds must satisfy add_header <= greylist <= soft_reject <= quarantine <= reject".into(),
            ));
        }
        Ok(())
    }
}

/// HTTP server, Milter listener, and daemon settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    pub bind: String,
    pub milter_bind: Option<String>,
    pub milter_unix_socket: Option<String>,
    pub milter_io_timeout_secs: u64,
    pub hostname: String,
    pub max_message_bytes: usize,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1:11333".into(),
            milter_bind: None,
            milter_unix_socket: None,
            milter_io_timeout_secs: 30,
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
    pub quarantine: f64,
    pub reject: f64,
}

impl Default for ThresholdsConfig {
    fn default() -> Self {
        Self {
            add_header: 4.0,
            greylist: 6.0,
            soft_reject: 10.0,
            quarantine: 13.0,
            reject: 15.0,
        }
    }
}

/// Statistical Bayesian classifier and `SimHash` fuzzy hashing settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct BayesConfig {
    pub enabled: bool,
    pub min_learns: u64,
    pub spam_weight: f64,
    pub ham_weight: f64,
    pub redis_url: Option<String>,
    pub key_prefix: String,
    pub fuzzy_enabled: bool,
    pub fuzzy_max_distance: u32,
    pub fuzzy_weight: f64,
    pub fuzzy_key_prefix: String,
    /// Automatically learn high-confidence spam and ham messages after scoring.
    pub autolearn_enabled: bool,
    pub autolearn_spam_threshold: f64,
    pub autolearn_ham_threshold: f64,
    /// Maximum fraction of one class allowed before autolearn pauses for that class (0.5..=1.0).
    pub autolearn_balance_ratio: f64,
    /// Token expiration TTL in seconds for bayes expiry sweeps.
    pub token_ttl_secs: u64,
    /// Maximum distinct tokens retained per scope during expiry sweeps.
    pub max_tokens_per_scope: usize,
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
            fuzzy_enabled: true,
            fuzzy_max_distance: 8,
            fuzzy_weight: 6.0,
            fuzzy_key_prefix: "mxshield:fuzzy".into(),
            autolearn_enabled: false,
            autolearn_spam_threshold: 12.0,
            autolearn_ham_threshold: -0.5,
            autolearn_balance_ratio: 0.95,
            token_ttl_secs: 30 * 86_400,
            max_tokens_per_scope: 100_000,
        }
    }
}

/// Email authentication (SPF/DKIM/DMARC/ARC/BIMI) and DNSBL/URIBL settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AuthConfig {
    pub enabled: bool,
    pub check_spf: bool,
    pub check_dkim: bool,
    pub check_dmarc: bool,
    pub check_arc: bool,
    pub check_bimi: bool,
    /// Require an authority (VMC) URL in the BIMI record to pass.
    pub bimi_require_vmc: bool,
    pub dnsbl_zones: Vec<String>,
    pub dnsbl_weights: HashMap<String, f64>,
    pub surbl_zones: Vec<String>,
    pub uribl_weights: HashMap<String, f64>,
    pub dmarc_emit_rua_events: bool,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            check_spf: true,
            check_dkim: true,
            check_dmarc: true,
            check_arc: true,
            check_bimi: true,
            bimi_require_vmc: false,
            dnsbl_zones: vec!["zen.spamhaus.org".into(), "bl.spamcop.net".into()],
            dnsbl_weights: HashMap::new(),
            surbl_zones: vec!["multi.surbl.org".into()],
            uribl_weights: HashMap::new(),
            dmarc_emit_rua_events: true,
        }
    }
}

/// Attachment, OOXML/OLE2 macro, PDF, RTF, and URL phishing inspection settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct InspectConfig {
    pub enabled: bool,
    pub max_archive_entries: usize,
    pub max_compression_ratio: f64,
    pub max_uncompressed_bytes: u64,
    pub max_archive_depth: usize,
    pub reject_encrypted_archives: bool,
    pub check_phishing_urls: bool,
    pub check_pdf: bool,
    pub check_rtf: bool,
}

impl Default for InspectConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_archive_entries: 500,
            max_compression_ratio: 100.0,
            max_uncompressed_bytes: 25 * 1024 * 1024,
            max_archive_depth: 3,
            reject_encrypted_archives: true,
            check_phishing_urls: true,
            check_pdf: true,
            check_rtf: true,
        }
    }
}

/// Optional `ClamAV` clamd TCP or Unix socket INSTREAM scanning settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ClamAvConfig {
    pub enabled: bool,
    pub address: String,
    /// Optional Unix domain socket path (takes precedence over `address` when set).
    pub unix_socket: Option<String>,
    pub timeout_ms: u64,
    /// When true, clamd connection/scan errors emit `CLAMAV_SCAN_FAILED` (SoftReject) instead of failing open.
    pub fail_closed: bool,
}

impl Default for ClamAvConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            address: "127.0.0.1:3310".into(),
            unix_socket: None,
            timeout_ms: 5000,
            fail_closed: false,
        }
    }
}

/// Type of target matched by a dynamic multimap definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MultimapKind {
    Ip,
    Domain,
    From,
    Rcpt,
    Header,
    SubjectContains,
}

/// Configuration for a reloadable multimap rule (file-backed or inline).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MultimapConfig {
    pub name: String,
    pub kind: MultimapKind,
    /// Header name when `kind == MultimapKind::Header`.
    pub header_name: Option<String>,
    /// Optional path on disk for hot-reloading entries.
    pub path: Option<String>,
    /// Optional inline entries (evaluated alongside file entries).
    pub entries: Vec<String>,
    pub symbol: String,
    pub score: f64,
    pub description: String,
}

impl Default for MultimapConfig {
    fn default() -> Self {
        Self {
            name: "custom_map".into(),
            kind: MultimapKind::Domain,
            header_name: None,
            path: None,
            entries: Vec::new(),
            symbol: "MULTIMAP_HIT".into(),
            score: 4.0,
            description: "Matched dynamic multimap entry".into(),
        }
    }
}

/// Greylisting, sliding-window rate limiting, reply-chain whitelisting, multimaps, and allow/block lists.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct GuardConfig {
    pub enabled: bool,
    pub greylist_delay_secs: u64,
    pub greylist_expiry_secs: u64,
    pub greylist_auto_whitelist_after: u64,
    pub rate_limit_capacity: f64,
    pub rate_limit_refill_per_sec: f64,
    pub rate_limit_window_secs: u64,
    pub rate_limit_max_requests: u64,
    pub reply_whitelist_ttl_secs: u64,
    pub ip_prefix_v4: u8,
    pub ip_prefix_v6: u8,
    pub allow_ips: Vec<String>,
    pub allow_domains: Vec<String>,
    pub block_ips: Vec<String>,
    pub block_domains: Vec<String>,
    pub multimaps: Vec<MultimapConfig>,
}

impl Default for GuardConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            greylist_delay_secs: 300,
            greylist_expiry_secs: 86_400,
            greylist_auto_whitelist_after: 3,
            rate_limit_capacity: 30.0,
            rate_limit_refill_per_sec: 0.5,
            rate_limit_window_secs: 60,
            rate_limit_max_requests: 60,
            reply_whitelist_ttl_secs: 30 * 86_400,
            ip_prefix_v4: 24,
            ip_prefix_v6: 48,
            allow_ips: vec!["127.0.0.1".into(), "::1".into()],
            allow_domains: Vec::new(),
            block_ips: Vec::new(),
            block_domains: Vec::new(),
            multimaps: Vec::new(),
        }
    }
}

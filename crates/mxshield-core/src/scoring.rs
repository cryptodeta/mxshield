use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::config::ThresholdsConfig;
use crate::error::MxShieldError;
use crate::mime::ParsedMessage;

/// Recommended disposition returned by `ScoringEngine`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// Deliver message normally.
    Accept,
    /// Deliver message with spam warning headers attached.
    AddHeader,
    /// Temporarily defer unknown sender triplet (4xx).
    Greylist,
    /// Temporarily reject message (4xx).
    SoftReject,
    /// Permanently reject message (5xx).
    Reject,
}

impl Action {
    /// Short human-readable label for headers.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Accept => "accept",
            Self::AddHeader => "add_header",
            Self::Greylist => "greylist",
            Self::SoftReject => "soft_reject",
            Self::Reject => "reject",
        }
    }

    /// Rspamd `/checkv2` compatible action string.
    pub fn as_rspamd_str(self) -> &'static str {
        match self {
            Self::Accept => "no action",
            Self::AddHeader => "add header",
            Self::Greylist => "greylist",
            Self::SoftReject => "soft reject",
            Self::Reject => "reject",
        }
    }
}

/// A single rule match contributing a weight to the total message score.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SymbolHit {
    pub name: String,
    pub score: f64,
    pub description: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<String>,
}

impl SymbolHit {
    /// Create a new symbol hit.
    pub fn new(name: impl Into<String>, score: f64, description: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            score,
            description: description.into(),
            options: Vec::new(),
        }
    }

    /// Attach contextual options (e.g. matched domain or filename).
    #[must_use]
    pub fn with_option(mut self, opt: impl Into<String>) -> Self {
        self.options.push(opt.into());
        self
    }
}

/// Envelope and message context passed to every Rule.
#[derive(Debug, Clone)]
pub struct ScanContext {
    pub raw_message: Vec<u8>,
    pub message: ParsedMessage,
    pub client_ip: Option<IpAddr>,
    pub helo: Option<String>,
    pub envelope_from: Option<String>,
    pub envelope_to: Vec<String>,
    pub authenticated: bool,
    pub hostname: String,
    /// Optional mailbox user identifier for per-user Bayes learning/classification.
    pub user: Option<String>,
}

impl ScanContext {
    /// Build a `ScanContext` by parsing a raw RFC 5322 message.
    pub fn from_raw(raw_message: Vec<u8>) -> Result<Self, MxShieldError> {
        let message = ParsedMessage::parse(&raw_message)?;
        Ok(Self {
            raw_message,
            message,
            client_ip: None,
            helo: None,
            envelope_from: None,
            envelope_to: Vec::new(),
            authenticated: false,
            hostname: "mxshield.local".into(),
            user: None,
        })
    }

    /// Effective sender domain (envelope MAIL FROM preferred, falling back to From header).
    pub fn sender_domain(&self) -> Option<String> {
        self.envelope_from
            .as_deref()
            .and_then(crate::mime::extract_email_domain)
            .or_else(|| self.message.from_domain())
    }
}

/// Final verdict produced by `ScoringEngine::scan`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanVerdict {
    pub score: f64,
    pub action: Action,
    pub symbols: Vec<SymbolHit>,
    pub headers: Vec<(String, String)>,
    pub duration_ms: u64,
}

/// Pluggable async rule evaluated during a message scan.
#[async_trait]
pub trait Rule: Send + Sync {
    /// Unique identifier for logging and diagnostics.
    fn name(&self) -> &str;

    /// Evaluate the rule against the current `ScanContext`.
    async fn evaluate(&self, ctx: &ScanContext) -> Result<Vec<SymbolHit>, MxShieldError>;
}

/// Orchestrates all registered rules, aggregates scores, and produces a `ScanVerdict`.
pub struct ScoringEngine {
    thresholds: ThresholdsConfig,
    weight_overrides: HashMap<String, f64>,
    rules: Vec<Arc<dyn Rule>>,
}

impl std::fmt::Debug for ScoringEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScoringEngine")
            .field("thresholds", &self.thresholds)
            .field("weight_overrides", &self.weight_overrides)
            .field("rule_count", &self.rules.len())
            .finish()
    }
}

impl ScoringEngine {
    /// Create a new scoring engine with the given thresholds and optional weight overrides.
    pub fn new(thresholds: ThresholdsConfig, weight_overrides: HashMap<String, f64>) -> Self {
        Self {
            thresholds,
            weight_overrides,
            rules: Vec::new(),
        }
    }

    /// Register a rule in the pipeline.
    pub fn add_rule(&mut self, rule: Arc<dyn Rule>) {
        self.rules.push(rule);
    }

    /// Number of registered rules.
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Return configured score thresholds.
    pub fn thresholds(&self) -> &ThresholdsConfig {
        &self.thresholds
    }

    /// Return configured per-symbol weight overrides.
    pub fn weight_overrides(&self) -> &HashMap<String, f64> {
        &self.weight_overrides
    }

    /// Run all registered rules against ctx and return a `ScanVerdict`.
    pub async fn scan(&self, ctx: &ScanContext) -> Result<ScanVerdict, MxShieldError> {
        let started = Instant::now();
        let mut symbols = Vec::new();
        let mut total_score = 0.0_f64;

        for rule in &self.rules {
            match rule.evaluate(ctx).await {
                Ok(hits) => {
                    for mut hit in hits {
                        if let Some(&override_weight) = self.weight_overrides.get(&hit.name) {
                            hit.score = override_weight;
                        }
                        total_score += hit.score;
                        symbols.push(hit);
                    }
                }
                Err(err) => {
                    tracing::warn!(rule = rule.name(), error = %err, "rule evaluation failed");
                }
            }
        }

        total_score = (total_score * 100.0).round() / 100.0;
        let action = self.resolve_action(total_score, &symbols);
        let headers = format_verdict_headers(ctx, total_score, action, &symbols);
        let duration_ms = started.elapsed().as_millis() as u64;

        Ok(ScanVerdict {
            score: total_score,
            action,
            symbols,
            headers,
            duration_ms,
        })
    }

    fn resolve_action(&self, score: f64, symbols: &[SymbolHit]) -> Action {
        if symbols.iter().any(|s| s.name == "GUARD_ALLOWLIST") {
            return Action::Accept;
        }
        if symbols
            .iter()
            .any(|s| s.name == "GUARD_BLOCKLIST" || s.name == "CLAMAV_VIRUS")
        {
            return Action::Reject;
        }
        if symbols.iter().any(|s| s.name == "GUARD_RATE_LIMITED") {
            return Action::SoftReject;
        }
        if symbols.iter().any(|s| s.name == "GUARD_GREYLIST_DEFER")
            && score < self.thresholds.reject
        {
            return Action::Greylist;
        }

        if score >= self.thresholds.reject {
            Action::Reject
        } else if score >= self.thresholds.soft_reject {
            Action::SoftReject
        } else if score >= self.thresholds.greylist {
            Action::Greylist
        } else if score >= self.thresholds.add_header {
            Action::AddHeader
        } else {
            Action::Accept
        }
    }
}

/// Format standard mxshield verdict headers for downstream MTAs / mail stores.
pub fn format_verdict_headers(
    ctx: &ScanContext,
    score: f64,
    action: Action,
    symbols: &[SymbolHit],
) -> Vec<(String, String)> {
    let status = if score >= 4.0 { "Yes" } else { "No" };
    let symbol_list = symbols
        .iter()
        .map(|s| format!("{}({:.2})", s.name, s.score))
        .collect::<Vec<_>>()
        .join(", ");

    let mut headers = vec![
        ("X-MxShield-Score".into(), format!("{score:.2}")),
        (
            "X-MxShield-Status".into(),
            format!("{status}, action={}", action.as_str()),
        ),
    ];

    if !symbol_list.is_empty() {
        headers.push(("X-MxShield-Symbols".into(), symbol_list));
    }

    let mut auth_parts = Vec::new();
    for sym in symbols {
        match sym.name.as_str() {
            "SPF_PASS" => auth_parts.push("spf=pass".to_string()),
            "SPF_FAIL" => auth_parts.push("spf=fail".to_string()),
            "SPF_SOFTFAIL" => auth_parts.push("spf=softfail".to_string()),
            "DKIM_PASS" => auth_parts.push("dkim=pass".to_string()),
            "DKIM_FAIL" => auth_parts.push("dkim=fail".to_string()),
            "DMARC_PASS" => auth_parts.push("dmarc=pass".to_string()),
            "DMARC_FAIL" => auth_parts.push("dmarc=fail".to_string()),
            "ARC_PASS" => auth_parts.push("arc=pass".to_string()),
            "ARC_FAIL" => auth_parts.push("arc=fail".to_string()),
            _ => {}
        }
    }
    let auth_val = if auth_parts.is_empty() {
        format!("{}; none", ctx.hostname)
    } else {
        format!("{}; {}", ctx.hostname, auth_parts.join("; "))
    };
    headers.push(("Authentication-Results".into(), auth_val));

    headers
}

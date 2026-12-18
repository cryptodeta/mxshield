//! Core MIME parsing, configuration, rule pipeline, and symbol scoring engine for mxshield.

pub mod config;
pub mod error;
pub mod mime;
pub mod rules;
pub mod scoring;

pub use config::MxShieldConfig;
pub use error::MxShieldError;
pub use mime::{Attachment, Header, ParsedMessage};
pub use rules::HeaderSanityRule;
pub use scoring::{Action, Rule, ScanContext, ScanVerdict, ScoringEngine, SymbolHit};

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;

    use super::*;
    use crate::config::ThresholdsConfig;

    #[test]
    fn parses_multipart_mime_with_base64_attachment_and_urls() {
        let raw = concat!(
            "From: Alice <alice@example.com>\r\n",
            "To: Bob <bob@example.org>\r\n",
            "Subject: Quarterly Report\r\n",
            "Date: Fri, 18 Dec 2026 10:00:00 +0000\r\n",
            "Message-ID: <abc123@example.com>\r\n",
            "Content-Type: multipart/mixed; boundary=\"BOUND123\"\r\n",
            "\r\n",
            "--BOUND123\r\n",
            "Content-Type: text/plain; charset=utf-8\r\n",
            "\r\n",
            "Hello Bob, check https://example.com/report for details.\r\n",
            "--BOUND123\r\n",
            "Content-Type: application/pdf; name=\"report.pdf\"\r\n",
            "Content-Disposition: attachment; filename=\"report.pdf\"\r\n",
            "Content-Transfer-Encoding: base64\r\n",
            "\r\n",
            "JVBERi0xLjQgdGVzdA==\r\n",
            "--BOUND123--\r\n"
        );

        let parsed = ParsedMessage::parse(raw.as_bytes()).expect("valid mime");
        assert_eq!(parsed.from_domain().as_deref(), Some("example.com"));
        assert_eq!(parsed.subject.as_deref(), Some("Quarterly Report"));
        assert!(parsed.text_body.contains("Hello Bob"));
        assert_eq!(parsed.urls, vec!["https://example.com/report"]);
        assert_eq!(parsed.attachments.len(), 1);
        assert_eq!(
            parsed.attachments[0].filename.as_deref(),
            Some("report.pdf")
        );
        assert!(parsed.attachments[0].data.starts_with(b"%PDF-1.4"));
    }

    #[tokio::test]
    async fn scoring_engine_applies_thresholds_and_weight_overrides() {
        let raw = b"Subject: WIN FREE MONEY NOW\r\n\r\nClick here!";
        let ctx = ScanContext::from_raw(raw.to_vec()).expect("parse");

        let mut overrides = HashMap::new();
        overrides.insert("MISSING_FROM".into(), 6.0);

        let mut engine = ScoringEngine::new(ThresholdsConfig::default(), overrides);
        engine.add_rule(Arc::new(HeaderSanityRule));

        let verdict = engine.scan(&ctx).await.expect("scan");
        assert!(
            verdict.score >= 10.0,
            "expected score >= 10, got {}",
            verdict.score
        );
        assert_eq!(verdict.action, Action::SoftReject);
        assert!(verdict.headers.iter().any(|(k, _)| k == "X-MxShield-Score"));
        assert!(verdict
            .headers
            .iter()
            .any(|(k, _)| k == "Authentication-Results"));
    }
}

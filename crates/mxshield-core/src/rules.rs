use async_trait::async_trait;

use crate::error::MxShieldError;
use crate::scoring::{Rule, ScanContext, SymbolHit};

/// Built-in structural RFC 5322 header validation rule.
#[derive(Debug, Default)]
pub struct HeaderSanityRule;

#[async_trait]
impl Rule for HeaderSanityRule {
    fn name(&self) -> &'static str {
        "header_sanity"
    }

    async fn evaluate(&self, ctx: &ScanContext) -> Result<Vec<SymbolHit>, MxShieldError> {
        let mut hits = Vec::new();
        let msg = &ctx.message;

        if msg.from.is_none() {
            hits.push(SymbolHit::new(
                "MISSING_FROM",
                3.0,
                "Message is missing a From header",
            ));
        }
        if msg.date.is_none() {
            hits.push(SymbolHit::new(
                "MISSING_DATE",
                1.5,
                "Message is missing a Date header",
            ));
        }
        if msg.message_id.is_none() {
            hits.push(SymbolHit::new(
                "MISSING_MID",
                2.0,
                "Message is missing a Message-ID header",
            ));
        }
        if msg.to.is_empty() {
            hits.push(SymbolHit::new(
                "MISSING_TO",
                1.0,
                "Message has no To header (undisclosed recipients)",
            ));
        }

        if let Some(subj) = msg.subject.as_deref() {
            let trimmed = subj.trim();
            if trimmed.is_empty() {
                hits.push(SymbolHit::new(
                    "EMPTY_SUBJECT",
                    1.0,
                    "Subject header is empty",
                ));
            } else {
                let letters: Vec<char> = trimmed.chars().filter(|c| c.is_alphabetic()).collect();
                if letters.len() >= 10 && letters.iter().all(|c| c.is_uppercase()) {
                    hits.push(SymbolHit::new(
                        "SUBJECT_ALL_CAPS",
                        2.0,
                        "Subject line is written entirely in uppercase",
                    ));
                }
            }
        } else {
            hits.push(SymbolHit::new(
                "MISSING_SUBJECT",
                1.5,
                "Message is missing a Subject header",
            ));
        }

        if let (Some(env_from), Some(hdr_domain)) = (
            ctx.envelope_from
                .as_deref()
                .and_then(crate::mime::extract_email_domain),
            msg.from_domain(),
        ) {
            if env_from != hdr_domain {
                hits.push(
                    SymbolHit::new(
                        "FROM_ENV_MISMATCH",
                        1.5,
                        "Envelope MAIL FROM domain differs from header From domain",
                    )
                    .with_option(format!("{env_from} != {hdr_domain}")),
                );
            }
        }

        Ok(hits)
    }
}

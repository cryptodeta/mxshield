//! Phishing & Business Email Compromise (BEC) heuristic rules (14 built-in rules).

use crate::core::mime::extract_email_domain;
use crate::core::scoring::{ScanContext, SymbolHit};

use super::headers::{
    domains_related, extract_display_name, extract_email_address, find_mixed_script_token,
};
use super::{RuleCategory, RuleDescriptor};

const URL_SHORTENERS: &[&str] = &[
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "cutt.ly",
    "rebrand.ly",
    "rb.gy",
    "tiny.cc",
    "shorturl.at",
];

const PROTECTED_BRANDS: &[(&str, &[&str])] = &[
    ("paypal", &["paypal.com", "paypal.me"]),
    (
        "microsoft account",
        &["microsoft.com", "live.com", "office.com", "office365.com"],
    ),
    ("apple id", &["apple.com", "icloud.com"]),
    ("docusign", &["docusign.com", "docusign.net"]),
    ("bank of america", &["bankofamerica.com", "bofa.com"]),
    ("chase bank", &["chase.com", "jpmorgan.com"]),
    ("dhl express", &["dhl.com"]),
    ("fedex", &["fedex.com"]),
];

pub fn descriptors() -> Vec<RuleDescriptor> {
    vec![
        RuleDescriptor::new("DISPLAY_NAME_SPOOF", RuleCategory::PhishingBec, 4.5, "From display name contains an email address or domain differing from the actual From address"),
        RuleDescriptor::new("HOMOGLYPH_IDN_DOMAIN", RuleCategory::PhishingBec, 4.5, "Sender or URL domain uses Punycode IDN or mixed-script homoglyph characters"),
        RuleDescriptor::new("SUSPICIOUS_URL_SHORTENER", RuleCategory::PhishingBec, 1.5, "Message contains a link through a URL shortening service"),
        RuleDescriptor::new("CREDENTIAL_HARVEST_FORM", RuleCategory::PhishingBec, 6.0, "HTML body contains an embedded form with a password or credential input"),
        RuleDescriptor::new("BEC_URGENT_WIRE_TRANSFER", RuleCategory::PhishingBec, 5.0, "Message combines wire/bank transfer instructions with urgency or secrecy"),
        RuleDescriptor::new("BEC_GIFT_CARD_SCAM", RuleCategory::PhishingBec, 5.5, "Message urgently requests gift card purchases and code delivery"),
        RuleDescriptor::new("INVOICE_URGENCY_LURE", RuleCategory::PhishingBec, 3.0, "Invoice or payment lure paired with urgent threat or deadline pressure"),
        RuleDescriptor::new("EXTERNAL_REPLY_TO_MISMATCH", RuleCategory::PhishingBec, 3.0, "Reply-To points to an unrelated external domain"),
        RuleDescriptor::new("ACCOUNT_SUSPENSION_LURE", RuleCategory::PhishingBec, 3.5, "Message threatens imminent account suspension unless verified"),
        RuleDescriptor::new("CRYPTO_SEXTORTION_SCAM", RuleCategory::PhishingBec, 6.0, "Cryptocurrency ransom/blackmail demand detected"),
        RuleDescriptor::new("LOTTERY_ADVANCE_FEE_SCAM", RuleCategory::PhishingBec, 5.0, "Advance-fee, lottery, or inheritance scam lure detected"),
        RuleDescriptor::new("BRAND_IMPERSONATION_MISMATCH", RuleCategory::PhishingBec, 4.0, "Display name or subject impersonates a protected brand from an unrelated domain"),
        RuleDescriptor::new("MFA_CODE_PHISH_LURE", RuleCategory::PhishingBec, 4.0, "Message solicits a one-time passcode, MFA code, or password"),
        RuleDescriptor::new("URGENT_PAYROLL_DIVERSION", RuleCategory::PhishingBec, 4.5, "Message requests an urgent payroll or direct-deposit bank change"),
    ]
}

pub fn evaluate(ctx: &ScanContext) -> Vec<SymbolHit> {
    let mut hits = Vec::new();
    let msg = &ctx.message;
    let from_dom = msg.from_domain();
    let from_addr = msg.from.as_deref().and_then(extract_email_address);
    let from_dn = msg.from.as_deref().and_then(extract_display_name);
    let subj_lower = msg.subject.as_deref().unwrap_or("").to_ascii_lowercase();
    let body_lower = msg.combined_text().to_ascii_lowercase();
    let all_lower = format!("{subj_lower} {body_lower}");

    // 24. DISPLAY_NAME_SPOOF
    if let (Some(ref dn), Some(ref actual_addr)) = (&from_dn, &from_addr) {
        if let Some(spoofed_email) = find_embedded_email(dn) {
            if spoofed_email != *actual_addr {
                hits.push(
                    SymbolHit::new(
                        "DISPLAY_NAME_SPOOF",
                        4.5,
                        "From display name contains an email address differing from the actual From address",
                    )
                    .with_option(format!("{spoofed_email} != {actual_addr}")),
                );
            }
        }
    }

    // 25. HOMOGLYPH_IDN_DOMAIN
    let mut homoglyph_target: Option<String> = None;
    if let Some(ref fd) = from_dom {
        if is_homoglyph_or_punycode_domain(fd) {
            homoglyph_target = Some(fd.clone());
        }
    }
    if homoglyph_target.is_none() {
        for url in &msg.urls {
            if let Some(host) = extract_url_host(url) {
                if is_homoglyph_or_punycode_domain(&host) {
                    homoglyph_target = Some(host);
                    break;
                }
            }
        }
    }
    if let Some(target) = homoglyph_target {
        hits.push(
            SymbolHit::new(
                "HOMOGLYPH_IDN_DOMAIN",
                4.5,
                "Sender or URL domain uses Punycode IDN or mixed-script homoglyph characters",
            )
            .with_option(target),
        );
    }

    // 26. SUSPICIOUS_URL_SHORTENER
    for url in &msg.urls {
        if let Some(host) = extract_url_host(url) {
            if URL_SHORTENERS.iter().any(|&s| host == s) {
                hits.push(
                    SymbolHit::new(
                        "SUSPICIOUS_URL_SHORTENER",
                        1.5,
                        "Message contains a link through a URL shortening service",
                    )
                    .with_option(host),
                );
                break;
            }
        }
    }

    // 27. CREDENTIAL_HARVEST_FORM
    let html_lower = msg.html_body.to_ascii_lowercase();
    if html_lower.contains("<form")
        && (html_lower.contains("type=\"password\"")
            || html_lower.contains("type='password'")
            || html_lower.contains("type=password")
            || (html_lower.contains("<input") && html_lower.contains("password")))
    {
        hits.push(SymbolHit::new(
            "CREDENTIAL_HARVEST_FORM",
            6.0,
            "HTML body contains an embedded form with a password or credential input",
        ));
    }

    // 28. BEC_URGENT_WIRE_TRANSFER
    let has_wire = all_lower.contains("wire transfer")
        || all_lower.contains("bank transfer")
        || all_lower.contains("swift code")
        || all_lower.contains("routing number")
        || all_lower.contains("iban");
    let has_urgency_secrecy = all_lower.contains("urgent")
        || all_lower.contains("confidential")
        || all_lower.contains("do not call")
        || all_lower.contains("in a meeting")
        || all_lower.contains("before close of business")
        || all_lower.contains("same day")
        || all_lower.contains("immediately");
    if has_wire && has_urgency_secrecy {
        hits.push(SymbolHit::new(
            "BEC_URGENT_WIRE_TRANSFER",
            5.0,
            "Message combines wire/bank transfer instructions with urgency or secrecy",
        ));
    }

    // 29. BEC_GIFT_CARD_SCAM
    let has_gift_card = all_lower.contains("gift card")
        || all_lower.contains("apple card")
        || all_lower.contains("google play card")
        || all_lower.contains("steam card")
        || all_lower.contains("itunes card");
    let has_card_action = all_lower.contains("scratch")
        || all_lower.contains("send me the code")
        || all_lower.contains("send the codes")
        || all_lower.contains("photo of the back")
        || all_lower.contains("buy")
        || all_lower.contains("purchase")
        || all_lower.contains("urgent");
    if has_gift_card && has_card_action {
        hits.push(SymbolHit::new(
            "BEC_GIFT_CARD_SCAM",
            5.5,
            "Message urgently requests gift card purchases and code delivery",
        ));
    }

    // 30. INVOICE_URGENCY_LURE
    let has_invoice = all_lower.contains("invoice")
        || all_lower.contains("overdue payment")
        || all_lower.contains("remittance");
    let has_pressure = all_lower.contains("pay immediately")
        || all_lower.contains("within 24 hours")
        || all_lower.contains("final notice")
        || all_lower.contains("legal action")
        || all_lower.contains("account will be suspended")
        || all_lower.contains("avoid service interruption");
    if has_invoice && has_pressure {
        hits.push(SymbolHit::new(
            "INVOICE_URGENCY_LURE",
            3.0,
            "Invoice or payment lure paired with urgent threat or deadline pressure",
        ));
    }

    // 31. EXTERNAL_REPLY_TO_MISMATCH
    if let (Some(reply_to), Some(ref fd)) = (msg.header("reply-to"), &from_dom) {
        if let Some(rt_dom) = extract_email_domain(reply_to) {
            if !domains_related(&rt_dom, fd) {
                hits.push(
                    SymbolHit::new(
                        "EXTERNAL_REPLY_TO_MISMATCH",
                        3.0,
                        "Reply-To points to an unrelated external domain",
                    )
                    .with_option(format!("{rt_dom} != {fd}")),
                );
            }
        }
    }

    // 32. ACCOUNT_SUSPENSION_LURE
    let has_suspend = all_lower.contains("account suspended")
        || all_lower.contains("account will be suspended")
        || all_lower.contains("account has been locked")
        || all_lower.contains("mailbox will be deactivated")
        || all_lower.contains("verify your account immediately")
        || all_lower.contains("confirm your identity within 24");
    if has_suspend {
        hits.push(SymbolHit::new(
            "ACCOUNT_SUSPENSION_LURE",
            3.5,
            "Message threatens imminent account suspension unless verified",
        ));
    }

    // 33. CRYPTO_SEXTORTION_SCAM
    let has_crypto = all_lower.contains("bitcoin")
        || all_lower.contains("btc wallet")
        || all_lower.contains("usdt")
        || all_lower.contains("crypto wallet");
    let has_blackmail = all_lower.contains("webcam")
        || all_lower.contains("compromising video")
        || all_lower.contains("hacked your device")
        || all_lower.contains("all your contacts")
        || all_lower.contains("pay the ransom");
    if has_crypto && has_blackmail {
        hits.push(SymbolHit::new(
            "CRYPTO_SEXTORTION_SCAM",
            6.0,
            "Cryptocurrency ransom/blackmail demand detected",
        ));
    }

    // 34. LOTTERY_ADVANCE_FEE_SCAM
    let has_windfall = all_lower.contains("million dollars")
        || all_lower.contains("lottery winner")
        || all_lower.contains("claim your prize")
        || all_lower.contains("unclaimed inheritance")
        || all_lower.contains("next of kin");
    let has_fee = all_lower.contains("processing fee")
        || all_lower.contains("release fee")
        || all_lower.contains("beneficiary")
        || all_lower.contains("claim now")
        || all_lower.contains("bank details");
    if has_windfall && has_fee {
        hits.push(SymbolHit::new(
            "LOTTERY_ADVANCE_FEE_SCAM",
            5.0,
            "Advance-fee, lottery, or inheritance scam lure detected",
        ));
    }

    // 35. BRAND_IMPERSONATION_MISMATCH
    if let Some(ref fd) = from_dom {
        let claim_text = format!(
            "{} {}",
            from_dn.as_deref().unwrap_or("").to_ascii_lowercase(),
            subj_lower
        );
        for &(brand, valid_domains) in PROTECTED_BRANDS {
            if claim_text.contains(brand)
                && !valid_domains.iter().any(|&vd| domains_related(fd, vd))
            {
                hits.push(
                    SymbolHit::new(
                        "BRAND_IMPERSONATION_MISMATCH",
                        4.0,
                        "Display name or subject impersonates a protected brand from an unrelated domain",
                    )
                    .with_option(format!("{brand} from {fd}")),
                );
                break;
            }
        }
    }

    // 36. MFA_CODE_PHISH_LURE
    let has_mfa = all_lower.contains("verification code")
        || all_lower.contains("one-time passcode")
        || all_lower.contains("mfa code")
        || all_lower.contains("2fa code");
    let has_solicit = all_lower.contains("reply with the code")
        || all_lower.contains("send me the code")
        || all_lower.contains("enter your password and code")
        || all_lower.contains("confirm your password");
    if has_mfa && has_solicit {
        hits.push(SymbolHit::new(
            "MFA_CODE_PHISH_LURE",
            4.0,
            "Message solicits a one-time passcode, MFA code, or password",
        ));
    }

    // 37. URGENT_PAYROLL_DIVERSION
    let has_payroll = all_lower.contains("direct deposit")
        || all_lower.contains("payroll account")
        || all_lower.contains("salary bank account");
    let has_change_req = all_lower.contains("update my bank")
        || all_lower.contains("change my bank")
        || all_lower.contains("new routing number")
        || all_lower.contains("before next pay cycle")
        || all_lower.contains("this pay period");
    if has_payroll && has_change_req {
        hits.push(SymbolHit::new(
            "URGENT_PAYROLL_DIVERSION",
            4.5,
            "Message requests an urgent payroll or direct-deposit bank change",
        ));
    }

    hits
}

pub(crate) fn extract_url_host(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let authority = rest.split('/').next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or("");
    let host = if host_port.starts_with('[') {
        host_port
            .trim_start_matches('[')
            .split(']')
            .next()
            .unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty() {
        None
    } else {
        Some(clean)
    }
}

fn find_embedded_email(text: &str) -> Option<String> {
    for token in text.split(|c: char| {
        c.is_whitespace() || matches!(c, '(' | ')' | '[' | ']' | '<' | '>' | ',' | ';')
    }) {
        let clean = token
            .trim_matches('"')
            .trim_matches('\'')
            .to_ascii_lowercase();
        if let Some((local, dom)) = clean.split_once('@') {
            if !local.is_empty() && dom.contains('.') && !dom.contains('@') {
                return Some(clean);
            }
        }
    }
    None
}

fn is_homoglyph_or_punycode_domain(domain: &str) -> bool {
    if domain.contains("xn--") {
        return true;
    }
    find_mixed_script_token(domain).is_some()
}

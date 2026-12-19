//! HTML & URI inspection heuristic rules (16 built-in rules).

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::core::mime::strip_html_tags;
use crate::core::scoring::{ScanContext, SymbolHit};

use super::headers::domains_related;
use super::phishing::extract_url_host;
use super::{RuleCategory, RuleDescriptor};

const HIGH_ABUSE_TLDS: &[&str] = &[
    ".zip", ".mov", ".xyz", ".top", ".click", ".gq", ".tk", ".ml", ".cf", ".ga", ".buzz", ".loan",
    ".icu", ".cfd",
];

const REDIRECT_PARAMS: &[&str] = &[
    "url=http",
    "redirect=http",
    "goto=http",
    "next=http",
    "dest=http",
    "target=http",
    "u=http",
];

pub fn descriptors() -> Vec<RuleDescriptor> {
    vec![
        RuleDescriptor::new(
            "HTML_HIDDEN_TEXT_CSS",
            RuleCategory::HtmlUri,
            3.5,
            "HTML uses hidden CSS styling (display:none, opacity:0, or white-on-white)",
        ),
        RuleDescriptor::new(
            "HTML_ZERO_FONT_SIZE",
            RuleCategory::HtmlUri,
            3.5,
            "HTML uses zero or near-zero font-size to hide text",
        ),
        RuleDescriptor::new(
            "HTML_DATA_URI_SCRIPT",
            RuleCategory::HtmlUri,
            5.5,
            "HTML contains a data: or javascript: URI",
        ),
        RuleDescriptor::new(
            "HTML_MISMATCHED_HREF_TEXT",
            RuleCategory::HtmlUri,
            5.0,
            "Anchor visible text displays a different URL/domain than its href target",
        ),
        RuleDescriptor::new(
            "HTML_SHORT_LINK_IMG_ONLY",
            RuleCategory::HtmlUri,
            3.0,
            "HTML message consists almost exclusively of a linked image with minimal text",
        ),
        RuleDescriptor::new(
            "URI_IP_ADDRESS",
            RuleCategory::HtmlUri,
            3.5,
            "Message contains a URL with a raw IP address host",
        ),
        RuleDescriptor::new(
            "URI_SUSPICIOUS_TLD",
            RuleCategory::HtmlUri,
            2.5,
            "Message contains a URL using a high-abuse top-level domain",
        ),
        RuleDescriptor::new(
            "URI_EXCESSIVE_REDIRECTS",
            RuleCategory::HtmlUri,
            3.0,
            "URL contains nested redirect parameters",
        ),
        RuleDescriptor::new(
            "TRACKING_PIXEL_1X1",
            RuleCategory::HtmlUri,
            0.5,
            "HTML contains a 1x1 tracking pixel image",
        ),
        RuleDescriptor::new(
            "HTML_EMBEDDED_SCRIPT_TAG",
            RuleCategory::HtmlUri,
            5.0,
            "HTML contains an embedded <script> tag or inline event handler",
        ),
        RuleDescriptor::new(
            "HTML_EMBEDDED_IFRAME",
            RuleCategory::HtmlUri,
            4.0,
            "HTML contains an embedded <iframe>, <object>, or <embed> element",
        ),
        RuleDescriptor::new(
            "HTML_META_REFRESH_REDIRECT",
            RuleCategory::HtmlUri,
            4.0,
            "HTML contains a <meta http-equiv=refresh> redirect",
        ),
        RuleDescriptor::new(
            "URI_CREDENTIAL_AT_SIGN",
            RuleCategory::HtmlUri,
            4.5,
            "URL authority contains '@' credential obfuscation",
        ),
        RuleDescriptor::new(
            "URI_EXCESSIVE_SUBDOMAINS",
            RuleCategory::HtmlUri,
            2.5,
            "URL host has an excessive number of subdomain labels",
        ),
        RuleDescriptor::new(
            "URI_UNUSUAL_PORT",
            RuleCategory::HtmlUri,
            2.5,
            "URL specifies a non-standard TCP port",
        ),
        RuleDescriptor::new(
            "HTML_EXCESSIVE_LINK_DENSITY",
            RuleCategory::HtmlUri,
            2.5,
            "HTML has an abnormally high ratio of links to visible text",
        ),
    ]
}

pub fn evaluate(ctx: &ScanContext) -> Vec<SymbolHit> {
    let mut hits = Vec::new();
    let msg = &ctx.message;
    let html = &msg.html_body;
    let html_lower = html.to_ascii_lowercase();
    let html_compact: String = html_lower.chars().filter(|c| !c.is_whitespace()).collect();

    if !html.is_empty() {
        // 38. HTML_HIDDEN_TEXT_CSS
        let has_hidden_css = html_compact.contains("display:none")
            || html_compact.contains("visibility:hidden")
            || html_compact.contains("opacity:0;")
            || html_compact.contains("opacity:0\"")
            || html_compact.contains("opacity:0'")
            || (html_compact.contains("color:#fff") && html_compact.contains("background:#fff"))
            || (html_compact.contains("color:white")
                && html_compact.contains("background-color:white"));
        if has_hidden_css {
            hits.push(SymbolHit::new(
                "HTML_HIDDEN_TEXT_CSS",
                3.5,
                "HTML uses hidden CSS styling (display:none, opacity:0, or white-on-white)",
            ));
        }

        // 39. HTML_ZERO_FONT_SIZE
        let has_zero_font = html_compact.contains("font-size:0px")
            || html_compact.contains("font-size:0pt")
            || html_compact.contains("font-size:0;")
            || html_compact.contains("font-size:0\"")
            || html_compact.contains("font-size:1px");
        if has_zero_font {
            hits.push(SymbolHit::new(
                "HTML_ZERO_FONT_SIZE",
                3.5,
                "HTML uses zero or near-zero font-size to hide text",
            ));
        }

        // 40. HTML_DATA_URI_SCRIPT
        if html_compact.contains("data:text/html")
            || html_compact.contains("data:application/")
            || html_compact.contains("href=\"javascript:")
            || html_compact.contains("href='javascript:")
            || html_compact.contains("src=\"javascript:")
        {
            hits.push(SymbolHit::new(
                "HTML_DATA_URI_SCRIPT",
                5.5,
                "HTML contains a data: or javascript: URI",
            ));
        }

        // 41. HTML_MISMATCHED_HREF_TEXT
        if let Some((text_dom, href_dom)) = find_mismatched_anchor(html) {
            hits.push(
                SymbolHit::new(
                    "HTML_MISMATCHED_HREF_TEXT",
                    5.0,
                    "Anchor visible text displays a different URL/domain than its href target",
                )
                .with_option(format!("{text_dom} -> {href_dom}")),
            );
        }

        // 42. HTML_SHORT_LINK_IMG_ONLY
        let visible_text = strip_html_tags(html);
        let visible_chars = visible_text
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .len();
        if html_lower.contains("<a ")
            && html_lower.contains("<img")
            && visible_chars < 40
            && msg.text_body.trim().len() < 40
        {
            hits.push(SymbolHit::new(
                "HTML_SHORT_LINK_IMG_ONLY",
                3.0,
                "HTML message consists almost exclusively of a linked image with minimal text",
            ));
        }

        // 46. TRACKING_PIXEL_1X1
        if has_tracking_pixel(&html_lower) {
            hits.push(SymbolHit::new(
                "TRACKING_PIXEL_1X1",
                0.5,
                "HTML contains a 1x1 tracking pixel image",
            ));
        }

        // 47. HTML_EMBEDDED_SCRIPT_TAG
        if html_lower.contains("<script")
            || html_lower.contains("onerror=")
            || html_lower.contains("onload=")
            || html_lower.contains("onclick=\"javascript:")
        {
            hits.push(SymbolHit::new(
                "HTML_EMBEDDED_SCRIPT_TAG",
                5.0,
                "HTML contains an embedded <script> tag or inline event handler",
            ));
        }

        // 48. HTML_EMBEDDED_IFRAME
        if html_lower.contains("<iframe")
            || html_lower.contains("<object")
            || html_lower.contains("<embed")
        {
            hits.push(SymbolHit::new(
                "HTML_EMBEDDED_IFRAME",
                4.0,
                "HTML contains an embedded <iframe>, <object>, or <embed> element",
            ));
        }

        // 49. HTML_META_REFRESH_REDIRECT
        if html_lower.contains("http-equiv=\"refresh\"")
            || html_lower.contains("http-equiv='refresh'")
            || html_lower.contains("http-equiv=refresh")
        {
            hits.push(SymbolHit::new(
                "HTML_META_REFRESH_REDIRECT",
                4.0,
                "HTML contains a <meta http-equiv=refresh> redirect",
            ));
        }

        // 53. HTML_EXCESSIVE_LINK_DENSITY
        let anchor_count = html_lower.matches("<a ").count();
        if anchor_count > 10 && visible_chars < 200 {
            hits.push(
                SymbolHit::new(
                    "HTML_EXCESSIVE_LINK_DENSITY",
                    2.5,
                    "HTML has an abnormally high ratio of links to visible text",
                )
                .with_option(format!("{anchor_count} links / {visible_chars} chars")),
            );
        }
    }

    // URL-based rules
    let mut flagged_ip = false;
    let mut flagged_tld = false;
    let mut flagged_redirect = false;
    let mut flagged_at = false;
    let mut flagged_subdomains = false;
    let mut flagged_port = false;

    for url in &msg.urls {
        let lower = url.to_ascii_lowercase();
        let rest = lower
            .strip_prefix("https://")
            .or_else(|| lower.strip_prefix("http://"))
            .unwrap_or(&lower);
        let authority = rest.split('/').next().unwrap_or("");

        // 50. URI_CREDENTIAL_AT_SIGN
        if !flagged_at && authority.contains('@') {
            flagged_at = true;
            hits.push(
                SymbolHit::new(
                    "URI_CREDENTIAL_AT_SIGN",
                    4.5,
                    "URL authority contains '@' credential obfuscation",
                )
                .with_option(url.clone()),
            );
        }

        if let Some(host) = extract_url_host(url) {
            // 43. URI_IP_ADDRESS
            if !flagged_ip && (host.parse::<Ipv4Addr>().is_ok() || host.parse::<Ipv6Addr>().is_ok())
            {
                flagged_ip = true;
                hits.push(
                    SymbolHit::new(
                        "URI_IP_ADDRESS",
                        3.5,
                        "Message contains a URL with a raw IP address host",
                    )
                    .with_option(url.clone()),
                );
            }

            // 44. URI_SUSPICIOUS_TLD
            if !flagged_tld && HIGH_ABUSE_TLDS.iter().any(|&tld| host.ends_with(tld)) {
                flagged_tld = true;
                hits.push(
                    SymbolHit::new(
                        "URI_SUSPICIOUS_TLD",
                        2.5,
                        "Message contains a URL using a high-abuse top-level domain",
                    )
                    .with_option(host.clone()),
                );
            }

            // 51. URI_EXCESSIVE_SUBDOMAINS
            if !flagged_subdomains
                && host.parse::<Ipv4Addr>().is_err()
                && host.split('.').count() >= 5
            {
                flagged_subdomains = true;
                hits.push(
                    SymbolHit::new(
                        "URI_EXCESSIVE_SUBDOMAINS",
                        2.5,
                        "URL host has an excessive number of subdomain labels",
                    )
                    .with_option(host),
                );
            }
        }

        // 45. URI_EXCESSIVE_REDIRECTS
        if !flagged_redirect
            && (REDIRECT_PARAMS.iter().any(|p| lower.contains(p))
                || lower.matches("http://").count() + lower.matches("https://").count() >= 2)
        {
            flagged_redirect = true;
            hits.push(
                SymbolHit::new(
                    "URI_EXCESSIVE_REDIRECTS",
                    3.0,
                    "URL contains nested redirect parameters",
                )
                .with_option(url.clone()),
            );
        }

        // 52. URI_UNUSUAL_PORT
        if !flagged_port {
            let host_port = authority.rsplit('@').next().unwrap_or("");
            if !host_port.starts_with('[') {
                if let Some((_, port_str)) = host_port.rsplit_once(':') {
                    if let Ok(port) = port_str.parse::<u16>() {
                        if !matches!(port, 80 | 443 | 8080 | 8443) {
                            flagged_port = true;
                            hits.push(
                                SymbolHit::new(
                                    "URI_UNUSUAL_PORT",
                                    2.5,
                                    "URL specifies a non-standard TCP port",
                                )
                                .with_option(format!("port {port}")),
                            );
                        }
                    }
                }
            }
        }
    }

    hits
}

fn find_mismatched_anchor(html: &str) -> Option<(String, String)> {
    let lower = html.to_ascii_lowercase();
    let mut offset = 0usize;
    while let Some(a_rel) = lower[offset..].find("<a ") {
        let a_start = offset + a_rel;
        let Some(tag_end_rel) = lower[a_start..].find('>') else {
            break;
        };
        let tag_end = a_start + tag_end_rel;
        let tag_slice = &html[a_start..=tag_end];
        let Some(close_rel) = lower[tag_end + 1..].find("</a>") else {
            break;
        };
        let inner = strip_html_tags(&html[tag_end + 1..tag_end + 1 + close_rel]);
        offset = tag_end + 1 + close_rel + 4;

        if let Some(href) = extract_href_attr(tag_slice) {
            if let Some(href_host) = extract_url_host(&href) {
                if let Some(text_host) = extract_visible_domain(inner.trim()) {
                    if !domains_related(&text_host, &href_host) {
                        return Some((text_host, href_host));
                    }
                }
            }
        }
    }
    None
}

fn extract_href_attr(tag: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let pos = lower.find("href=")?;
    let rest = tag[pos + 5..].trim_start();
    if let Some(stripped) = rest.strip_prefix('"') {
        let end = stripped.find('"')?;
        Some(stripped[..end].trim().to_string())
    } else if let Some(stripped) = rest.strip_prefix('\'') {
        let end = stripped.find('\'')?;
        Some(stripped[..end].trim().to_string())
    } else {
        let end = rest
            .find(|c: char| c.is_whitespace() || c == '>')
            .unwrap_or(rest.len());
        Some(rest[..end].trim().to_string())
    }
}

fn extract_visible_domain(text: &str) -> Option<String> {
    if text.starts_with("http://") || text.starts_with("https://") {
        return extract_url_host(text);
    }
    let first = text.split_whitespace().next()?;
    if text.split_whitespace().count() == 1 && first.contains('.') && !first.contains('@') {
        let host = first.split('/').next().unwrap_or("").to_ascii_lowercase();
        let parts: Vec<&str> = host.split('.').collect();
        if parts.len() >= 2
            && parts
                .iter()
                .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
        {
            if let Some(tld) = parts.last() {
                if tld.len() >= 2 && tld.chars().all(|c| c.is_ascii_alphabetic()) {
                    return Some(host);
                }
            }
        }
    }
    None
}

fn has_tracking_pixel(html_lower: &str) -> bool {
    let mut rest = html_lower;
    while let Some(pos) = rest.find("<img") {
        let after = &rest[pos..];
        let end = after.find('>').unwrap_or(after.len());
        let tag = &after[..end];
        let w1 = tag.contains("width=\"1\"")
            || tag.contains("width='1'")
            || tag.contains("width=1 ")
            || tag.contains("width:1px");
        let h1 = tag.contains("height=\"1\"")
            || tag.contains("height='1'")
            || tag.contains("height=1 ")
            || tag.contains("height:1px");
        if w1 && h1 {
            return true;
        }
        if end == after.len() {
            break;
        }
        rest = &after[end + 1..];
    }
    false
}

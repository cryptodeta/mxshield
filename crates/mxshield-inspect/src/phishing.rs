use mxshield_core::SymbolHit;

const URL_SHORTENERS: &[&str] = &[
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "cutt.ly",
    "rebrand.ly",
];

const SUSPICIOUS_TLDS: &[&str] = &[
    ".zip", ".mov", ".xyz", ".top", ".click", ".gq", ".tk", ".ml", ".cf",
];

/// Evaluate extracted URLs for common phishing and obfuscation patterns.
pub fn inspect_urls(urls: &[String]) -> Vec<SymbolHit> {
    let mut hits = Vec::new();
    let mut flagged_ip = false;
    let mut flagged_punycode = false;
    let mut flagged_at = false;
    let mut flagged_shortener = false;
    let mut flagged_tld = false;

    for url in urls {
        let rest = url
            .strip_prefix("https://")
            .or_else(|| url.strip_prefix("http://"))
            .unwrap_or(url);
        let authority = rest.split('/').next().unwrap_or("");

        if !flagged_at && authority.contains('@') {
            flagged_at = true;
            hits.push(
                SymbolHit::new(
                    "URL_CREDENTIAL_TRICK",
                    4.5,
                    "URL authority contains '@' credential obfuscation",
                )
                .with_option(url.clone()),
            );
        }

        let host_port = authority.rsplit('@').next().unwrap_or("");
        let host = host_port
            .split(':')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();

        if !flagged_ip && host.parse::<std::net::Ipv4Addr>().is_ok() {
            flagged_ip = true;
            hits.push(
                SymbolHit::new(
                    "URL_IP_LITERAL",
                    3.5,
                    "Message contains a raw IP-literal URL",
                )
                .with_option(url.clone()),
            );
        }

        if !flagged_punycode && host.contains("xn--") {
            flagged_punycode = true;
            hits.push(
                SymbolHit::new(
                    "URL_PUNYCODE_IDN",
                    3.0,
                    "Message URL uses Punycode/IDN homograph encoding",
                )
                .with_option(host.clone()),
            );
        }

        if !flagged_shortener && URL_SHORTENERS.iter().any(|&s| host == s) {
            flagged_shortener = true;
            hits.push(
                SymbolHit::new(
                    "URL_SHORTENER",
                    1.5,
                    "Message uses a URL shortening service",
                )
                .with_option(host.clone()),
            );
        }

        if !flagged_tld && SUSPICIOUS_TLDS.iter().any(|&tld| host.ends_with(tld)) {
            flagged_tld = true;
            hits.push(
                SymbolHit::new(
                    "URL_SUSPICIOUS_TLD",
                    2.0,
                    "Message URL uses a high-abuse top-level domain",
                )
                .with_option(host),
            );
        }
    }

    hits
}

use base64::Engine as _;
use serde::{Deserialize, Serialize};

use crate::core::error::MxShieldError;

/// A single RFC 5322 header pair (preserving original case in name).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Header {
    pub name: String,
    pub value: String,
}

/// A decoded MIME attachment extracted from a message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attachment {
    pub filename: Option<String>,
    pub content_type: String,
    pub content_disposition: Option<String>,
    pub data: Vec<u8>,
}

/// Structured representation of a parsed RFC 5322 / MIME email message.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ParsedMessage {
    pub headers: Vec<Header>,
    pub from: Option<String>,
    pub to: Vec<String>,
    pub subject: Option<String>,
    pub message_id: Option<String>,
    pub in_reply_to: Option<String>,
    pub references: Vec<String>,
    pub date: Option<String>,
    pub content_type: String,
    pub text_body: String,
    pub html_body: String,
    pub raw_body: Vec<u8>,
    pub attachments: Vec<Attachment>,
    pub urls: Vec<String>,
}

impl ParsedMessage {
    /// Parse a raw RFC 5322 / MIME byte slice into a `ParsedMessage`.
    pub fn parse(raw: &[u8]) -> Result<Self, MxShieldError> {
        if raw.is_empty() {
            return Err(MxShieldError::MimeParse("empty message".into()));
        }

        let (header_bytes, body_bytes) = split_headers_and_body(raw);
        let headers = parse_headers(header_bytes);

        let mut msg = Self {
            from: first_header(&headers, "from"),
            to: all_headers(&headers, "to"),
            subject: first_header(&headers, "subject"),
            message_id: first_header(&headers, "message-id"),
            in_reply_to: first_header(&headers, "in-reply-to"),
            references: first_header(&headers, "references")
                .map(|v| v.split_whitespace().map(str::to_string).collect())
                .unwrap_or_default(),
            date: first_header(&headers, "date"),
            content_type: first_header(&headers, "content-type")
                .unwrap_or_else(|| "text/plain; charset=utf-8".into()),
            raw_body: body_bytes.to_vec(),
            headers,
            ..Self::default()
        };

        let ct_header = msg.content_type.clone();
        let cte = first_header(&msg.headers, "content-transfer-encoding");
        let cd = first_header(&msg.headers, "content-disposition");
        parse_mime_entity(
            &ct_header,
            cte.as_deref(),
            cd.as_deref(),
            body_bytes,
            &mut msg,
            0,
        );

        let mut urls = Vec::new();
        extract_urls(&msg.text_body, &mut urls);
        extract_urls(&msg.html_body, &mut urls);
        urls.sort();
        urls.dedup();
        msg.urls = urls;

        Ok(msg)
    }

    /// Return the first header matching name (case-insensitive).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .map(|h| h.value.as_str())
    }

    /// Return all headers matching name (case-insensitive).
    pub fn headers_named<'a>(&'a self, name: &'a str) -> Vec<&'a str> {
        self.headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case(name))
            .map(|h| h.value.as_str())
            .collect()
    }

    /// Extract the domain part of the From header address, if present.
    pub fn from_domain(&self) -> Option<String> {
        self.from.as_deref().and_then(extract_email_domain)
    }

    /// Combined plain text view (text body plus HTML stripped of tags).
    pub fn combined_text(&self) -> String {
        let mut out = String::new();
        if !self.text_body.is_empty() {
            out.push_str(&self.text_body);
            out.push('\n');
        }
        if !self.html_body.is_empty() {
            out.push_str(&strip_html_tags(&self.html_body));
        }
        out
    }
}

/// Extract the lowercase domain from an RFC 5322 address like "Alice" <alice@example.com>.
pub fn extract_email_domain(addr: &str) -> Option<String> {
    let trimmed = addr.trim();
    let candidate = if let (Some(start), Some(end)) = (trimmed.find('<'), trimmed.rfind('>')) {
        if start < end {
            &trimmed[start + 1..end]
        } else {
            trimmed
        }
    } else {
        trimmed
    };
    let (_, domain) = candidate.trim().rsplit_once('@')?;
    let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if domain.is_empty() {
        None
    } else {
        Some(domain)
    }
}

/// Strip HTML tags into plain whitespace-separated text.
pub fn strip_html_tags(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut in_tag = false;
    for ch in html.chars() {
        match ch {
            '<' => {
                in_tag = true;
                out.push(' ');
            }
            '>' => in_tag = false,
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    out
}

fn split_headers_and_body(raw: &[u8]) -> (&[u8], &[u8]) {
    if let Some(pos) = find_subslice(raw, b"\r\n\r\n") {
        (&raw[..pos], &raw[pos + 4..])
    } else if let Some(pos) = find_subslice(raw, b"\n\n") {
        (&raw[..pos], &raw[pos + 2..])
    } else {
        (raw, b"")
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn parse_headers(header_bytes: &[u8]) -> Vec<Header> {
    let text = String::from_utf8_lossy(header_bytes);
    let mut headers: Vec<Header> = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        if (line.starts_with(' ') || line.starts_with('\t')) && !headers.is_empty() {
            if let Some(last) = headers.last_mut() {
                last.value.push(' ');
                last.value.push_str(line.trim());
            }
        } else if let Some((name, val)) = line.split_once(':') {
            headers.push(Header {
                name: name.trim().to_string(),
                value: val.trim().to_string(),
            });
        }
    }
    headers
}

fn first_header(headers: &[Header], name: &str) -> Option<String> {
    headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .map(|h| h.value.clone())
}

fn all_headers(headers: &[Header], name: &str) -> Vec<String> {
    headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case(name))
        .map(|h| h.value.clone())
        .collect()
}

fn parse_mime_entity(
    content_type: &str,
    transfer_encoding: Option<&str>,
    content_disposition: Option<&str>,
    body: &[u8],
    out: &mut ParsedMessage,
    depth: usize,
) {
    if depth > 10 {
        return;
    }

    let media_type = content_type
        .split(';')
        .next()
        .unwrap_or("text/plain")
        .trim()
        .to_ascii_lowercase();

    if media_type.starts_with("multipart/") {
        if let Some(boundary) = extract_param(content_type, "boundary") {
            for part in split_multipart(body, &boundary) {
                let (p_hdr_bytes, p_body) = split_headers_and_body(part);
                let p_hdrs = parse_headers(p_hdr_bytes);
                let p_ct = first_header(&p_hdrs, "content-type")
                    .unwrap_or_else(|| "text/plain; charset=utf-8".into());
                let p_cte = first_header(&p_hdrs, "content-transfer-encoding");
                let p_cd = first_header(&p_hdrs, "content-disposition");
                parse_mime_entity(
                    &p_ct,
                    p_cte.as_deref(),
                    p_cd.as_deref(),
                    p_body,
                    out,
                    depth + 1,
                );
            }
            return;
        }
    }

    let decoded = decode_transfer_encoding(body, transfer_encoding);
    let filename = content_disposition
        .and_then(|cd| extract_param(cd, "filename"))
        .or_else(|| extract_param(content_type, "name"));
    let is_attachment = content_disposition
        .is_some_and(|cd| cd.to_ascii_lowercase().starts_with("attachment"))
        || filename.is_some();

    if is_attachment {
        out.attachments.push(Attachment {
            filename,
            content_type: media_type,
            content_disposition: content_disposition.map(ToString::to_string),
            data: decoded,
        });
    } else if media_type == "text/plain" {
        if !out.text_body.is_empty() {
            out.text_body.push('\n');
        }
        out.text_body.push_str(&String::from_utf8_lossy(&decoded));
    } else if media_type == "text/html" {
        if !out.html_body.is_empty() {
            out.html_body.push('\n');
        }
        out.html_body.push_str(&String::from_utf8_lossy(&decoded));
    } else if !decoded.is_empty() {
        out.attachments.push(Attachment {
            filename,
            content_type: media_type,
            content_disposition: content_disposition.map(ToString::to_string),
            data: decoded,
        });
    }
}

fn extract_param(header_value: &str, key: &str) -> Option<String> {
    for part in header_value.split(';').skip(1) {
        let part = part.trim();
        if let Some((k, v)) = part.split_once('=') {
            if k.trim().eq_ignore_ascii_case(key) {
                let v = v.trim().trim_matches('"').trim_matches('\'');
                if !v.is_empty() {
                    return Some(v.to_string());
                }
            }
        }
    }
    None
}

fn split_multipart<'a>(body: &'a [u8], boundary: &str) -> Vec<&'a [u8]> {
    let delim = format!("--{boundary}");
    let delim_bytes = delim.as_bytes();
    let mut parts = Vec::new();
    let mut cursor = 0usize;

    while let Some(rel) = find_subslice(&body[cursor..], delim_bytes) {
        let start = cursor + rel + delim_bytes.len();
        if start >= body.len() {
            break;
        }
        if body[start..].starts_with(b"--") {
            break;
        }
        let content_start = if body[start..].starts_with(b"\r\n") {
            start + 2
        } else if body[start..].starts_with(b"\n") {
            start + 1
        } else {
            start
        };
        if let Some(next_rel) = find_subslice(&body[content_start..], delim_bytes) {
            let mut end = content_start + next_rel;
            if end >= 2 && &body[end - 2..end] == b"\r\n" {
                end -= 2;
            } else if end >= 1 && body[end - 1] == b'\n' {
                end -= 1;
            }
            if end >= content_start {
                parts.push(&body[content_start..end]);
            }
            cursor = content_start + next_rel;
        } else {
            parts.push(&body[content_start..]);
            break;
        }
    }
    parts
}

fn decode_transfer_encoding(body: &[u8], encoding: Option<&str>) -> Vec<u8> {
    let enc = encoding.unwrap_or("7bit").trim().to_ascii_lowercase();
    match enc.as_str() {
        "base64" => {
            let cleaned: Vec<u8> = body
                .iter()
                .copied()
                .filter(|b| !b.is_ascii_whitespace())
                .collect();
            base64::engine::general_purpose::STANDARD
                .decode(&cleaned)
                .unwrap_or_else(|_| body.to_vec())
        }
        "quoted-printable" => decode_quoted_printable(body),
        _ => body.to_vec(),
    }
}

fn decode_quoted_printable(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] == b'=' {
            if i + 2 < input.len() && input[i + 1] == b'\r' && input[i + 2] == b'\n' {
                i += 3;
                continue;
            }
            if i + 1 < input.len() && input[i + 1] == b'\n' {
                i += 2;
                continue;
            }
            if i + 2 < input.len() {
                if let (Some(hi), Some(lo)) = (hex_val(input[i + 1]), hex_val(input[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(input[i]);
        i += 1;
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn extract_urls(text: &str, out: &mut Vec<String>) {
    let mut remaining = text;
    while let Some(idx) = remaining
        .find("http://")
        .into_iter()
        .chain(remaining.find("https://"))
        .min()
    {
        let slice = &remaining[idx..];
        let end = slice
            .find(|c: char| {
                c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ')' | ']' | '}' | ',')
            })
            .unwrap_or(slice.len());
        let url = slice[..end].trim_end_matches(['.', ';', ':', '!']);
        if url.len() > 8 {
            out.push(url.to_string());
        }
        remaining = &slice[end..];
    }
}

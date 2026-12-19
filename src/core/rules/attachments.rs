//! Attachment & Archive security heuristic rules (11 built-in rules).

use crate::core::scoring::{ScanContext, SymbolHit};

use super::{RuleCategory, RuleDescriptor};

const DANGEROUS_EXTS: &[&str] = &[
    "exe", "scr", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "hta", "iso", "img", "lnk",
    "msi", "dll", "jar", "chm", "wsf", "pif", "com", "cpl",
];

const DOCUMENT_EXTS: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "jpg", "jpeg", "png", "csv",
    "zip",
];

const VBA_AUTOEXEC_KEYWORDS: &[&str] = &[
    "autoopen",
    "auto_open",
    "document_open",
    "workbook_open",
    "autoexec",
    "auto_close",
    "wscript.shell",
    "createobject(\"wscript",
    "powershell -enc",
];

const BIDI_OVERRIDE_CHARS: &[char] = &[
    '\u{202A}', '\u{202B}', '\u{202D}', '\u{202E}', '\u{2066}', '\u{2067}', '\u{2068}',
];

pub fn descriptors() -> Vec<RuleDescriptor> {
    vec![
        RuleDescriptor::new(
            "DOUBLE_EXTENSION_EXECUTABLE",
            RuleCategory::AttachmentArchive,
            7.0,
            "Attachment uses a deceptive double extension ending in an executable/script",
        ),
        RuleDescriptor::new(
            "PASSWORD_PROTECTED_ZIP",
            RuleCategory::AttachmentArchive,
            4.5,
            "Attachment is a password-protected/encrypted ZIP archive",
        ),
        RuleDescriptor::new(
            "SVG_EMBEDDED_SCRIPT",
            RuleCategory::AttachmentArchive,
            6.5,
            "SVG attachment contains embedded JavaScript or event handlers",
        ),
        RuleDescriptor::new(
            "HTML_ATTACHMENT_SMUGGLING",
            RuleCategory::AttachmentArchive,
            5.5,
            "HTML attachment contains script, form, or smuggling primitives",
        ),
        RuleDescriptor::new(
            "MACRO_AUTOEXEC_KEYWORD",
            RuleCategory::AttachmentArchive,
            6.0,
            "Attachment contains VBA macro auto-execution keywords",
        ),
        RuleDescriptor::new(
            "DANGEROUS_SCRIPT_ATTACHMENT",
            RuleCategory::AttachmentArchive,
            6.0,
            "Attachment has a dangerous executable or script file extension",
        ),
        RuleDescriptor::new(
            "ARCHIVE_BOMB_SUSPECTED",
            RuleCategory::AttachmentArchive,
            6.5,
            "ZIP attachment exhibits zip-bomb compression ratio or uncompressed size",
        ),
        RuleDescriptor::new(
            "ONE_NOTE_ATTACHMENT",
            RuleCategory::AttachmentArchive,
            4.5,
            "Attachment is a Microsoft OneNote (.one) file",
        ),
        RuleDescriptor::new(
            "RTF_EMBEDDED_OBJECT",
            RuleCategory::AttachmentArchive,
            5.0,
            "RTF attachment contains an embedded OLE/ActiveX object",
        ),
        RuleDescriptor::new(
            "PDF_ACTIVE_CONTENT",
            RuleCategory::AttachmentArchive,
            4.5,
            "PDF attachment contains JavaScript, OpenAction, or Launch triggers",
        ),
        RuleDescriptor::new(
            "ATTACHMENT_FILENAME_SPOOF_RLO",
            RuleCategory::AttachmentArchive,
            6.0,
            "Attachment filename contains Unicode Bidi/RLO spoofing characters",
        ),
    ]
}

pub fn evaluate(ctx: &ScanContext) -> Vec<SymbolHit> {
    let mut hits = Vec::new();
    let msg = &ctx.message;

    for att in &msg.attachments {
        let filename = att.filename.as_deref().unwrap_or("");
        let lower_name = filename.to_ascii_lowercase();
        let ct_lower = att.content_type.to_ascii_lowercase();

        // 64. ATTACHMENT_FILENAME_SPOOF_RLO
        if filename.chars().any(|c| BIDI_OVERRIDE_CHARS.contains(&c)) {
            hits.push(
                SymbolHit::new(
                    "ATTACHMENT_FILENAME_SPOOF_RLO",
                    6.0,
                    "Attachment filename contains Unicode Bidi/RLO spoofing characters",
                )
                .with_option(filename),
            );
        }

        // 54 & 59. DOUBLE_EXTENSION_EXECUTABLE / DANGEROUS_SCRIPT_ATTACHMENT
        let parts: Vec<&str> = lower_name.split('.').collect();
        if let Some(&last_ext) = parts.last() {
            if parts.len() >= 3 && DANGEROUS_EXTS.contains(&last_ext) {
                let prev = parts[parts.len() - 2];
                if DOCUMENT_EXTS.contains(&prev) {
                    hits.push(
                        SymbolHit::new(
                            "DOUBLE_EXTENSION_EXECUTABLE",
                            7.0,
                            "Attachment uses a deceptive double extension ending in an executable/script",
                        )
                        .with_option(filename),
                    );
                }
            }
            if parts.len() >= 2 && DANGEROUS_EXTS.contains(&last_ext) {
                hits.push(
                    SymbolHit::new(
                        "DANGEROUS_SCRIPT_ATTACHMENT",
                        6.0,
                        "Attachment has a dangerous executable or script file extension",
                    )
                    .with_option(filename),
                );
            }
            // 61. ONE_NOTE_ATTACHMENT
            if parts.len() >= 2 && last_ext == "one" {
                hits.push(
                    SymbolHit::new(
                        "ONE_NOTE_ATTACHMENT",
                        4.5,
                        "Attachment is a Microsoft OneNote (.one) file",
                    )
                    .with_option(filename),
                );
            }
        }

        // 55 & 60. PASSWORD_PROTECTED_ZIP / ARCHIVE_BOMB_SUSPECTED (header-level pure check)
        if att.data.starts_with(b"PK\x03\x04") {
            let (encrypted, bomb) = inspect_zip_headers(&att.data);
            if encrypted {
                hits.push(
                    SymbolHit::new(
                        "PASSWORD_PROTECTED_ZIP",
                        4.5,
                        "Attachment is a password-protected/encrypted ZIP archive",
                    )
                    .with_option(filename),
                );
            }
            if bomb {
                hits.push(
                    SymbolHit::new(
                        "ARCHIVE_BOMB_SUSPECTED",
                        6.5,
                        "ZIP attachment exhibits zip-bomb compression ratio or uncompressed size",
                    )
                    .with_option(filename),
                );
            }
        }

        let body_lossy = String::from_utf8_lossy(&att.data);
        let body_lower = body_lossy.to_ascii_lowercase();

        // 56. SVG_EMBEDDED_SCRIPT
        let is_svg = std::path::Path::new(filename)
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("svg"))
            || ct_lower.contains("image/svg")
            || body_lower.contains("<svg");
        if is_svg
            && (body_lower.contains("<script")
                || body_lower.contains("onload=")
                || body_lower.contains("onerror=")
                || body_lower.contains("javascript:"))
        {
            hits.push(
                SymbolHit::new(
                    "SVG_EMBEDDED_SCRIPT",
                    6.5,
                    "SVG attachment contains embedded JavaScript or event handlers",
                )
                .with_option(filename),
            );
        }

        // 57. HTML_ATTACHMENT_SMUGGLING
        let is_html_att = std::path::Path::new(filename).extension().is_some_and(|e| {
            e.eq_ignore_ascii_case("html")
                || e.eq_ignore_ascii_case("htm")
                || e.eq_ignore_ascii_case("shtml")
                || e.eq_ignore_ascii_case("mhtml")
        }) || ct_lower.starts_with("text/html");
        if is_html_att
            && (body_lower.contains("<script")
                || body_lower.contains("<form")
                || body_lower.contains("atob(")
                || body_lower.contains("window.location")
                || body_lower.contains("new blob("))
        {
            hits.push(
                SymbolHit::new(
                    "HTML_ATTACHMENT_SMUGGLING",
                    5.5,
                    "HTML attachment contains script, form, or smuggling primitives",
                )
                .with_option(filename),
            );
        }

        // 58. MACRO_AUTOEXEC_KEYWORD
        if let Some(kw) = VBA_AUTOEXEC_KEYWORDS
            .iter()
            .find(|&&k| body_lower.contains(k))
        {
            hits.push(
                SymbolHit::new(
                    "MACRO_AUTOEXEC_KEYWORD",
                    6.0,
                    "Attachment contains VBA macro auto-execution keywords",
                )
                .with_option(format!("{filename}:{kw}")),
            );
        }

        // 62. RTF_EMBEDDED_OBJECT
        if att.data.starts_with(b"{\\rtf")
            && (body_lower.contains("\\objdata")
                || body_lower.contains("\\objocx")
                || body_lower.contains("\\objemb")
                || body_lower.contains("\\objlink"))
        {
            hits.push(
                SymbolHit::new(
                    "RTF_EMBEDDED_OBJECT",
                    5.0,
                    "RTF attachment contains an embedded OLE/ActiveX object",
                )
                .with_option(filename),
            );
        }

        // 63. PDF_ACTIVE_CONTENT
        if att.data.starts_with(b"%PDF-")
            && (body_lower.contains("/javascript")
                || body_lower.contains("/js ")
                || body_lower.contains("/js(")
                || body_lower.contains("/openaction")
                || body_lower.contains("/launch"))
        {
            hits.push(
                SymbolHit::new(
                    "PDF_ACTIVE_CONTENT",
                    4.5,
                    "PDF attachment contains JavaScript, OpenAction, or Launch triggers",
                )
                .with_option(filename),
            );
        }
    }

    hits
}

/// Fast, panic-free scan of ZIP local file headers & central directory records for encryption bit 0
/// and zip-bomb ratio (>100:1) or uncompressed size (>25 MiB).
fn inspect_zip_headers(data: &[u8]) -> (bool, bool) {
    const MAX_UNCOMPRESSED: u64 = 25 * 1024 * 1024;
    const MAX_RATIO: f64 = 100.0;

    let mut encrypted = false;
    let mut bomb = false;
    let mut total_uncompressed: u64 = 0;

    // Walk local file header signatures PK\x03\x04 (30 bytes fixed header)
    let mut pos = 0usize;
    let mut seen_entries = 0usize;
    while pos + 30 <= data.len() && seen_entries < 2000 {
        if &data[pos..pos + 4] == b"PK\x03\x04" {
            seen_entries += 1;
            let flags = u16::from_le_bytes([data[pos + 6], data[pos + 7]]);
            if (flags & 0x0001) != 0 {
                encrypted = true;
            }
            let comp = u64::from(u32::from_le_bytes([
                data[pos + 18],
                data[pos + 19],
                data[pos + 20],
                data[pos + 21],
            ]));
            let uncomp = u64::from(u32::from_le_bytes([
                data[pos + 22],
                data[pos + 23],
                data[pos + 24],
                data[pos + 25],
            ]));
            total_uncompressed = total_uncompressed.saturating_add(uncomp);
            if uncomp > 0
                && ((uncomp as f64) / (comp.max(1) as f64) > MAX_RATIO
                    || total_uncompressed > MAX_UNCOMPRESSED)
            {
                bomb = true;
            }
            let name_len = usize::from(u16::from_le_bytes([data[pos + 26], data[pos + 27]]));
            let extra_len = usize::from(u16::from_le_bytes([data[pos + 28], data[pos + 29]]));
            let step = 30usize
                .saturating_add(name_len)
                .saturating_add(extra_len)
                .saturating_add(usize::try_from(comp).unwrap_or(0));
            if step == 0 {
                break;
            }
            pos = pos.saturating_add(step);
        } else {
            pos += 1;
        }
    }
    (encrypted, bomb)
}

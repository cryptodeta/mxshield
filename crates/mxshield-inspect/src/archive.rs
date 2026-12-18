//! Bounded ZIP and OOXML (.docx, .xlsx, .xlsm, .docm, .pptx) security inspector.

use std::io::{Cursor, Read};
use std::path::Path;

use crate::magic::{file_extension, has_double_extension, is_dangerous_extension};
use crate::ole2::{inspect_ole2, Ole2Findings};

const MAX_XML_INSPECT_BYTES: u64 = 512 * 1024;
const MAX_VBA_BIN_BYTES: u64 = 4 * 1024 * 1024;

const DDE_PATTERNS: &[&str] = &[
    "ddeauto",
    "dde ",
    "cmd|",
    "powershell",
    "wscript.shell",
    "=hyperlink(",
];

/// Findings from ZIP / OOXML (.docx, .xlsx, .xlsm, .docm, .pptx) inspection.
#[derive(Debug, Clone, Default)]
pub struct ArchiveFindings {
    pub entry_count: usize,
    pub total_uncompressed_bytes: u64,
    pub has_vba_macro: bool,
    pub vba_entries: Vec<String>,
    pub dangerous_entries: Vec<String>,
    pub has_external_template: bool,
    pub has_dde_injection: bool,
    pub dde_entries: Vec<String>,
    pub has_encrypted_entry: bool,
    pub zip_bomb_suspected: bool,
    pub ole2_macro_details: Option<Ole2Findings>,
}

/// Inspect a ZIP or OOXML archive buffer for macros, DDE injection, dangerous payloads,
/// external XML relationships, encryption, and zip bombs (with strict size/ratio bounds).
pub fn inspect_zip_or_ooxml(
    data: &[u8],
    max_entries: usize,
    max_ratio: f64,
    max_uncompressed_bytes: u64,
) -> Option<ArchiveFindings> {
    let cursor = Cursor::new(data);
    let mut archive = zip::ZipArchive::new(cursor).ok()?;
    let mut findings = ArchiveFindings {
        entry_count: archive.len(),
        ..ArchiveFindings::default()
    };

    if archive.len() > max_entries {
        findings.zip_bomb_suspected = true;
    }

    let limit = archive.len().min(max_entries);
    for i in 0..limit {
        let Ok(file) = archive.by_index(i) else {
            findings.has_encrypted_entry = true;
            continue;
        };

        let name = file.name().to_string();
        let lower = name.to_ascii_lowercase();

        if file.encrypted() {
            findings.has_encrypted_entry = true;
        }

        let compressed = file.compressed_size().max(1) as f64;
        let uncompressed = file.size();
        findings.total_uncompressed_bytes = findings
            .total_uncompressed_bytes
            .saturating_add(uncompressed);

        if (uncompressed as f64) / compressed > max_ratio
            || findings.total_uncompressed_bytes > max_uncompressed_bytes
        {
            findings.zip_bomb_suspected = true;
        }

        let ext_is = |target: &str| {
            Path::new(&name)
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case(target))
        };
        if lower.ends_with("vbaproject.bin") || lower.contains("/vba/") || ext_is("vba") {
            findings.has_vba_macro = true;
            findings.vba_entries.push(name.clone());
            let mut buf = Vec::new();
            if file.take(MAX_VBA_BIN_BYTES).read_to_end(&mut buf).is_ok() {
                let ole = inspect_ole2(&buf);
                if ole.is_ole2 {
                    findings.ole2_macro_details = Some(ole);
                }
            }
            continue;
        }

        if let Some(ext) = file_extension(&name) {
            if is_dangerous_extension(&ext) || has_double_extension(&name) {
                findings.dangerous_entries.push(name.clone());
            }
        }

        if ext_is("rels") {
            let mut xml = String::new();
            if file
                .take(MAX_XML_INSPECT_BYTES)
                .read_to_string(&mut xml)
                .is_ok()
                && xml.contains("TargetMode=\"External\"")
            {
                findings.has_external_template = true;
            }
            continue;
        }

        if ext_is("xml")
            && (lower.contains("word/document")
                || lower.contains("xl/worksheets/")
                || lower.contains("xl/sharedstrings")
                || lower.contains("xl/externallinks/"))
        {
            let mut xml = String::new();
            if file
                .take(MAX_XML_INSPECT_BYTES)
                .read_to_string(&mut xml)
                .is_ok()
            {
                let xml_lower = xml.to_ascii_lowercase();
                if DDE_PATTERNS.iter().any(|p| xml_lower.contains(p)) {
                    findings.has_dde_injection = true;
                    findings.dde_entries.push(name.clone());
                }
            }
        }
    }

    Some(findings)
}

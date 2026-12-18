use std::io::{Cursor, Read};

use crate::magic::{file_extension, is_dangerous_extension};
use crate::ole2::{inspect_ole2, Ole2Findings};

/// Findings from ZIP / OOXML (.docx, .xlsx, .xlsm, .docm, .pptx) inspection.
#[derive(Debug, Clone, Default)]
pub struct ArchiveFindings {
    pub entry_count: usize,
    pub has_vba_macro: bool,
    pub vba_entries: Vec<String>,
    pub dangerous_entries: Vec<String>,
    pub has_external_template: bool,
    pub has_encrypted_entry: bool,
    pub zip_bomb_suspected: bool,
    pub ole2_macro_details: Option<Ole2Findings>,
}

/// Inspect a ZIP or OOXML archive buffer for macros, dangerous payloads,
/// external template injection, encryption, and zip bombs.
pub fn inspect_zip_or_ooxml(
    data: &[u8],
    max_entries: usize,
    max_ratio: f64,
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
        let Ok(mut file) = archive.by_index(i) else {
            findings.has_encrypted_entry = true;
            continue;
        };

        let name = file.name().to_string();
        let lower = name.to_ascii_lowercase();

        if file.encrypted() {
            findings.has_encrypted_entry = true;
        }

        let compressed = file.compressed_size().max(1) as f64;
        let uncompressed = file.size() as f64;
        if uncompressed > 1_000_000.0 && (uncompressed / compressed) > max_ratio {
            findings.zip_bomb_suspected = true;
        }

        // OOXML macro payloads
        if lower.ends_with("vbaproject.bin") || lower.ends_with("vbadata.xml") {
            findings.has_vba_macro = true;
            findings.vba_entries.push(name.clone());

            if lower.ends_with("vbaproject.bin") && file.size() <= 4 * 1024 * 1024 {
                let mut buf = Vec::with_capacity(file.size() as usize);
                if file.read_to_end(&mut buf).is_ok() {
                    let ole = inspect_ole2(&buf);
                    if ole.is_valid_ole2 {
                        findings.ole2_macro_details = Some(ole);
                    }
                }
            }
        }

        // Embedded dangerous executables inside archive
        if let Some(ext) = file_extension(&lower) {
            if is_dangerous_extension(&ext) {
                findings.dangerous_entries.push(name.clone());
            }
        }

        // External OOXML template injection check in .rels files
        if std::path::Path::new(&lower)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("rels"))
            && file.size() <= 256 * 1024
        {
            let mut xml = String::new();
            if file.read_to_string(&mut xml).is_ok()
                && xml.contains("TargetMode=\"External\"")
                && (xml.contains("attachedTemplate") || xml.contains("oleObject"))
            {
                findings.has_external_template = true;
            }
        }
    }

    Some(findings)
}

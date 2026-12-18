/// Findings from native Rust OLE2 Compound File Binary Format (CFBF) macro inspection.
#[derive(Debug, Clone, Default)]
pub struct Ole2Findings {
    pub is_valid_ole2: bool,
    pub has_vba_macro: bool,
    pub matched_streams: Vec<String>,
    pub suspicious_indicators: Vec<String>,
}

const OLE2_SIGNATURE: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];

const VBA_STREAM_NAMES: &[&str] = &[
    "vba",
    "macros",
    "_vba_project",
    "_vba_project_cur",
    "project",
    "projectwm",
];

const SUSPICIOUS_VBA_TOKENS: &[&str] = &[
    "AutoOpen",
    "AutoExec",
    "Auto_Open",
    "Document_Open",
    "Workbook_Open",
    "WScript.Shell",
    "CreateObject",
    "PowerShell",
    "URLDownloadToFile",
    "cmd.exe",
    "Shell(",
];

/// Inspect a raw OLE2 compound document (e.g. legacy .doc/.xls/.ppt or vbaProject.bin)
/// for VBA macro storages and suspicious auto-exec/shell indicators.
pub fn inspect_ole2(data: &[u8]) -> Ole2Findings {
    let mut findings = Ole2Findings::default();
    if data.len() < 512 || !data.starts_with(&OLE2_SIGNATURE) {
        return findings;
    }
    findings.is_valid_ole2 = true;

    // Sector size is 2^sector_shift (offset 0x1E, u16 LE): 9 -> 512 bytes, 12 -> 4096 bytes
    let sector_shift = u16::from_le_bytes([data[0x1E], data[0x1F]]);
    let sector_size: usize = if sector_shift == 12 { 4096 } else { 512 };

    // First directory sector location is at offset 0x30 (u32 LE)
    let first_dir_sector = u32::from_le_bytes([data[0x30], data[0x31], data[0x32], data[0x33]]);
    let dir_offset =
        512usize.saturating_add((first_dir_sector as usize).saturating_mul(sector_size));

    // Parse 128-byte CFBF directory entries starting at dir_offset (plus fallback scan)
    if dir_offset < data.len() {
        parse_directory_entries(&data[dir_offset..], &mut findings);
    }

    // Fallback: also scan raw UTF-16LE and ASCII strings for VBA indicators
    let ascii_view = String::from_utf8_lossy(data);
    let ascii_lower = ascii_view.to_ascii_lowercase();
    for indicator in SUSPICIOUS_VBA_TOKENS {
        if ascii_lower.contains(&indicator.to_ascii_lowercase())
            && !findings
                .suspicious_indicators
                .iter()
                .any(|s| s == indicator)
        {
            findings
                .suspicious_indicators
                .push((*indicator).to_string());
        }
    }

    findings
}

fn parse_directory_entries(slice: &[u8], findings: &mut Ole2Findings) {
    let max_entries = (slice.len() / 128).min(512);
    for idx in 0..max_entries {
        let entry = &slice[idx * 128..(idx + 1) * 128];
        let name_len = u16::from_le_bytes([entry[64], entry[65]]) as usize;
        if !(2..=64).contains(&name_len) {
            continue;
        }
        let raw_name = &entry[..name_len.saturating_sub(2)];
        let utf16: Vec<u16> = raw_name
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let name = String::from_utf16_lossy(&utf16);
        let lower = name.to_ascii_lowercase();
        if VBA_STREAM_NAMES.iter().any(|&v| lower == v) {
            findings.has_vba_macro = true;
            if !findings.matched_streams.iter().any(|s| s == &name) {
                findings.matched_streams.push(name);
            }
        }
    }
}

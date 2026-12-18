//! PDF dictionary and stream security scanner detecting JavaScript, OpenAction,
//! Launch actions, EmbeddedFiles, and suspicious URIs.

use std::io::Read;

use flate2::read::ZlibDecoder;
use serde::{Deserialize, Serialize};

const MAX_DECOMPRESSED_STREAM_BYTES: u64 = 2 * 1024 * 1024;
const MAX_STREAMS_TO_DECOMPRESS: usize = 32;

/// Security findings from inspecting a PDF attachment.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PdfFindings {
    pub is_pdf: bool,
    pub has_javascript: bool,
    pub has_open_action: bool,
    pub has_launch_action: bool,
    pub has_embedded_file: bool,
    pub has_uri: bool,
    pub has_xfa_or_richmedia: bool,
}

/// Inspect a PDF byte buffer (both raw dictionaries and bounded FlateDecode streams).
pub fn inspect_pdf(data: &[u8]) -> PdfFindings {
    if !data.starts_with(b"%PDF-") {
        return PdfFindings::default();
    }

    let mut findings = PdfFindings {
        is_pdf: true,
        ..PdfFindings::default()
    };

    scan_pdf_text(&String::from_utf8_lossy(data), &mut findings);

    // Also attempt bounded FlateDecode stream decompression for obfuscated PDF objects.
    let mut pos = 0usize;
    let mut streams_checked = 0usize;
    while streams_checked < MAX_STREAMS_TO_DECOMPRESS && pos < data.len() {
        let Some(rel) = find_subslice(&data[pos..], b"stream") else {
            break;
        };
        let mut s_start = pos + rel + 6;
        if data.get(s_start) == Some(&b'\r') {
            s_start += 1;
        }
        if data.get(s_start) == Some(&b'\n') {
            s_start += 1;
        }
        let Some(end_rel) = find_subslice(&data[s_start..], b"endstream") else {
            break;
        };
        let stream_bytes = &data[s_start..s_start + end_rel];
        pos = s_start + end_rel + 9;
        streams_checked += 1;

        if stream_bytes.len() >= 2 && stream_bytes[0] == 0x78 {
            let mut decoder = ZlibDecoder::new(stream_bytes).take(MAX_DECOMPRESSED_STREAM_BYTES);
            let mut decoded = Vec::new();
            if decoder.read_to_end(&mut decoded).is_ok() && !decoded.is_empty() {
                scan_pdf_text(&String::from_utf8_lossy(&decoded), &mut findings);
            }
        }
    }

    findings
}

fn scan_pdf_text(text: &str, f: &mut PdfFindings) {
    if text.contains("/JavaScript")
        || text.contains("/JS ")
        || text.contains("/JS(")
        || text.contains("/JS<")
        || text.contains("/JS\n")
        || text.contains("/JS\r")
    {
        f.has_javascript = true;
    }
    if text.contains("/OpenAction")
        || text.contains("/AA ")
        || text.contains("/AA<<")
        || text.contains("/AA\n")
    {
        f.has_open_action = true;
    }
    if text.contains("/Launch") {
        f.has_launch_action = true;
    }
    if text.contains("/EmbeddedFile") || text.contains("/EmbeddedFiles") {
        f.has_embedded_file = true;
    }
    if text.contains("/URI") {
        f.has_uri = true;
    }
    if text.contains("/XFA") || text.contains("/RichMedia") {
        f.has_xfa_or_richmedia = true;
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

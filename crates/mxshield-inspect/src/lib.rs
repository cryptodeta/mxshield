//! Deep attachment, OOXML/OLE2 macro, phishing URL, and `ClamAV` security inspection
//! (modern Rust replacement for Mailcow Olefy + olevba).

pub mod archive;
pub mod clamav;
pub mod magic;
pub mod ole2;
pub mod phishing;

use async_trait::async_trait;
use mxshield_core::config::InspectConfig;
use mxshield_core::{Attachment, MxShieldError, ParsedMessage, Rule, ScanContext, SymbolHit};
use serde::{Deserialize, Serialize};

pub use archive::{inspect_zip_or_ooxml, ArchiveFindings};
pub use clamav::{ClamAvClient, ClamAvRule, ClamAvVerdict};
pub use magic::{
    detect_magic, file_extension, has_double_extension, is_dangerous_extension,
    is_magic_extension_mismatch, MagicKind,
};
pub use ole2::{inspect_ole2, Ole2Findings};
pub use phishing::inspect_urls;

/// Detailed inspection summary for a single MIME attachment.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttachmentReport {
    pub filename: String,
    pub content_type: String,
    pub size_bytes: usize,
    pub detected_magic: String,
    pub symbols: Vec<SymbolHit>,
}

/// Full message inspection report (used by CLI inspect command and `InspectRule`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InspectionReport {
    pub attachments: Vec<AttachmentReport>,
    pub url_symbols: Vec<SymbolHit>,
}

/// Run deep attachment & URL inspection against a `ParsedMessage`.
pub fn inspect_message(msg: &ParsedMessage, config: &InspectConfig) -> InspectionReport {
    let attachments = msg
        .attachments
        .iter()
        .map(|att| inspect_attachment(att, config))
        .collect();
    let url_symbols = if config.check_phishing_urls {
        inspect_urls(&msg.urls)
    } else {
        Vec::new()
    };

    InspectionReport {
        attachments,
        url_symbols,
    }
}

/// Inspect an individual MIME attachment.
pub fn inspect_attachment(att: &Attachment, config: &InspectConfig) -> AttachmentReport {
    let filename = att
        .filename
        .clone()
        .unwrap_or_else(|| "<unnamed>".to_string());
    let detected = detect_magic(&att.data);
    let mut symbols = Vec::new();

    if has_double_extension(&filename) {
        symbols.push(
            SymbolHit::new(
                "ATTACHMENT_DOUBLE_EXT",
                7.0,
                "Attachment uses a deceptive double extension",
            )
            .with_option(filename.clone()),
        );
    }

    if let Some(ext) = file_extension(&filename) {
        if is_dangerous_extension(&ext) {
            symbols.push(
                SymbolHit::new(
                    "DANGEROUS_ATTACHMENT_EXT",
                    6.5,
                    "Attachment has a high-risk executable or script extension",
                )
                .with_option(filename.clone()),
            );
        }

        if config.check_magic_mismatch && is_magic_extension_mismatch(&ext, detected) {
            let weight = if detected.is_executable() { 9.0 } else { 5.5 };
            symbols.push(
                SymbolHit::new(
                    "MAGIC_MIME_MISMATCH",
                    weight,
                    "Attachment magic bytes do not match its file extension",
                )
                .with_option(format!("{filename} -> {}", detected.label())),
            );
        }
    }

    if config.check_ooxml_macros && detected == MagicKind::ZipOrOoxml {
        if let Some(af) = inspect_zip_or_ooxml(
            &att.data,
            config.max_archive_entries,
            config.max_compression_ratio,
        ) {
            if af.has_vba_macro {
                symbols.push(
                    SymbolHit::new(
                        "OOXML_VBA_MACRO",
                        8.0,
                        "OOXML/ZIP attachment contains a VBA macro project",
                    )
                    .with_option(format!("{filename}: {}", af.vba_entries.join(", "))),
                );
            }
            if !af.dangerous_entries.is_empty() {
                symbols.push(
                    SymbolHit::new(
                        "ARCHIVE_DANGEROUS_PAYLOAD",
                        8.5,
                        "Archive contains executable or script entries",
                    )
                    .with_option(af.dangerous_entries.join(", ")),
                );
            }
            if af.has_external_template {
                symbols.push(
                    SymbolHit::new(
                        "OOXML_EXTERNAL_TEMPLATE",
                        7.5,
                        "OOXML document references an external remote template",
                    )
                    .with_option(filename.clone()),
                );
            }
            if af.zip_bomb_suspected {
                symbols.push(
                    SymbolHit::new(
                        "ARCHIVE_ZIP_BOMB",
                        9.0,
                        "Archive exceeds safe entry count or compression ratio",
                    )
                    .with_option(filename.clone()),
                );
            }
            if af.has_encrypted_entry {
                symbols.push(
                    SymbolHit::new(
                        "ARCHIVE_ENCRYPTED",
                        2.5,
                        "Archive contains password-protected/encrypted entries",
                    )
                    .with_option(filename.clone()),
                );
            }
        }
    }

    if config.check_ole2_macros && detected == MagicKind::Ole2 {
        let ole = inspect_ole2(&att.data);
        if ole.has_vba_macro {
            symbols.push(
                SymbolHit::new(
                    "OLE2_VBA_MACRO",
                    8.5,
                    "OLE2 compound document contains VBA macro storage",
                )
                .with_option(format!("{filename}: {}", ole.matched_streams.join(", "))),
            );
        }
        if !ole.suspicious_indicators.is_empty() {
            symbols.push(
                SymbolHit::new(
                    "OLE2_SUSPICIOUS_MACRO_CODE",
                    6.0,
                    "OLE2 document contains suspicious auto-exec or shell macro tokens",
                )
                .with_option(ole.suspicious_indicators.join(", ")),
            );
        }
    }

    AttachmentReport {
        filename,
        content_type: att.content_type.clone(),
        size_bytes: att.data.len(),
        detected_magic: detected.label().to_string(),
        symbols,
    }
}

/// `ScoringEngine` Rule wrapping deep attachment, macro, and URL inspection.
#[derive(Debug)]
pub struct InspectRule {
    config: InspectConfig,
}

impl InspectRule {
    /// Construct a new `InspectRule`.
    pub fn new(config: InspectConfig) -> Self {
        Self { config }
    }
}

#[async_trait]
impl Rule for InspectRule {
    fn name(&self) -> &'static str {
        "inspect"
    }

    async fn evaluate(&self, ctx: &ScanContext) -> Result<Vec<SymbolHit>, MxShieldError> {
        if !self.config.enabled {
            return Ok(Vec::new());
        }
        let report = inspect_message(&ctx.message, &self.config);
        let mut hits = Vec::new();
        for att in report.attachments {
            hits.extend(att.symbols);
        }
        hits.extend(report.url_symbols);
        Ok(hits)
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Write};
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use zip::write::SimpleFileOptions;

    use super::*;

    fn build_synthetic_ole2_with_vba() -> Vec<u8> {
        // 512-byte CFBF header + 512-byte directory sector (first_dir_sector = 0)
        let mut buf = vec![0u8; 1024];
        buf[..8].copy_from_slice(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]);
        // sector_shift = 9 (512 bytes) at 0x1E
        buf[0x1E..0x20].copy_from_slice(&9u16.to_le_bytes());
        // first_dir_sector = 0 at 0x30
        buf[0x30..0x34].copy_from_slice(&0u32.to_le_bytes());

        // Directory entry 0 at offset 512: name "VBA" in UTF-16LE + null terminator
        let name_utf16: Vec<u16> = "VBA\0".encode_utf16().collect();
        for (i, ch) in name_utf16.iter().enumerate() {
            buf[512 + i * 2..512 + i * 2 + 2].copy_from_slice(&ch.to_le_bytes());
        }
        let byte_len = (name_utf16.len() * 2) as u16;
        buf[512 + 64..512 + 66].copy_from_slice(&byte_len.to_le_bytes());

        // Append suspicious macro payload tokens
        buf.extend_from_slice(b"Sub AutoOpen()\nShell(\"PowerShell -enc ...\")\nEnd Sub");
        buf
    }

    fn build_synthetic_xlsm_zip() -> Vec<u8> {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut cursor);
            let opts = SimpleFileOptions::default();
            zw.start_file("xl/vbaProject.bin", opts).expect("start vba");
            zw.write_all(&build_synthetic_ole2_with_vba())
                .expect("write vba");
            zw.start_file("payload.exe", opts).expect("start exe");
            zw.write_all(b"MZfakepe").expect("write exe");
            zw.finish().expect("finish zip");
        }
        cursor.into_inner()
    }

    #[test]
    fn detects_magic_byte_mismatch_for_disguised_executable() {
        let att = Attachment {
            filename: Some("invoice.pdf".into()),
            content_type: "application/pdf".into(),
            content_disposition: Some("attachment; filename=\"invoice.pdf\"".into()),
            data: b"MZ\x90\x00\x03\x00fake_pe_binary".to_vec(),
        };

        let rep = inspect_attachment(&att, &InspectConfig::default());
        assert_eq!(rep.detected_magic, "pe_executable");
        assert!(rep
            .symbols
            .iter()
            .any(|s| s.name == "MAGIC_MIME_MISMATCH" && (s.score - 9.0).abs() < 0.01));
    }

    #[test]
    fn detects_ooxml_vba_macro_and_embedded_exe() {
        let att = Attachment {
            filename: Some("budget.xlsm".into()),
            content_type: "application/vnd.ms-excel.sheet.macroEnabled.12".into(),
            content_disposition: Some("attachment".into()),
            data: build_synthetic_xlsm_zip(),
        };

        let rep = inspect_attachment(&att, &InspectConfig::default());
        assert!(rep.symbols.iter().any(|s| s.name == "OOXML_VBA_MACRO"));
        assert!(rep
            .symbols
            .iter()
            .any(|s| s.name == "ARCHIVE_DANGEROUS_PAYLOAD"));
    }

    #[test]
    fn detects_ole2_vba_macro_and_suspicious_code() {
        let att = Attachment {
            filename: Some("legacy.doc".into()),
            content_type: "application/msword".into(),
            content_disposition: Some("attachment".into()),
            data: build_synthetic_ole2_with_vba(),
        };

        let rep = inspect_attachment(&att, &InspectConfig::default());
        assert!(rep.symbols.iter().any(|s| s.name == "OLE2_VBA_MACRO"));
        assert!(rep
            .symbols
            .iter()
            .any(|s| s.name == "OLE2_SUSPICIOUS_MACRO_CODE"));
    }

    #[test]
    fn detects_phishing_url_patterns() {
        let urls = vec![
            "http://192.0.2.10/login".to_string(),
            "https://bank.com@evil.xyz/verify".to_string(),
            "https://xn--pypal-4ve.com/account".to_string(),
        ];
        let hits = inspect_urls(&urls);
        assert!(hits.iter().any(|h| h.name == "URL_IP_LITERAL"));
        assert!(hits.iter().any(|h| h.name == "URL_CREDENTIAL_TRICK"));
        assert!(hits.iter().any(|h| h.name == "URL_PUNYCODE_IDN"));
        assert!(hits.iter().any(|h| h.name == "URL_SUSPICIOUS_TLD"));
    }

    #[tokio::test]
    async fn clamav_client_parses_instream_infected_response() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.expect("accept");
            let mut cmd = [0u8; 10];
            sock.read_exact(&mut cmd).await.expect("read cmd");
            assert_eq!(&cmd, b"zINSTREAM\0");
            // Drain chunks until zero-length terminator
            loop {
                let mut len_buf = [0u8; 4];
                sock.read_exact(&mut len_buf).await.expect("read len");
                let len = u32::from_be_bytes(len_buf) as usize;
                if len == 0 {
                    break;
                }
                let mut chunk = vec![0u8; len];
                sock.read_exact(&mut chunk).await.expect("read chunk");
            }
            sock.write_all(b"stream: Eicar-Signature FOUND\0")
                .await
                .expect("write");
        });

        let client = ClamAvClient::new(addr.to_string(), Duration::from_secs(2));
        let verdict = client
            .scan_bytes(b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR")
            .await
            .expect("scan");
        assert_eq!(
            verdict,
            ClamAvVerdict::Infected("Eicar-Signature".to_string())
        );
        server.await.expect("server");
    }
}

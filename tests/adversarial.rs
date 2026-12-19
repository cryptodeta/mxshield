//! Adversarial, zip-bomb, deeply-nested MIME/ZIP/PDF/RTF, and corrupted-input hardening tests.

use std::fmt::Write as _;
use std::io::{Cursor, Write};
use std::time::Instant;

use mxshield::core::config::InspectConfig;
use mxshield::core::{Attachment, ParsedMessage};
use mxshield::inspect::archive::{inspect_zip_or_ooxml, inspect_zip_or_ooxml_with_depth};
use mxshield::inspect::ole2::inspect_ole2;
use mxshield::inspect::pdf::inspect_pdf;
use mxshield::inspect::{inspect_message, inspect_rtf};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

fn make_deflated_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut cursor);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        for (name, data) in entries {
            zw.start_file(*name, opts).expect("start_file");
            zw.write_all(data).expect("write_all");
        }
        zw.finish().expect("finish");
    }
    cursor.into_inner()
}

#[test]
fn zip_bomb_high_compression_ratio_and_uncompressed_cap_bounded() {
    let zeros = vec![0u8; 2 * 1024 * 1024];
    let bomb_zip = make_deflated_zip(&[("payload.txt", &zeros)]);
    assert!(bomb_zip.len() < 20_000, "expected high compression ratio");

    let start = Instant::now();
    let cfg = InspectConfig::default();
    assert_eq!(cfg.max_uncompressed_bytes, 25 * 1024 * 1024);
    assert!((cfg.max_compression_ratio - 100.0).abs() < f64::EPSILON);

    let findings = inspect_zip_or_ooxml(
        &bomb_zip,
        cfg.max_archive_entries,
        cfg.max_compression_ratio,
        cfg.max_uncompressed_bytes,
    )
    .expect("valid zip container");
    assert!(
        findings.zip_bomb_suspected,
        "expected zip_bomb_suspected for 1000:1 ratio bomb"
    );
    assert!(
        start.elapsed().as_secs() < 2,
        "zip bomb inspection should complete rapidly"
    );

    let mut msg = ParsedMessage::default();
    msg.attachments.push(Attachment {
        filename: Some("bomb.zip".into()),
        content_type: "application/zip".into(),
        content_disposition: Some("attachment; filename=\"bomb.zip\"".into()),
        data: bomb_zip,
    });
    let report = inspect_message(&msg, &cfg);
    let hits: Vec<_> = report.attachments.iter().flat_map(|a| &a.symbols).collect();
    assert!(
        hits.iter().any(|h| h.name == "ZIP_BOMB_SUSPECTED"),
        "expected ZIP_BOMB_SUSPECTED symbol, got {:?}",
        hits.iter().map(|h| &h.name).collect::<Vec<_>>()
    );
}

#[test]
fn deeply_nested_zip_archive_hits_depth_cap_without_panic() {
    let mut current = make_deflated_zip(&[("leaf.txt", b"hello")]);
    for depth in 0..8 {
        let name = format!("layer_{depth}.zip");
        current = make_deflated_zip(&[(&name, &current)]);
    }

    let start = Instant::now();
    let findings =
        inspect_zip_or_ooxml_with_depth(&current, 100, 100.0, 25 * 1024 * 1024, 3).expect("zip");
    assert!(findings.nested_depth_exceeded);
    assert!(start.elapsed().as_secs() < 2);
}

#[test]
fn deeply_nested_mime_multipart_parses_safely_with_bounded_depth() {
    let mut raw = String::from(
        "From: alice@example.com\r\nTo: bob@example.org\r\nSubject: Deep MIME\r\nMIME-Version: 1.0\r\n",
    );
    raw.push_str("Content-Type: multipart/mixed; boundary=\"B0\"\r\n\r\n");
    for i in 0..25 {
        let _ = write!(
            raw,
            "--B{i}\r\nContent-Type: multipart/mixed; boundary=\"B{}\"\r\n\r\n",
            i + 1
        );
    }
    raw.push_str("--B25\r\nContent-Type: text/plain\r\n\r\nDeep leaf text\r\n--B25--\r\n");
    for i in (0..25).rev() {
        let _ = write!(raw, "--B{i}--\r\n");
    }

    let start = Instant::now();
    let parsed = ParsedMessage::parse(raw.as_bytes()).expect("should not panic or error");
    assert_eq!(parsed.subject.as_deref(), Some("Deep MIME"));
    assert!(start.elapsed().as_secs() < 2);
}

#[test]
fn corrupted_and_adversarial_zip_ole2_pdf_rtf_never_panic() {
    let cfg = InspectConfig::default();

    let adversarial_payloads: Vec<(&str, &str, Vec<u8>)> = vec![
        (
            "truncated.zip",
            "application/zip",
            b"PK\x03\x04\x14\x00\x00\x00\x08\x00corrupt".to_vec(),
        ),
        (
            "corrupt_ole2.doc",
            "application/msword",
            [b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1".as_slice(), &[0xFF; 200]].concat(),
        ),
        (
            "adversarial.pdf",
            "application/pdf",
            b"%PDF-1.7\n1 0 obj << /OpenAction 1 0 R /JS (x) /FlateDecode >> stream\n\x78\x9c\xff\xff\xff\xff\nendstream\n%%EOF".to_vec(),
        ),
        (
            "deep_braces.rtf",
            "application/rtf",
            [
                b"{\\rtf1".as_slice(),
                &vec![b'{'; 5000],
                b"\\objdata 414243",
                &vec![b'}'; 5000],
            ]
            .concat(),
        ),
        (
            "random_garbage.bin",
            "application/octet-stream",
            (0..4096).map(|i| ((i * 73 + 19) % 256) as u8).collect(),
        ),
    ];

    let start = Instant::now();
    for (filename, ct, data) in adversarial_payloads {
        let _ = inspect_zip_or_ooxml(&data, 100, 100.0, 25 * 1024 * 1024);
        let _ = inspect_ole2(&data);
        let _ = inspect_pdf(&data);
        let _ = inspect_rtf(&data);

        let mut msg = ParsedMessage::default();
        msg.attachments.push(Attachment {
            filename: Some(filename.into()),
            content_type: ct.into(),
            content_disposition: None,
            data,
        });
        let _ = inspect_message(&msg, &cfg);
    }
    assert!(
        start.elapsed().as_secs() < 2,
        "adversarial corpus should complete rapidly"
    );
}

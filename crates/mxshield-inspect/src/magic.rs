/// Detected file format from leading magic bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MagicKind {
    Pdf,
    ZipOrOoxml,
    Ole2,
    PeExecutable,
    ElfExecutable,
    MachO,
    Gzip,
    Rtf,
    Png,
    Jpeg,
    Gif,
    Script,
    Unknown,
}

impl MagicKind {
    /// Human-readable label for reporting.
    pub fn label(self) -> &'static str {
        match self {
            Self::Pdf => "pdf",
            Self::ZipOrOoxml => "zip/ooxml",
            Self::Ole2 => "ole2",
            Self::PeExecutable => "pe_executable",
            Self::ElfExecutable => "elf_executable",
            Self::MachO => "macho_executable",
            Self::Gzip => "gzip",
            Self::Rtf => "rtf",
            Self::Png => "png",
            Self::Jpeg => "jpeg",
            Self::Gif => "gif",
            Self::Script => "script",
            Self::Unknown => "unknown",
        }
    }

    /// True if the detected magic represents an executable binary or script.
    pub fn is_executable(self) -> bool {
        matches!(
            self,
            Self::PeExecutable | Self::ElfExecutable | Self::MachO | Self::Script
        )
    }
}

/// Detect file format from raw leading magic bytes.
pub fn detect_magic(data: &[u8]) -> MagicKind {
    if data.starts_with(b"%PDF-") {
        MagicKind::Pdf
    } else if data.starts_with(b"PK\x03\x04")
        || data.starts_with(b"PK\x05\x06")
        || data.starts_with(b"PK\x07\x08")
    {
        MagicKind::ZipOrOoxml
    } else if data.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) {
        MagicKind::Ole2
    } else if data.starts_with(b"MZ") {
        MagicKind::PeExecutable
    } else if data.starts_with(b"\x7FELF") {
        MagicKind::ElfExecutable
    } else if data.starts_with(&[0xCF, 0xFA, 0xED, 0xFE])
        || data.starts_with(&[0xFE, 0xED, 0xFA, 0xCF])
        || data.starts_with(&[0xCA, 0xFE, 0xBA, 0xBE])
    {
        MagicKind::MachO
    } else if data.starts_with(&[0x1F, 0x8B]) {
        MagicKind::Gzip
    } else if data.starts_with(b"{\\rtf") {
        MagicKind::Rtf
    } else if data.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        MagicKind::Png
    } else if data.starts_with(&[0xFF, 0xD8, 0xFF]) {
        MagicKind::Jpeg
    } else if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        MagicKind::Gif
    } else if data.starts_with(b"#!") || starts_with_script_tag(data) {
        MagicKind::Script
    } else {
        MagicKind::Unknown
    }
}

fn starts_with_script_tag(data: &[u8]) -> bool {
    let prefix = String::from_utf8_lossy(&data[..data.len().min(64)])
        .trim_start()
        .to_ascii_lowercase();
    prefix.starts_with("<script") || prefix.starts_with("powershell")
}

/// Extract the lowercase file extension (without leading dot), if any.
pub fn file_extension(filename: &str) -> Option<String> {
    let (_, ext) = filename.rsplit_once('.')?;
    let ext = ext.trim().to_ascii_lowercase();
    if ext.is_empty() {
        None
    } else {
        Some(ext)
    }
}

/// Check whether a filename has a suspicious double extension (e.g. invoice.pdf.exe).
pub fn has_double_extension(filename: &str) -> bool {
    let lower = filename.to_ascii_lowercase();
    let parts: Vec<&str> = lower.split('.').collect();
    if parts.len() < 3 {
        return false;
    }
    let last = parts[parts.len() - 1];
    let prev = parts[parts.len() - 2];
    let benign_doc = matches!(
        prev,
        "pdf" | "doc" | "docx" | "xls" | "xlsx" | "txt" | "jpg" | "png"
    );
    benign_doc && is_dangerous_extension(last)
}

/// Returns true for high-risk executable or script file extensions.
pub fn is_dangerous_extension(ext: &str) -> bool {
    matches!(
        ext,
        "exe"
            | "dll"
            | "scr"
            | "bat"
            | "cmd"
            | "ps1"
            | "vbs"
            | "vbe"
            | "js"
            | "jse"
            | "hta"
            | "lnk"
            | "iso"
            | "img"
            | "msi"
            | "com"
            | "pif"
            | "jar"
    )
}

/// Returns true when the detected magic bytes contradict the claimed file extension.
pub fn is_magic_extension_mismatch(ext: &str, magic: MagicKind) -> bool {
    if magic == MagicKind::Unknown {
        return false;
    }
    match ext {
        "pdf" => magic != MagicKind::Pdf,
        "docx" | "xlsx" | "pptx" | "docm" | "xlsm" | "pptm" | "zip" | "odt" | "ods" => {
            magic != MagicKind::ZipOrOoxml
        }
        "doc" | "xls" | "ppt" | "msg" => magic != MagicKind::Ole2 && magic != MagicKind::Rtf,
        "png" => magic != MagicKind::Png,
        "jpg" | "jpeg" => magic != MagicKind::Jpeg,
        "gif" => magic != MagicKind::Gif,
        "gz" | "tgz" => magic != MagicKind::Gzip,
        "txt" | "csv" | "json" | "xml" => magic.is_executable(),
        _ => false,
    }
}

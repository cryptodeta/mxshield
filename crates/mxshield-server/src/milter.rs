//! Sendmail / Postfix Milter protocol framing foundation.
//!
//! Each Milter frame on the wire is:
//!   `[4-byte big-endian length N] [1-byte command/action code] [N - 1 payload bytes]`

use mxshield_core::MxShieldError;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Maximum single Milter frame size (16 MiB).
pub const MAX_MILTER_FRAME: usize = 16 * 1024 * 1024;

/// Incoming MTA-to-filter Milter command codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MilterCommand {
    OptNeg = b'O',
    Connect = b'C',
    Helo = b'H',
    MailFrom = b'M',
    RcptTo = b'R',
    Header = b'L',
    EndOfHeaders = b'N',
    BodyChunk = b'B',
    EndOfBody = b'E',
    Abort = b'A',
    Quit = b'Q',
}

impl MilterCommand {
    /// Decode a wire byte into a known `MilterCommand`.
    pub fn from_byte(b: u8) -> Option<Self> {
        match b {
            b'O' => Some(Self::OptNeg),
            b'C' => Some(Self::Connect),
            b'H' => Some(Self::Helo),
            b'M' => Some(Self::MailFrom),
            b'R' => Some(Self::RcptTo),
            b'L' => Some(Self::Header),
            b'N' => Some(Self::EndOfHeaders),
            b'B' => Some(Self::BodyChunk),
            b'E' => Some(Self::EndOfBody),
            b'A' => Some(Self::Abort),
            b'Q' => Some(Self::Quit),
            _ => None,
        }
    }
}

/// Outgoing filter-to-MTA Milter response action codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MilterAction {
    Continue = b'c',
    Accept = b'a',
    Reject = b'r',
    TempFail = b't',
    Discard = b'd',
    AddHeader = b'h',
    ChangeHeader = b'm',
    OptNeg = b'O',
}

/// A framed Milter wire packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MilterPacket {
    pub code: u8,
    pub payload: Vec<u8>,
}

impl MilterPacket {
    /// Create a packet for a `MilterAction` with optional payload.
    pub fn action(action: MilterAction, payload: Vec<u8>) -> Self {
        Self {
            code: action as u8,
            payload,
        }
    }

    /// Build an `SMFIR_ADDHEADER` packet for adding an RFC 5322 header.
    pub fn add_header(name: &str, value: &str) -> Self {
        let mut payload = Vec::with_capacity(name.len() + value.len() + 2);
        payload.extend_from_slice(name.as_bytes());
        payload.push(0);
        payload.extend_from_slice(value.as_bytes());
        payload.push(0);
        Self::action(MilterAction::AddHeader, payload)
    }

    /// Serialize the packet to wire bytes.
    pub fn encode(&self) -> Vec<u8> {
        let len = (self.payload.len() + 1) as u32;
        let mut out = Vec::with_capacity(4 + len as usize);
        out.extend_from_slice(&len.to_be_bytes());
        out.push(self.code);
        out.extend_from_slice(&self.payload);
        out
    }

    /// Read a single `MilterPacket` from an async reader.
    pub async fn read_from<R: AsyncRead + Unpin>(
        reader: &mut R,
    ) -> Result<Option<Self>, MxShieldError> {
        let mut len_buf = [0u8; 4];
        match reader.read_exact(&mut len_buf).await {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(err) => return Err(MxShieldError::Io(err)),
        }

        let len = u32::from_be_bytes(len_buf) as usize;
        if len == 0 || len > MAX_MILTER_FRAME {
            return Err(MxShieldError::MimeParse(format!(
                "invalid milter frame length: {len}"
            )));
        }

        let mut body = vec![0u8; len];
        reader.read_exact(&mut body).await?;
        let code = body[0];
        let payload = body[1..].to_vec();
        Ok(Some(Self { code, payload }))
    }

    /// Write a `MilterPacket` to an async writer.
    pub async fn write_to<W: AsyncWrite + Unpin>(
        &self,
        writer: &mut W,
    ) -> Result<(), MxShieldError> {
        writer.write_all(&self.encode()).await?;
        Ok(())
    }
}

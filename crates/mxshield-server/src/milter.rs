//! Real Sendmail/Postfix Milter (v6) binary wire protocol server.
//!
//! Enables mxwire, Postfix, and Sendmail to stream SMTP envelope metadata, headers,
//! and body chunks over TCP and receive ADDHEADER/CHGHEADER/ACCEPT/TEMPFAIL/REJECT actions.

use std::net::IpAddr;
use std::time::Duration;

use mxshield_core::{Action, MxShieldError, ScanContext};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use crate::AppState;

/// Maximum Milter packet payload size (16 MiB).
pub const MAX_MILTER_PACKET: usize = 16 * 1024 * 1024;
const MILTER_IO_TIMEOUT: Duration = Duration::from_secs(30);

/// Milter v6 protocol version.
pub const MILTER_VERSION: u32 = 6;
/// SMFIF_ADDHDRS (0x01) | SMFIF_CHGHDRS (0x10).
pub const SMFIF_ADDHDRS: u32 = 0x0000_0001;
pub const SMFIF_CHGHDRS: u32 = 0x0000_0010;

/// Inbound Milter command codes (MTA -> filter).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MilterCommand {
    Abort = b'A',
    Body = b'B',
    Connect = b'C',
    Macro = b'D',
    BodyEob = b'E',
    Helo = b'H',
    Header = b'L',
    Mail = b'M',
    Eoh = b'N',
    OptNeg = b'O',
    Quit = b'Q',
    Rcpt = b'R',
}

impl MilterCommand {
    /// Parse a raw Milter command byte.
    pub fn from_byte(b: u8) -> Option<Self> {
        match b {
            b'A' => Some(Self::Abort),
            b'B' => Some(Self::Body),
            b'C' => Some(Self::Connect),
            b'D' => Some(Self::Macro),
            b'E' => Some(Self::BodyEob),
            b'H' => Some(Self::Helo),
            b'L' => Some(Self::Header),
            b'M' => Some(Self::Mail),
            b'N' => Some(Self::Eoh),
            b'O' => Some(Self::OptNeg),
            b'Q' => Some(Self::Quit),
            b'R' => Some(Self::Rcpt),
            _ => None,
        }
    }
}

/// Outbound Milter response codes (filter -> MTA).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MilterReply {
    Continue = b'c',
    Accept = b'a',
    Reject = b'r',
    TempFail = b't',
    AddHeader = b'h',
    ChangeHeader = b'm',
    OptNeg = b'O',
}

/// Raw length-prefixed Milter wire packet (4-byte BE length + 1-byte cmd + payload).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MilterPacket {
    pub cmd: u8,
    pub data: Vec<u8>,
}

impl MilterPacket {
    /// Construct a new packet.
    pub fn new(cmd: u8, data: Vec<u8>) -> Self {
        Self { cmd, data }
    }

    /// Encode this packet into wire bytes.
    pub fn encode(&self) -> Vec<u8> {
        let len = (self.data.len() + 1) as u32;
        let mut out = Vec::with_capacity(5 + self.data.len());
        out.extend_from_slice(&len.to_be_bytes());
        out.push(self.cmd);
        out.extend_from_slice(&self.data);
        out
    }

    /// Read one Milter packet from an async reader. Returns Ok(None) on clean EOF.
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
        if len == 0 || len > MAX_MILTER_PACKET {
            return Err(MxShieldError::Scanner(format!(
                "invalid milter packet length {len}"
            )));
        }
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf).await?;
        let cmd = buf[0];
        let data = buf[1..].to_vec();
        Ok(Some(Self { cmd, data }))
    }

    /// Write this packet to an async writer.
    pub async fn write_to<W: AsyncWrite + Unpin>(
        &self,
        writer: &mut W,
    ) -> Result<(), MxShieldError> {
        let wire = self.encode();
        writer.write_all(&wire).await?;
        writer.flush().await?;
        Ok(())
    }
}

/// Encode an SMFIR_ADDHEADER payload (name\0value\0).
pub fn encode_add_header(name: &str, value: &str) -> MilterPacket {
    let mut data = Vec::with_capacity(name.len() + value.len() + 2);
    data.extend_from_slice(name.as_bytes());
    data.push(0);
    data.extend_from_slice(value.as_bytes());
    data.push(0);
    MilterPacket::new(MilterReply::AddHeader as u8, data)
}

/// Encode an SMFIR_CHGHEADER payload (index: u32 BE + name\0value\0).
pub fn encode_chg_header(index: u32, name: &str, value: &str) -> MilterPacket {
    let mut data = Vec::with_capacity(4 + name.len() + value.len() + 2);
    data.extend_from_slice(&index.to_be_bytes());
    data.extend_from_slice(name.as_bytes());
    data.push(0);
    data.extend_from_slice(value.as_bytes());
    data.push(0);
    MilterPacket::new(MilterReply::ChangeHeader as u8, data)
}

#[derive(Debug, Default)]
struct MilterSessionState {
    client_ip: Option<IpAddr>,
    helo: Option<String>,
    mail_from: Option<String>,
    rcpt_to: Vec<String>,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl MilterSessionState {
    fn reset_message(&mut self) {
        self.mail_from = None;
        self.rcpt_to.clear();
        self.headers.clear();
        self.body.clear();
    }

    fn assemble_raw_message(&self) -> Vec<u8> {
        let mut raw = Vec::with_capacity(self.body.len() + self.headers.len() * 64 + 4);
        for (name, val) in &self.headers {
            raw.extend_from_slice(name.as_bytes());
            raw.extend_from_slice(b": ");
            raw.extend_from_slice(val.as_bytes());
            raw.extend_from_slice(b"\r\n");
        }
        raw.extend_from_slice(b"\r\n");
        raw.extend_from_slice(&self.body);
        raw
    }
}

fn parse_connect_ip(data: &[u8]) -> Option<IpAddr> {
    let nul = data.iter().position(|&b| b == 0)?;
    let rest = data.get(nul + 1..)?;
    let family = *rest.first()?;
    if family != b'4' && family != b'6' {
        return None;
    }
    // 1 byte family + 2 bytes port + NUL-terminated IP string
    let addr_bytes = rest.get(3..)?;
    let end = addr_bytes
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(addr_bytes.len());
    let addr_str = std::str::from_utf8(&addr_bytes[..end]).ok()?;
    let clean = addr_str.strip_prefix("IPv6:").unwrap_or(addr_str);
    clean.parse::<IpAddr>().ok()
}

fn parse_cstr(data: &[u8]) -> String {
    let end = data.iter().position(|&b| b == 0).unwrap_or(data.len());
    String::from_utf8_lossy(&data[..end]).into_owned()
}

fn strip_angle_brackets(s: &str) -> String {
    s.trim()
        .trim_start_matches('<')
        .trim_end_matches('>')
        .trim()
        .to_string()
}

/// Serve Milter TCP connections until the shutdown signal becomes true.
pub async fn serve_milter(
    listener: TcpListener,
    state: AppState,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), MxShieldError> {
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    tracing::info!("milter server shutting down cleanly");
                    break;
                }
            }
            accepted = listener.accept() => {
                let (stream, peer) = accepted?;
                let st = state.clone();
                st.stats.inc_milter_session();
                tokio::spawn(async move {
                    use tracing::Instrument as _;
                    let span = tracing::info_span!("milter_session", peer = %peer);
                    if let Err(err) = handle_milter_connection(stream, st).instrument(span).await {
                        tracing::debug!(peer = %peer, error = %err, "milter connection closed with error");
                    }
                });
            }
        }
    }
    Ok(())
}

/// Handle a single Milter TCP connection until SMFIC_QUIT or EOF.
pub async fn handle_milter_connection(
    mut stream: TcpStream,
    state: AppState,
) -> Result<(), MxShieldError> {
    let mut sess = MilterSessionState::default();
    let max_bytes = state.config.server.max_message_bytes;

    loop {
        let pkt =
            match tokio::time::timeout(MILTER_IO_TIMEOUT, MilterPacket::read_from(&mut stream))
                .await
            {
                Ok(Ok(Some(p))) => p,
                Ok(Ok(None)) => break,
                Ok(Err(err)) => return Err(err),
                Err(_) => {
                    tracing::debug!("milter session read timed out");
                    break;
                }
            };

        let Some(cmd) = MilterCommand::from_byte(pkt.cmd) else {
            MilterPacket::new(MilterReply::Continue as u8, Vec::new())
                .write_to(&mut stream)
                .await?;
            continue;
        };

        match cmd {
            MilterCommand::OptNeg => {
                let mut payload = Vec::with_capacity(12);
                payload.extend_from_slice(&MILTER_VERSION.to_be_bytes());
                payload.extend_from_slice(&(SMFIF_ADDHDRS | SMFIF_CHGHDRS).to_be_bytes());
                payload.extend_from_slice(&0u32.to_be_bytes());
                MilterPacket::new(MilterReply::OptNeg as u8, payload)
                    .write_to(&mut stream)
                    .await?;
            }
            MilterCommand::Connect => {
                sess.client_ip = parse_connect_ip(&pkt.data);
                MilterPacket::new(MilterReply::Continue as u8, Vec::new())
                    .write_to(&mut stream)
                    .await?;
            }
            MilterCommand::Helo => {
                sess.helo = Some(parse_cstr(&pkt.data));
                MilterPacket::new(MilterReply::Continue as u8, Vec::new())
                    .write_to(&mut stream)
                    .await?;
            }
            MilterCommand::Mail => {
                sess.reset_message();
                sess.mail_from = Some(strip_angle_brackets(&parse_cstr(&pkt.data)));
                MilterPacket::new(MilterReply::Continue as u8, Vec::new())
                    .write_to(&mut stream)
                    .await?;
            }
            MilterCommand::Rcpt => {
                sess.rcpt_to
                    .push(strip_angle_brackets(&parse_cstr(&pkt.data)));
                MilterPacket::new(MilterReply::Continue as u8, Vec::new())
                    .write_to(&mut stream)
                    .await?;
            }
            MilterCommand::Macro => {
                // SMFIC_MACRO has no reply per Sendmail Milter specification.
            }
            MilterCommand::Header => {
                if let Some(nul) = pkt.data.iter().position(|&b| b == 0) {
                    let name = String::from_utf8_lossy(&pkt.data[..nul]).into_owned();
                    let val = parse_cstr(&pkt.data[nul + 1..]);
                    sess.headers.push((name, val));
                }
                MilterPacket::new(MilterReply::Continue as u8, Vec::new())
                    .write_to(&mut stream)
                    .await?;
            }
            MilterCommand::Eoh => {
                MilterPacket::new(MilterReply::Continue as u8, Vec::new())
                    .write_to(&mut stream)
                    .await?;
            }
            MilterCommand::Body => {
                let remaining = max_bytes.saturating_sub(sess.body.len());
                let take = pkt.data.len().min(remaining);
                sess.body.extend_from_slice(&pkt.data[..take]);
                MilterPacket::new(MilterReply::Continue as u8, Vec::new())
                    .write_to(&mut stream)
                    .await?;
            }
            MilterCommand::BodyEob => {
                let raw = sess.assemble_raw_message();
                let mut ctx = ScanContext::from_raw(raw)?;
                ctx.client_ip = sess.client_ip;
                ctx.helo.clone_from(&sess.helo);
                ctx.envelope_from.clone_from(&sess.mail_from);
                ctx.envelope_to.clone_from(&sess.rcpt_to);
                ctx.hostname.clone_from(&state.config.server.hostname);

                let verdict = state.engine.scan(&ctx).await?;
                state.stats.record_action(verdict.action);

                // Emit ADDHEADER packets for all mxshield verdict headers.
                for (name, val) in &verdict.headers {
                    encode_add_header(name, val).write_to(&mut stream).await?;
                }

                // Final disposition packet.
                let final_reply = match verdict.action {
                    Action::Reject => MilterReply::Reject,
                    Action::SoftReject | Action::Greylist => MilterReply::TempFail,
                    Action::Accept | Action::AddHeader => MilterReply::Accept,
                };
                MilterPacket::new(final_reply as u8, Vec::new())
                    .write_to(&mut stream)
                    .await?;

                sess.reset_message();
            }
            MilterCommand::Abort => {
                sess.reset_message();
            }
            MilterCommand::Quit => {
                break;
            }
        }
    }

    Ok(())
}

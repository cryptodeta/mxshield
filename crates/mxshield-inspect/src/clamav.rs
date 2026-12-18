//! Async `ClamAV` (`clamd`) client supporting TCP and Unix domain sockets,
//! `PING`, `VERSION`, multi-chunk `INSTREAM` scanning, and configurable fail-open/fail-closed policy.

use std::path::PathBuf;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use mxshield_core::config::ClamAvConfig;
use mxshield_core::{MxShieldError, Rule, ScanContext, SymbolHit};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
#[cfg(unix)]
use tokio::net::UnixStream;

const INSTREAM_CHUNK_BYTES: usize = 8192;

/// Outcome of scanning a byte stream against a `ClamAV` (clamd) daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClamAvVerdict {
    Clean,
    Infected(String),
}

/// Transport endpoint for connecting to `clamd`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClamAvEndpoint {
    Tcp(String),
    #[cfg(unix)]
    Unix(PathBuf),
}

enum ClamStream {
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(UnixStream),
}

impl AsyncRead for ClamStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ClamStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_write(cx, buf),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_flush(cx),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// Async TCP & Unix-socket client for `ClamAV` clamd (`PING`, `VERSION`, and `INSTREAM` commands).
#[derive(Debug, Clone)]
pub struct ClamAvClient {
    endpoint: ClamAvEndpoint,
    timeout: Duration,
}

impl ClamAvClient {
    /// Create a new TCP `ClamAV` client targeting host:port (e.g. `127.0.0.1:3310`).
    pub fn new(address: impl Into<String>, timeout: Duration) -> Self {
        Self {
            endpoint: ClamAvEndpoint::Tcp(address.into()),
            timeout,
        }
    }

    /// Create a new Unix domain socket `ClamAV` client (e.g. `/run/clamav/clamd.ctl`).
    #[cfg(unix)]
    pub fn new_unix(socket_path: impl Into<PathBuf>, timeout: Duration) -> Self {
        Self {
            endpoint: ClamAvEndpoint::Unix(socket_path.into()),
            timeout,
        }
    }

    /// Construct a `ClamAvClient` from `ClamAvConfig` (preferring `unix_socket` when set).
    pub fn from_config(config: &ClamAvConfig) -> Self {
        let timeout = Duration::from_millis(config.timeout_ms);
        #[cfg(unix)]
        if let Some(ref sock) = config.unix_socket {
            if !sock.trim().is_empty() {
                return Self::new_unix(sock.clone(), timeout);
            }
        }
        Self::new(config.address.clone(), timeout)
    }

    async fn connect(&self) -> Result<ClamStream, MxShieldError> {
        match &self.endpoint {
            ClamAvEndpoint::Tcp(addr) => {
                let stream = tokio::time::timeout(self.timeout, TcpStream::connect(addr))
                    .await
                    .map_err(|_| MxShieldError::Scanner("clamd TCP connect timed out".into()))?
                    .map_err(|err| MxShieldError::Scanner(err.to_string()))?;
                Ok(ClamStream::Tcp(stream))
            }
            #[cfg(unix)]
            ClamAvEndpoint::Unix(path) => {
                let stream = tokio::time::timeout(self.timeout, UnixStream::connect(path))
                    .await
                    .map_err(|_| MxShieldError::Scanner("clamd Unix connect timed out".into()))?
                    .map_err(|err| MxShieldError::Scanner(err.to_string()))?;
                Ok(ClamStream::Unix(stream))
            }
        }
    }

    /// Send a `PING` command and expect `PONG`.
    pub async fn ping(&self) -> Result<bool, MxShieldError> {
        let mut stream = self.connect().await?;

        tokio::time::timeout(self.timeout, stream.write_all(b"zPING\0"))
            .await
            .map_err(|_| MxShieldError::Scanner("clamd ping write timed out".into()))?
            .map_err(|err| MxShieldError::Scanner(err.to_string()))?;

        let mut buf = [0u8; 32];
        let n = tokio::time::timeout(self.timeout, stream.read(&mut buf))
            .await
            .map_err(|_| MxShieldError::Scanner("clamd ping read timed out".into()))?
            .map_err(|err| MxShieldError::Scanner(err.to_string()))?;

        let reply = String::from_utf8_lossy(&buf[..n]);
        Ok(reply.trim_matches(['\0', '\r', '\n', ' ']) == "PONG")
    }

    /// Query the remote `clamd` daemon version string (`zVERSION\0`).
    pub async fn version(&self) -> Result<String, MxShieldError> {
        let mut stream = self.connect().await?;

        tokio::time::timeout(self.timeout, stream.write_all(b"zVERSION\0"))
            .await
            .map_err(|_| MxShieldError::Scanner("clamd version write timed out".into()))?
            .map_err(|err| MxShieldError::Scanner(err.to_string()))?;

        let mut buf = Vec::new();
        tokio::time::timeout(self.timeout, stream.read_to_end(&mut buf))
            .await
            .map_err(|_| MxShieldError::Scanner("clamd version read timed out".into()))?
            .map_err(|err| MxShieldError::Scanner(err.to_string()))?;

        let reply = String::from_utf8_lossy(&buf)
            .trim_matches(['\0', '\r', '\n', ' '])
            .to_string();
        if reply.is_empty() {
            return Err(MxShieldError::Scanner("empty clamd VERSION reply".into()));
        }
        Ok(reply)
    }

    /// Stream payload bytes to clamd using the multi-chunk `INSTREAM` protocol.
    pub async fn scan_bytes(&self, payload: &[u8]) -> Result<ClamAvVerdict, MxShieldError> {
        let mut stream = self.connect().await?;

        tokio::time::timeout(self.timeout, stream.write_all(b"zINSTREAM\0"))
            .await
            .map_err(|_| MxShieldError::Scanner("clamd INSTREAM header write timed out".into()))?
            .map_err(|err| MxShieldError::Scanner(err.to_string()))?;

        for chunk in payload.chunks(INSTREAM_CHUNK_BYTES) {
            let len_be = (chunk.len() as u32).to_be_bytes();
            tokio::time::timeout(self.timeout, async {
                stream.write_all(&len_be).await?;
                stream.write_all(chunk).await
            })
            .await
            .map_err(|_| MxShieldError::Scanner("clamd INSTREAM chunk write timed out".into()))?
            .map_err(|err| MxShieldError::Scanner(err.to_string()))?;
        }
        // Zero-length terminator chunk
        tokio::time::timeout(self.timeout, async {
            stream.write_all(&0u32.to_be_bytes()).await?;
            stream.flush().await
        })
        .await
        .map_err(|_| MxShieldError::Scanner("clamd INSTREAM terminator write timed out".into()))?
        .map_err(|err| MxShieldError::Scanner(err.to_string()))?;

        let mut reply_buf = Vec::new();
        tokio::time::timeout(self.timeout, stream.read_to_end(&mut reply_buf))
            .await
            .map_err(|_| MxShieldError::Scanner("clamd scan read timed out".into()))?
            .map_err(|err| MxShieldError::Scanner(err.to_string()))?;

        let reply = String::from_utf8_lossy(&reply_buf)
            .trim_matches(['\0', '\r', '\n', ' '])
            .to_string();

        if reply.ends_with("OK") {
            Ok(ClamAvVerdict::Clean)
        } else if let Some(sig) = reply
            .strip_prefix("stream:")
            .and_then(|s| s.strip_suffix("FOUND"))
        {
            Ok(ClamAvVerdict::Infected(sig.trim().to_string()))
        } else {
            Err(MxShieldError::Scanner(format!(
                "unexpected clamd response: {reply}"
            )))
        }
    }
}

/// Optional `ScoringEngine` Rule that forwards raw messages to clamd with configurable
/// fail-open vs fail-closed error handling.
#[derive(Debug)]
pub struct ClamAvRule {
    config: ClamAvConfig,
    client: ClamAvClient,
}

impl ClamAvRule {
    /// Construct a `ClamAvRule` from configuration.
    pub fn new(config: ClamAvConfig) -> Self {
        let client = ClamAvClient::from_config(&config);
        Self { config, client }
    }
}

#[async_trait]
impl Rule for ClamAvRule {
    fn name(&self) -> &'static str {
        "clamav"
    }

    async fn evaluate(&self, ctx: &ScanContext) -> Result<Vec<SymbolHit>, MxShieldError> {
        if !self.config.enabled {
            return Ok(Vec::new());
        }
        match self.client.scan_bytes(&ctx.raw_message).await {
            Ok(ClamAvVerdict::Clean) => Ok(Vec::new()),
            Ok(ClamAvVerdict::Infected(sig)) => Ok(vec![SymbolHit::new(
                "CLAMAV_VIRUS",
                20.0,
                "ClamAV detected malware in message",
            )
            .with_option(sig)]),
            Err(err) => {
                tracing::warn!(error = %err, fail_closed = self.config.fail_closed, "clamav scan failed");
                if self.config.fail_closed {
                    Ok(vec![SymbolHit::new(
                        "CLAMAV_SCAN_FAILED",
                        10.0,
                        format!("ClamAV scan failed under fail-closed policy: {err}"),
                    )])
                } else {
                    Ok(vec![SymbolHit::new(
                        "CLAMAV_FAIL_OPEN",
                        0.0,
                        format!("ClamAV unreachable under fail-open policy: {err}"),
                    )])
                }
            }
        }
    }
}

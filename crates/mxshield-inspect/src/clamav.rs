use std::time::Duration;

use async_trait::async_trait;
use mxshield_core::config::ClamAvConfig;
use mxshield_core::{MxShieldError, Rule, ScanContext, SymbolHit};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Outcome of scanning a byte stream against a `ClamAV` (clamd) daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClamAvVerdict {
    Clean,
    Infected(String),
}

/// Async TCP client for `ClamAV` clamd (PING and INSTREAM commands).
#[derive(Debug, Clone)]
pub struct ClamAvClient {
    address: String,
    timeout: Duration,
}

impl ClamAvClient {
    /// Create a new `ClamAV` client targeting host:port (e.g. 127.0.0.1:3310).
    pub fn new(address: impl Into<String>, timeout: Duration) -> Self {
        Self {
            address: address.into(),
            timeout,
        }
    }

    /// Send a PING command and expect PONG.
    pub async fn ping(&self) -> Result<bool, MxShieldError> {
        let mut stream = tokio::time::timeout(self.timeout, TcpStream::connect(&self.address))
            .await
            .map_err(|_| MxShieldError::Scanner("clamd connect timed out".into()))?
            .map_err(|err| MxShieldError::Scanner(err.to_string()))?;

        stream
            .write_all(b"zPING\0")
            .await
            .map_err(|err| MxShieldError::Scanner(err.to_string()))?;

        let mut buf = [0u8; 32];
        let n = tokio::time::timeout(self.timeout, stream.read(&mut buf))
            .await
            .map_err(|_| MxShieldError::Scanner("clamd ping read timed out".into()))?
            .map_err(|err| MxShieldError::Scanner(err.to_string()))?;

        let reply = String::from_utf8_lossy(&buf[..n]);
        Ok(reply.trim_matches(['\0', '\r', '\n', ' ']) == "PONG")
    }

    /// Stream payload bytes to clamd using the INSTREAM protocol.
    pub async fn scan_bytes(&self, payload: &[u8]) -> Result<ClamAvVerdict, MxShieldError> {
        let mut stream = tokio::time::timeout(self.timeout, TcpStream::connect(&self.address))
            .await
            .map_err(|_| MxShieldError::Scanner("clamd connect timed out".into()))?
            .map_err(|err| MxShieldError::Scanner(err.to_string()))?;

        stream
            .write_all(b"zINSTREAM\0")
            .await
            .map_err(|err| MxShieldError::Scanner(err.to_string()))?;

        for chunk in payload.chunks(8192) {
            let len_be = (chunk.len() as u32).to_be_bytes();
            stream
                .write_all(&len_be)
                .await
                .map_err(|err| MxShieldError::Scanner(err.to_string()))?;
            stream
                .write_all(chunk)
                .await
                .map_err(|err| MxShieldError::Scanner(err.to_string()))?;
        }
        // Zero-length terminator chunk
        stream
            .write_all(&0u32.to_be_bytes())
            .await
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

/// Optional `ScoringEngine` Rule that forwards raw messages to clamd.
#[derive(Debug)]
pub struct ClamAvRule {
    config: ClamAvConfig,
    client: ClamAvClient,
}

impl ClamAvRule {
    /// Construct a `ClamAvRule` from configuration.
    pub fn new(config: ClamAvConfig) -> Self {
        let client = ClamAvClient::new(
            config.address.clone(),
            Duration::from_millis(config.timeout_ms),
        );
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
        match self.client.scan_bytes(&ctx.raw_message).await? {
            ClamAvVerdict::Clean => Ok(Vec::new()),
            ClamAvVerdict::Infected(sig) => Ok(vec![SymbolHit::new(
                "CLAMAV_VIRUS",
                20.0,
                "ClamAV detected malware in message",
            )
            .with_option(sig)]),
        }
    }
}

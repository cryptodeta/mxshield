use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::RwLock;

use async_trait::async_trait;
use hickory_resolver::TokioAsyncResolver;
use mxshield_core::MxShieldError;

/// Async DNS lookup abstraction used by SPF, DKIM, DMARC, and DNSBL evaluators.
#[async_trait]
pub trait DnsResolver: Send + Sync {
    /// Resolve all TXT records for a domain.
    async fn lookup_txt(&self, domain: &str) -> Result<Vec<String>, MxShieldError>;

    /// Resolve IPv4 A records for a domain (used for DNSBL/SURBL checks).
    async fn lookup_a(&self, domain: &str) -> Result<Vec<Ipv4Addr>, MxShieldError>;
}

/// System-backed async DNS resolver powered by hickory-resolver.
#[derive(Debug, Clone)]
pub struct HickoryDnsResolver {
    inner: TokioAsyncResolver,
}

impl HickoryDnsResolver {
    /// Build a resolver from the host system configuration (/etc/resolv.conf).
    pub fn from_system_conf() -> Result<Self, MxShieldError> {
        let inner = TokioAsyncResolver::tokio_from_system_conf()
            .map_err(|err| MxShieldError::Dns(err.to_string()))?;
        Ok(Self { inner })
    }
}

#[async_trait]
impl DnsResolver for HickoryDnsResolver {
    async fn lookup_txt(&self, domain: &str) -> Result<Vec<String>, MxShieldError> {
        match self.inner.txt_lookup(domain).await {
            Ok(resp) => Ok(resp.iter().map(ToString::to_string).collect()),
            Err(_) => Ok(Vec::new()),
        }
    }

    async fn lookup_a(&self, domain: &str) -> Result<Vec<Ipv4Addr>, MxShieldError> {
        match self.inner.ipv4_lookup(domain).await {
            Ok(resp) => Ok(resp.iter().map(|ip| ip.0).collect()),
            Err(_) => Ok(Vec::new()),
        }
    }
}

/// Deterministic in-memory DNS resolver for unit and integration tests.
#[derive(Debug, Default)]
pub struct MockDnsResolver {
    txt: RwLock<HashMap<String, Vec<String>>>,
    a: RwLock<HashMap<String, Vec<Ipv4Addr>>>,
}

impl MockDnsResolver {
    /// Insert TXT records for a domain name.
    pub fn add_txt(&self, domain: impl Into<String>, records: Vec<String>) {
        if let Ok(mut guard) = self.txt.write() {
            guard.insert(domain.into().to_ascii_lowercase(), records);
        }
    }

    /// Insert IPv4 A records for a domain name.
    pub fn add_a(&self, domain: impl Into<String>, ips: Vec<Ipv4Addr>) {
        if let Ok(mut guard) = self.a.write() {
            guard.insert(domain.into().to_ascii_lowercase(), ips);
        }
    }
}

#[async_trait]
impl DnsResolver for MockDnsResolver {
    async fn lookup_txt(&self, domain: &str) -> Result<Vec<String>, MxShieldError> {
        let key = domain.trim_end_matches('.').to_ascii_lowercase();
        let guard = self
            .txt
            .read()
            .map_err(|_| MxShieldError::Dns("mock dns lock poisoned".into()))?;
        Ok(guard.get(&key).cloned().unwrap_or_default())
    }

    async fn lookup_a(&self, domain: &str) -> Result<Vec<Ipv4Addr>, MxShieldError> {
        let key = domain.trim_end_matches('.').to_ascii_lowercase();
        let guard = self
            .a
            .read()
            .map_err(|_| MxShieldError::Dns("mock dns lock poisoned".into()))?;
        Ok(guard.get(&key).cloned().unwrap_or_default())
    }
}

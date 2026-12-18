use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;

use clap::{Parser, Subcommand, ValueEnum};
use mxshield_auth::MockDnsResolver;
use mxshield_core::{MxShieldConfig, MxShieldError, ParsedMessage, ScanContext};
use mxshield_inspect::inspect_message;
use mxshield_server::{build_app_state, serve};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "mxshield",
    version,
    about = "Modern Rust anti-spam, email authentication, and MIME/macro security engine"
)]
struct Cli {
    /// Path to TOML configuration file (uses defaults when omitted).
    #[arg(short, long, global = true)]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Run the standalone HTTP scan/learn daemon.
    Serve {
        /// Override HTTP bind address (e.g. 0.0.0.0:11333).
        #[arg(short, long)]
        bind: Option<String>,
    },
    /// Scan a raw RFC 5322 (.eml) file and print the spam verdict.
    Scan {
        /// Path to the raw email file.
        file: PathBuf,
        /// Optional client IP address for SPF/DNSBL/guard checks.
        #[arg(long)]
        ip: Option<IpAddr>,
        /// Optional envelope MAIL FROM address.
        #[arg(long)]
        from: Option<String>,
        /// Optional envelope RCPT TO address.
        #[arg(long)]
        rcpt: Vec<String>,
        /// Optional SMTP HELO/EHLO hostname.
        #[arg(long)]
        helo: Option<String>,
        /// Disable live DNS lookups (use offline mock resolver).
        #[arg(long)]
        offline: bool,
        /// Output verdict as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Train the Bayesian classifier on a spam or ham .eml file.
    Learn {
        /// Class to train (spam or ham).
        class: LearnClass,
        /// Path to the raw email file.
        file: PathBuf,
    },
    /// Run deep attachment, OOXML/OLE2 macro, and phishing URL inspection on a .eml file.
    Inspect {
        /// Path to the raw email file.
        file: PathBuf,
        /// Output inspection report as JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum LearnClass {
    Spam,
    Ham,
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    if let Err(err) = run().await {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), MxShieldError> {
    let cli = Cli::parse();
    let mut config = match cli.config {
        Some(path) => MxShieldConfig::from_file(path)?,
        None => MxShieldConfig::default(),
    };

    match cli.command {
        Commands::Serve { bind } => {
            if let Some(addr) = bind {
                config.server.bind = addr;
            }
            serve(config).await?;
        }
        Commands::Scan {
            file,
            ip,
            from,
            rcpt,
            helo,
            offline,
            json,
        } => {
            let raw = std::fs::read(&file)?;
            let mut ctx = ScanContext::from_raw(raw)?;
            ctx.client_ip = ip;
            ctx.envelope_from = from;
            ctx.envelope_to = rcpt;
            ctx.helo = helo;
            ctx.hostname.clone_from(&config.server.hostname);

            let dns = if offline {
                Some(Arc::new(MockDnsResolver::default()) as Arc<dyn mxshield_auth::DnsResolver>)
            } else {
                None
            };
            let state = build_app_state(config, dns)?;
            let verdict = state.engine.scan(&ctx).await?;

            if json {
                let pretty = serde_json::to_string_pretty(&verdict)
                    .map_err(|e| MxShieldError::Config(e.to_string()))?;
                println!("{pretty}");
            } else {
                println!("Action : {}", verdict.action.as_str());
                println!("Score  : {:.2}", verdict.score);
                println!("Time   : {} ms", verdict.duration_ms);
                println!("Symbols:");
                if verdict.symbols.is_empty() {
                    println!("  (none)");
                } else {
                    for sym in &verdict.symbols {
                        let opts = if sym.options.is_empty() {
                            String::new()
                        } else {
                            format!(" [{}]", sym.options.join(", "))
                        };
                        println!(
                            "  {:28} {:+6.2}  {}{}",
                            sym.name, sym.score, sym.description, opts
                        );
                    }
                }
                println!("Headers:");
                for (k, v) in &verdict.headers {
                    println!("  {k}: {v}");
                }
            }
        }
        Commands::Learn { class, file } => {
            let raw = std::fs::read(&file)?;
            let msg = ParsedMessage::parse(&raw)?;
            let dns =
                Some(Arc::new(MockDnsResolver::default()) as Arc<dyn mxshield_auth::DnsResolver>);
            let state = build_app_state(config, dns)?;
            let (label, tokens) = match class {
                LearnClass::Spam => ("spam", state.bayes.learn_spam(&msg).await?),
                LearnClass::Ham => ("ham", state.bayes.learn_ham(&msg).await?),
            };
            println!("Learned {label} ({tokens} tokens) from {}", file.display());
        }
        Commands::Inspect { file, json } => {
            let raw = std::fs::read(&file)?;
            let msg = ParsedMessage::parse(&raw)?;
            let report = inspect_message(&msg, &config.inspect);
            if json {
                let pretty = serde_json::to_string_pretty(&report)
                    .map_err(|e| MxShieldError::Config(e.to_string()))?;
                println!("{pretty}");
            } else {
                println!("Attachments ({}):", report.attachments.len());
                for att in &report.attachments {
                    println!(
                        "  - {} ({}, {} bytes, magic={})",
                        att.filename, att.content_type, att.size_bytes, att.detected_magic
                    );
                    for sym in &att.symbols {
                        println!(
                            "      {:26} {:+6.2}  {}",
                            sym.name, sym.score, sym.description
                        );
                    }
                }
                println!("URL Findings ({}):", report.url_symbols.len());
                for sym in &report.url_symbols {
                    println!(
                        "  - {:26} {:+6.2}  {}",
                        sym.name, sym.score, sym.description
                    );
                }
            }
        }
    }

    Ok(())
}

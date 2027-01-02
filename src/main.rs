use std::net::IpAddr;
use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};
use lanford::{Config, Proxy, Target};
use serde_json::json;

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    /// YAML configuration file
    #[arg(short, long, global = true, default_value = "config.yaml")]
    config: PathBuf,
    #[command(subcommand)]
    action: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Validate the configuration without binding ports
    Check,
    /// Evaluate routing offline without opening sockets or querying DNS
    Preview {
        /// Domain:port, IPv4:port or [IPv6]:port
        target: String,
        /// Simulated DNS response, used only if the rules request it
        #[arg(long)]
        ip: Option<IpAddr>,
        /// Compare this second configuration against the first
        #[arg(long)]
        candidate: Option<PathBuf>,
    },
    /// Serve loopback TCP and SOCKS5 UDP proxies until Ctrl+C
    Run,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let config = Config::load(cli.config)?;
    match cli.action {
        Action::Check => println!("Configuration OK"),
        Action::Preview {
            target,
            ip,
            candidate,
        } => {
            let parsed = target.parse::<Target>()?;
            let active = config.decide(&parsed, ip);
            let mut report = json!({"target":target, "current":active});
            if let Some(path) = candidate {
                let other = Config::load(path)?;
                let next = other.decide(&parsed, ip);
                report["candidate"] = json!(next);
                report["decision_changed"] = json!(active != next);
            }
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Action::Run => {
            #[cfg(windows)]
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            #[cfg(not(windows))]
            let runtime = tokio::runtime::Runtime::new()?;
            runtime.block_on(Proxy::new(config).run(shutdown()))?;
        }
    }
    Ok(())
}

async fn shutdown() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = term.recv() => return,
                _ = tokio::signal::ctrl_c() => return,
            }
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

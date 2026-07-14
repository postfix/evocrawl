//! EvoCrawl binary entrypoint.

use anyhow::Result;
use clap::Parser;
use tracing_subscriber::EnvFilter;

use evocrawl::cli::{Cli, Command};
use evocrawl::config::Config;
use evocrawl::crawl::{self, CrawlOptions};
use evocrawl::fetch;
use evocrawl::report::{AttackSurface, ReportFormat};

// Optional throughput allocator (feature `perf-alloc`). Static C dep; off by default.
#[cfg(feature = "perf-alloc")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// Initialize tracing. `RUST_LOG` wins if set; otherwise the resolved config log level.
fn init_logging(level: &str) {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(level.to_string()));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(true)
        .init();
}

#[tokio::main]
async fn main() -> Result<()> {
    // Install the ring crypto provider process-wide (self-contained; no OpenSSL/aws-lc-rs).
    let _ = rustls::crypto::ring::default_provider().install_default();

    let cli = Cli::parse();
    let overrides = cli.crawl_overrides().unwrap_or_else(|| cli.overrides());
    let cfg = Config::load(cli.config.as_deref(), overrides)?;
    init_logging(&cfg.log_level);
    tracing::debug!(?cfg, "configuration loaded");

    match &cli.command {
        Command::Fetch { url } => {
            tracing::info!(%url, "fetching");
            let client = fetch::build_client(&cfg)?;
            let outcome = fetch::fetch(&client, url).await?;
            println!("status: {}", outcome.status);
            println!("final_url: {}", outcome.final_url);
        }
        Command::Crawl { url, .. } => {
            tracing::info!(%url, "crawling");
            let opts = CrawlOptions::from_config(&cfg);
            let report = crawl::crawl(url, opts).await?;

            // Build the structured attack surface (OUT-01) + human summary (OUT-02).
            let surface = AttackSurface::from_report(&report);
            if let Some(path) = cfg.output.as_deref() {
                let format = ReportFormat::parse(&cfg.output_format)?;
                surface.write_to(std::path::Path::new(path), format)?;
                tracing::info!(%path, ?format, "attack-surface report written");
            }
            print!("{}", surface.summary());
        }
    }

    Ok(())
}

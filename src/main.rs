use std::{
    path::{Path, PathBuf},
    process::ExitCode,
    time::Duration,
};

use anyhow::Result;
use clap::{Parser, Subcommand};
use raddy::{
    cloudflare::{Cloudflare, DnsRecord},
    config::Config,
    runtime::Runtime,
};
use tracing_subscriber::{EnvFilter, reload};

type LogFilterHandle = reload::Handle<EnvFilter, tracing_subscriber::Registry>;

fn build_log_filter(config_level: Option<&str>) -> EnvFilter {
    if let Ok(env) = EnvFilter::try_from_default_env() {
        return env;
    }
    if let Some(level) = config_level {
        let directive = if level.contains('=') {
            level.to_owned()
        } else {
            format!("raddy={level}")
        };
        if let Ok(filter) = EnvFilter::try_new(&directive) {
            return filter;
        }
    }
    EnvFilter::new("raddy=info")
}

fn apply_config_log_level(handle: &LogFilterHandle, config_level: Option<&str>) {
    if std::env::var_os("RUST_LOG").is_some() {
        return;
    }
    let filter = build_log_filter(config_level);
    let _ = handle.reload(filter);
}

#[derive(Parser)]
#[command(
    name = "raddy",
    version = env!("RADDY_BUILD_VERSION"),
    about = "High-performance HTTP(S) server with Cloudflare DNS-01"
)]
struct Cli {
    #[arg(short, long, global = true)]
    config: Option<PathBuf>,
    /// Fallback metrics/health listener address when not set in config
    /// (defaults to `$RUNTIME_DIRECTORY/metrics.sock` under systemd or `<config_dir>/metrics.sock`; set `off` to disable).
    #[arg(long, env = "RADDY_METRICS_ADDR", global = true)]
    metrics_addr: Option<String>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Clone)]
enum Command {
    Run {
        #[arg(long, default_value_t = 30)]
        grace_period_secs: u64,
    },
    Validate,
    Dns {
        #[arg(long, env = "RADDY_CLOUDFLARE_API_BASE", hide = true)]
        api_base: Option<String>,
        #[command(subcommand)]
        command: DnsCommand,
    },
}

#[derive(Subcommand, Clone)]
enum DnsCommand {
    Zones,
    List {
        zone: String,
    },
    Add {
        zone: String,
        #[arg(long = "type")]
        kind: String,
        name: String,
        content: String,
        #[arg(long, default_value = "1")]
        ttl: u32,
    },
    Set {
        zone: String,
        #[arg(long = "type")]
        kind: String,
        name: String,
        content: String,
        #[arg(long, default_value = "1")]
        ttl: u32,
    },
    Delete {
        zone: String,
        #[arg(long = "type")]
        kind: String,
        name: String,
        #[arg(default_value = "")]
        content: String,
    },
    Challenge {
        domain: String,
        value: String,
    },
    Cleanup {
        domain: String,
        value: String,
    },
}

#[cfg(target_os = "linux")]
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[cfg(target_os = "linux")]
#[unsafe(export_name = "_rjem_malloc_conf")]
pub static JEMALLOC_CONF: Option<&'static u8> =
    Some(&b"background_thread:true,narenas:4,dirty_decay_ms:1000,muzzy_decay_ms:0\0"[0]);

fn main() -> ExitCode {
    use tracing_subscriber::prelude::*;

    let (filter_layer, filter_handle) = reload::Layer::new(build_log_filter(None));
    tracing_subscriber::registry()
        .with(filter_layer)
        .with(
            tracing_subscriber::fmt::layer()
                .with_target(false)
                .compact(),
        )
        .init();
    if let Err(error) = rustls::crypto::ring::default_provider().install_default() {
        eprintln!("failed to initialize TLS cryptography: {error:?}");
        return ExitCode::FAILURE;
    }
    let cli = Cli::parse();
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .max_blocking_threads(128)
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(error) => {
            eprintln!("failed to initialize Tokio runtime: {error:#}");
            return ExitCode::FAILURE;
        }
    };
    match rt.block_on(run(cli, filter_handle)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli, log_filter: LogFilterHandle) -> Result<()> {
    let config_path = cli.config.clone().unwrap_or_else(default_config);
    if let Command::Dns { api_base, command } = &cli.command {
        let mut settings = match Config::load(&config_path).await {
            Ok(config) => config.cloudflare_config()?,
            Err(error)
                if cli.config.is_none()
                    && error
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound)
                    && !config_path.try_exists()? =>
            {
                let mut settings =
                    raddy::cloudflare::CloudflareConfig::new(std::env::var("CF_API_TOKEN")?);
                settings.zone_token = std::env::var("CF_ZONE_TOKEN")
                    .ok()
                    .filter(|value| !value.is_empty());
                settings
            }
            Err(error) => return Err(error),
        };
        if let Some(base) = api_base {
            settings.api_base = base.clone();
        }
        return dns_command(Cloudflare::new(settings)?, command.clone()).await;
    }
    let config = Config::load(&config_path).await?;
    apply_config_log_level(&log_filter, config.log_level.as_deref());
    match cli.command {
        Command::Validate => {
            let mut config = config;
            config.apply_default_metrics_addr(&config_path, cli.metrics_addr.as_deref())?;
            config.validate()?;
            raddy::acme::validate_configured_certificates(&config).await?;
            let sites = config.sites.len();
            let streams = config.streams.len();
            if sites != 0 {
                tokio::task::spawn_blocking(move || raddy::server::Server::new(config)).await??;
            }
            println!(
                "configuration is valid: {} site(s), {} stream(s): {}",
                sites,
                streams,
                config_path.display()
            );
            Ok(())
        }
        Command::Run { grace_period_secs } => {
            let mut config = config;
            config.apply_default_metrics_addr(&config_path, cli.metrics_addr.as_deref())?;
            config.validate()?;
            run_server(
                &config_path,
                config,
                cli.metrics_addr,
                Duration::from_secs(grace_period_secs),
                log_filter,
            )
            .await
        }
        Command::Dns { .. } => {
            unreachable!("DNS commands are handled before loading the server configuration")
        }
    }
}

async fn dns_command(client: Cloudflare, command: DnsCommand) -> Result<()> {
    match command {
        DnsCommand::Zones => print_json(&client.list_zones().await?),
        DnsCommand::List { zone } => print_json(&client.get_records(&zone).await?),
        DnsCommand::Add {
            zone,
            kind,
            name,
            content,
            ttl,
        } => print_json(
            &client
                .append_records(&zone, vec![record(kind, name, content, ttl)])
                .await?,
        ),
        DnsCommand::Set {
            zone,
            kind,
            name,
            content,
            ttl,
        } => print_json(
            &client
                .set_records(&zone, vec![record(kind, name, content, ttl)])
                .await?,
        ),
        DnsCommand::Delete {
            zone,
            kind,
            name,
            content,
        } => print_json(
            &client
                .delete_records(&zone, vec![record(kind, name, content, 0)])
                .await?,
        ),
        DnsCommand::Challenge { domain, value } => {
            let zone = client.find_zone_for_name(&domain).await?;
            let name = format!("_acme-challenge.{}", domain.trim_end_matches('.'));
            let record = DnsRecord {
                ttl: 60,
                ..DnsRecord::txt(name, value)
            };
            print_json(&client.append_records(&zone.name, vec![record]).await?)
        }
        DnsCommand::Cleanup { domain, value } => {
            let zone = client.find_zone_for_name(&domain).await?;
            let name = format!("_acme-challenge.{}", domain.trim_end_matches('.'));
            print_json(
                &client
                    .delete_records(&zone.name, vec![DnsRecord::txt(name, value)])
                    .await?,
            )
        }
    }
}

fn record(kind: String, name: String, content: String, ttl: u32) -> DnsRecord {
    DnsRecord {
        ttl,
        ..DnsRecord::new(kind, name, content)
    }
}

fn print_json(value: &impl serde::Serialize) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

fn default_config() -> PathBuf {
    for path in ["raddy.json", "Raddyfile", "Caddyfile"].map(Path::new) {
        if path.is_file() {
            return path.to_owned();
        }
    }
    PathBuf::from("raddy.json")
}

async fn run_server(
    path: &Path,
    config: Config,
    metrics_addr_override: Option<String>,
    grace: Duration,
    log_filter: LogFilterHandle,
) -> Result<()> {
    let mut runtime = Runtime::new();
    let mut upgrade_timeout = Duration::from_secs(config.upgrade_timeout_secs);
    let mut upgrade_drain_timeout = Duration::from_secs(config.upgrade_drain_timeout_secs);
    #[cfg(unix)]
    let (mut interrupt, mut terminate, mut reload, mut upgrade) = {
        use tokio::signal::unix::{SignalKind, signal};
        (
            signal(SignalKind::interrupt())?,
            signal(SignalKind::terminate())?,
            signal(SignalKind::user_defined1())?,
            signal(SignalKind::user_defined2())?,
        )
    };
    let mut upgraded_drain: Option<Duration> = None;
    let result = tokio::select! {
        result = async {
            #[cfg(unix)]
            {
                tokio::select! {
                    _ = interrupt.recv() => Ok(()),
                    _ = terminate.recv() => Ok(()),
                }
            }
            #[cfg(not(unix))]
            {
                tokio::signal::ctrl_c().await.map_err(anyhow::Error::from)
            }
        } => result,
        result = async {
            runtime.apply(config).await?;
            Runtime::signal_upgrade_ready();
            raddy::runtime::sd_notify("READY=1");
            #[cfg(unix)]
            loop {
                tokio::select! {
                    result = runtime.wait() => break result,
                    _ = reload.recv() => {
                        let mono_usec = raddy::runtime::monotonic_usec();
                        raddy::metrics::global().set_reload_in_progress(true);
                        raddy::runtime::sd_notify(&format!("RELOADING=1\nMONOTONIC_USEC={mono_usec}"));
                        let result = async {
                            let mut new_config = Config::load(path).await?;
                            new_config.apply_default_metrics_addr(
                                path,
                                metrics_addr_override.as_deref(),
                            )?;
                            new_config.validate()?;
                            let new_log_level = new_config.log_level.clone();
                            let new_upgrade_timeout = Duration::from_secs(new_config.upgrade_timeout_secs);
                            let new_upgrade_drain = Duration::from_secs(new_config.upgrade_drain_timeout_secs);
                            runtime.apply(new_config).await?;
                            apply_config_log_level(&log_filter, new_log_level.as_deref());
                            Ok::<_, anyhow::Error>((new_upgrade_timeout, new_upgrade_drain))
                        }
                        .await;
                        raddy::runtime::sd_notify("READY=1");
                        match result {
                            Ok((new_ut, new_ud)) => {
                                upgrade_timeout = new_ut;
                                upgrade_drain_timeout = new_ud;
                                raddy::metrics::global().record_reload_ok();
                                tracing::info!(config = %path.display(), "configuration reloaded");
                            }
                            Err(error) => {
                                let err_msg = format!("{error:#}");
                                raddy::metrics::global().record_reload_err(err_msg.clone());
                                tracing::warn!(config = %path.display(), error = %err_msg, "reload rejected; keeping active configuration");
                            }
                        }
                    }
                    _ = upgrade.recv() => {
                        tracing::info!(timeout_secs = upgrade_timeout.as_secs(), "SIGUSR2 received; starting zero-downtime binary upgrade");
                        match runtime.spawn_upgrade(upgrade_timeout).await {
                            Ok(()) => {
                                upgraded_drain = Some(upgrade_drain_timeout);
                                break Ok(());
                            }
                            Err(error) => {
                                tracing::error!(error = %format_args!("{error:#}"), "SIGUSR2 upgrade failed; continuing in current process");
                            }
                        }
                    }
                }
            }
            #[cfg(not(unix))]
            runtime.wait().await
        } => result,
    };
    let force_signal = async {
        #[cfg(unix)]
        tokio::select! {
            _ = interrupt.recv() => {},
            _ = terminate.recv() => {},
        }
        #[cfg(not(unix))]
        let _ = tokio::signal::ctrl_c().await;
    };
    if let Some(drain_max) = upgraded_drain {
        runtime.drain_for_upgrade(drain_max, force_signal).await;
    } else {
        raddy::runtime::sd_notify("STOPPING=1");
        tracing::info!(grace_secs = grace.as_secs(), "shutting down listeners");
        runtime.shutdown_with_force(grace, force_signal).await;
    }
    result
}

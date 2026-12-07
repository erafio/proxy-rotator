use proxy_rotator::admin::run_healthcheck_cli;
use proxy_rotator::config::Config;
use proxy_rotator::run_server;
use std::net::SocketAddr;
use std::process::ExitCode;
use tokio::sync::watch;

#[tokio::main]
async fn main() -> ExitCode {
    let mut args = std::env::args();
    let _bin = args.next();

    match args.next().as_deref() {
        Some("healthcheck") => {
            if args.next().is_some() {
                eprintln!("usage: proxy-rotator [healthcheck]");
                return ExitCode::from(1);
            }
            return run_healthcheck_subcommand().await;
        }
        Some(other) => {
            eprintln!("unknown subcommand '{other}'; usage: proxy-rotator [healthcheck]");
            return ExitCode::from(1);
        }
        None => {}
    }

    let cfg = match Config::from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("configuration error: {err}");
            return ExitCode::from(1);
        }
    };

    init_tracing(&cfg.rust_log);

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    spawn_signal_handler(shutdown_tx);

    match run_server(cfg, shutdown_rx).await {
        Ok(()) => {
            tracing::info!("proxy-rotator shut down cleanly");
            ExitCode::SUCCESS
        }
        Err(err) => {
            tracing::error!(error = %err, "proxy-rotator exited with error");
            ExitCode::from(1)
        }
    }
}

async fn run_healthcheck_subcommand() -> ExitCode {
    let admin_bind = match parse_healthcheck_admin_bind() {
        Ok(addr) => addr,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(1);
        }
    };

    match run_healthcheck_cli(admin_bind).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{err}");
            ExitCode::from(1)
        }
    }
}

fn parse_healthcheck_admin_bind() -> Result<Option<SocketAddr>, String> {
    match std::env::var("ADMIN_BIND") {
        Err(std::env::VarError::NotPresent) => "0.0.0.0:9090"
            .parse::<SocketAddr>()
            .map(Some)
            .map_err(|e| format!("invalid default ADMIN_BIND: {e}")),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err("ADMIN_BIND contains non-UTF-8 characters".to_string())
        }
        Ok(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                trimmed
                    .parse::<SocketAddr>()
                    .map(Some)
                    .map_err(|e| format!("invalid ADMIN_BIND '{trimmed}': {e}"))
            }
        }
    }
}

fn init_tracing(rust_log: &str) {
    let (filter, invalid_err) = match tracing_subscriber::EnvFilter::try_new(rust_log) {
        Ok(filter) => (filter, None),
        Err(err) => (
            tracing_subscriber::EnvFilter::new("info"),
            Some(err.to_string()),
        ),
    };

    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(true)
        .try_init();

    if let Some(err) = invalid_err {
        tracing::warn!(
            rust_log = %rust_log,
            error = %err,
            "invalid RUST_LOG filter; falling back to 'info'"
        );
    }
}

fn spawn_signal_handler(shutdown_tx: watch::Sender<bool>) {
    #[cfg(unix)]
    {
        let mut sigterm =
            match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                Ok(sig) => Some(sig),
                Err(err) => {
                    tracing::warn!(error = %err, "failed to install SIGTERM signal handler");
                    None
                }
            };

        tokio::spawn(async move {
            tokio::select! {
                res = tokio::signal::ctrl_c() => {
                    match res {
                        Ok(()) => tracing::info!("received SIGINT; shutting down"),
                        Err(err) => tracing::warn!(error = %err, "SIGINT listener failed"),
                    }
                }
                _ = async {
                    if let Some(ref mut sig) = sigterm {
                        sig.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    tracing::info!("received SIGTERM; shutting down");
                }
            }
            let _ = shutdown_tx.send(true);
        });
    }

    #[cfg(not(unix))]
    {
        tokio::spawn(async move {
            let _ = tokio::signal::ctrl_c().await;
            tracing::info!("received Ctrl-C; shutting down");
            let _ = shutdown_tx.send(true);
        });
    }
}

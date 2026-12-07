pub mod admin;
pub mod config;
pub mod health;
pub mod http_proxy;
pub mod io_util;
pub mod parser;
pub mod pool;
pub mod socks5_proto;
pub mod socks5_proxy;
pub mod upstream;

use crate::admin::serve_admin;
use crate::config::Config;
use crate::health::{run_health_loop, run_reload_loop, HealthChecker};
use crate::http_proxy::{serve_http_proxy, HttpProxyConfig};
use crate::parser::parse_proxy_file;
use crate::pool::ProxyPool;
use crate::socks5_proxy::{serve_socks5_proxy, Socks5ProxyConfig};
use std::io;
use std::path::Path;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinSet;

const SERVER_SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Bind listeners from `cfg` and run the proxy rotator until `shutdown` triggers.
pub async fn run_server(cfg: Config, shutdown: watch::Receiver<bool>) -> io::Result<()> {
    let http_listener = TcpListener::bind(cfg.http_bind).await?;
    let socks5_listener = TcpListener::bind(cfg.socks5_bind).await?;
    let admin_listener = match cfg.admin_bind {
        Some(addr) => Some(TcpListener::bind(addr).await?),
        None => None,
    };

    run_server_with_listeners(
        cfg,
        http_listener,
        socks5_listener,
        admin_listener,
        shutdown,
    )
    .await
}

/// Run the proxy rotator with pre-bound listeners until `shutdown` triggers or a fatal error occurs.
pub async fn run_server_with_listeners(
    cfg: Config,
    http_listener: TcpListener,
    socks5_listener: TcpListener,
    admin_listener: Option<TcpListener>,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    let http_addr = http_listener.local_addr()?;
    let socks5_addr = socks5_listener.local_addr()?;
    let admin_addr = admin_listener
        .as_ref()
        .map(TcpListener::local_addr)
        .transpose()?;

    tracing::info!(
        http_bind = %http_addr,
        socks5_bind = %socks5_addr,
        admin_bind = ?admin_addr,
        proxy_file = %cfg.proxy_file.display(),
        "starting proxy-rotator listeners"
    );

    let pool = load_initial_pool(&cfg.proxy_file);
    let checker = HealthChecker::new(
        cfg.health_check_url.clone(),
        cfg.health_check_timeout,
        cfg.health_check_concurrency,
    );

    let http_cfg = HttpProxyConfig {
        connect_timeout: cfg.connect_timeout,
        idle_timeout: cfg.idle_timeout,
        max_retries: cfg.max_retries,
    };
    let socks5_cfg = Socks5ProxyConfig {
        connect_timeout: cfg.connect_timeout,
        idle_timeout: cfg.idle_timeout,
        max_retries: cfg.max_retries,
        udp_advertise_ip: cfg.udp_advertise_ip,
        udp_port_range: cfg.udp_port_range,
    };

    let (inner_tx, inner_rx) = watch::channel(*shutdown.borrow());
    let mut tasks: JoinSet<(&'static str, io::Result<()>)> = JoinSet::new();

    {
        let pool = pool.clone();
        let checker = checker.clone();
        let rx = inner_rx.clone();
        tasks.spawn(async move {
            run_health_loop(pool, checker, cfg.health_check_interval, rx).await;
            ("health_loop", Ok(()))
        });
    }
    {
        let pool = pool.clone();
        let proxy_file = cfg.proxy_file.clone();
        let rx = inner_rx.clone();
        tasks.spawn(async move {
            run_reload_loop(pool, checker, proxy_file, cfg.reload_poll_interval, rx).await;
            ("reload_loop", Ok(()))
        });
    }
    {
        let pool = pool.clone();
        let rx = inner_rx.clone();
        tasks.spawn(async move {
            let res = serve_http_proxy(http_listener, pool, http_cfg, rx).await;
            ("http_proxy", res)
        });
    }
    {
        let pool = pool.clone();
        let rx = inner_rx.clone();
        tasks.spawn(async move {
            let res = serve_socks5_proxy(socks5_listener, pool, socks5_cfg, rx).await;
            ("socks5_proxy", res)
        });
    }
    if let Some(admin_listener) = admin_listener {
        tasks.spawn(async move {
            let res = serve_admin(admin_listener, pool, inner_rx).await;
            ("admin", res)
        });
    }

    let mut first_err: Option<io::Error> = None;

    if *shutdown.borrow() {
        let _ = inner_tx.send(true);
    } else {
        loop {
            tokio::select! {
                () = wait_shutdown(&mut shutdown) => {
                    let _ = inner_tx.send(true);
                    break;
                }
                res = tasks.join_next() => {
                    match res {
                        None => break,
                        Some(Ok((name, Ok(())))) => {
                            if !*shutdown.borrow() {
                                tracing::error!(task = name, "server task exited unexpectedly");
                                first_err = Some(io::Error::other(format!("{name} exited unexpectedly")));
                                let _ = inner_tx.send(true);
                                break;
                            }
                        }
                        Some(Ok((name, Err(err)))) => {
                            tracing::error!(task = name, error = %err, "server task failed");
                            first_err = Some(err);
                            let _ = inner_tx.send(true);
                            break;
                        }
                        Some(Err(join_err)) => {
                            tracing::error!(error = %join_err, "server task panicked or was cancelled");
                            first_err = Some(io::Error::other(format!("server task join error: {join_err}")));
                            let _ = inner_tx.send(true);
                            break;
                        }
                    }
                }
            }
        }
    }

    let drain_res = tokio::time::timeout(SERVER_SHUTDOWN_DRAIN_TIMEOUT, async {
        while let Some(res) = tasks.join_next().await {
            match res {
                Ok((name, Err(err))) => {
                    tracing::error!(task = name, error = %err, "server task failed during shutdown");
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
                Err(join_err) if !join_err.is_cancelled() => {
                    tracing::error!(error = %join_err, "server task panicked during shutdown");
                    if first_err.is_none() {
                        first_err = Some(io::Error::other(format!(
                            "server task join error: {join_err}"
                        )));
                    }
                }
                _ => {}
            }
        }
    })
    .await;

    if drain_res.is_err() {
        tracing::warn!("shutdown drain timeout reached; aborting remaining tasks");
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }

    match first_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

fn load_initial_pool(proxy_file: &Path) -> ProxyPool {
    match parse_proxy_file(proxy_file) {
        Ok(parsed) => {
            if !parsed.skipped_lines.is_empty() {
                tracing::warn!(
                    path = %proxy_file.display(),
                    skipped_lines = ?parsed.skipped_lines,
                    "proxy file contained malformed lines that were skipped"
                );
            }
            if parsed.endpoints.is_empty() {
                tracing::warn!(
                    path = %proxy_file.display(),
                    "proxy file has no valid endpoints; starting with empty proxy pool"
                );
            } else {
                tracing::info!(
                    path = %proxy_file.display(),
                    count = parsed.endpoints.len(),
                    "loaded initial proxy pool"
                );
            }
            ProxyPool::new(parsed.endpoints)
        }
        Err(err) => {
            tracing::warn!(
                path = %proxy_file.display(),
                error = %err,
                "failed to read proxy file on startup; starting with empty proxy pool"
            );
            ProxyPool::new(Vec::new())
        }
    }
}

pub(crate) async fn wait_shutdown(shutdown: &mut watch::Receiver<bool>) {
    loop {
        if *shutdown.borrow() {
            return;
        }
        if shutdown.changed().await.is_err() {
            return;
        }
    }
}

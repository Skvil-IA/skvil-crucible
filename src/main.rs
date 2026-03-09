mod analysis;
mod anchor_retry;
mod api;
mod clients;
mod config;
mod db;
mod error;
mod models;
mod queue;
mod scheduler;

use anyhow::Result;
use axum::{
    routing::{get, post},
    Router,
};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use tower_http::trace::TraceLayer;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

pub struct AppState {
    pub db: sqlx::SqlitePool,
    pub config: config::Config,
    pub http_client: reqwest::Client,
    pub draining: AtomicBool,
    pub solana: Option<clients::solana::SolanaClient>,
    pub proxy_pool: Option<clients::clawhub::ProxyPool>,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::registry()
        .with(tracing_subscriber::EnvFilter::new(
            std::env::var("RUST_LOG")
                .unwrap_or_else(|_| "skvil_crucible=debug,tower_http=info".into()),
        ))
        .with(tracing_subscriber::fmt::layer())
        .init();

    let cfg = config::Config::load()?;
    tracing::info!("starting skvil-crucible on {}", cfg.listen);

    rayon::ThreadPoolBuilder::new()
        .num_threads(cfg.worker_threads)
        .build_global()
        .map_err(|e| anyhow::anyhow!("failed to initialise rayon thread pool: {e}"))?;
    tracing::info!("rayon thread pool: {} threads", cfg.worker_threads);

    let pool = db::init(&cfg.database_url, cfg.effective_db_pool_size()).await?;

    let http_client = reqwest::Client::new();

    // Warn about optional subsystems that affect scoring behavior
    if cfg.arca_url.is_none() || cfg.arca_api_key.is_none() {
        tracing::warn!(
            "arca AI triage is NOT configured — scores will be pessimistic \
             (regex-only, no false-positive filtering). Set arca_url + arca_api_key \
             in config.toml to enable."
        );
    }
    if cfg.genesis_url.is_none() || cfg.genesis_api_key.is_none() {
        tracing::info!(
            "genesis dynamic analysis is not configured — certificates will be static-only"
        );
    }

    let solana = if let (Some(rpc_url), Some(keypair_path)) =
        (&cfg.solana_rpc_url, &cfg.solana_keypair_path)
    {
        match clients::solana::SolanaClient::new(rpc_url, keypair_path, cfg.solana_network_str()) {
            Ok(client) => Some(client),
            Err(e) => {
                tracing::error!("failed to init Solana client (on-chain disabled): {e:#}");
                None
            }
        }
    } else {
        if cfg.solana_rpc_url.is_some() || cfg.solana_keypair_path.is_some() {
            tracing::warn!(
                "Solana partially configured — both solana_rpc_url and solana_keypair_path \
                 are required. On-chain certification disabled."
            );
        } else {
            tracing::info!("Solana on-chain certification is not configured");
        }
        None
    };

    // ClawHub proxy pool (Webshare rotation for 429 mitigation)
    let proxy_pool = if let Some(ref api_key) = cfg.webshare_api_key {
        match clients::clawhub::fetch_webshare_proxies(api_key).await {
            Ok(proxies) if proxies.is_empty() => {
                tracing::warn!("Webshare returned 0 proxies — ClawHub will connect directly");
                None
            }
            Ok(proxies) => {
                tracing::info!(count = proxies.len(), "ClawHub proxy pool initialized");
                Some(clients::clawhub::ProxyPool::new(proxies))
            }
            Err(e) => {
                tracing::warn!("failed to fetch Webshare proxies (ClawHub direct): {e:#}");
                None
            }
        }
    } else {
        tracing::info!("Webshare not configured — ClawHub will connect directly");
        None
    };

    let state = Arc::new(AppState {
        db: pool,
        config: cfg.clone(),
        http_client,
        draining: AtomicBool::new(false),
        solana,
        proxy_pool,
    });

    // Watch channel — signals shutdown to workers and scheduler
    let (shutdown_tx, _) = tokio::sync::watch::channel(false);

    // Signal handler (SIGTERM + Ctrl-C)
    tokio::spawn({
        let state = state.clone();
        let tx = shutdown_tx.clone();
        async move {
            shutdown_signal().await;
            tracing::info!("shutdown signal received — draining");
            state.draining.store(true, Ordering::SeqCst);
            let _ = tx.send(true);
        }
    });

    // N job workers
    let n = cfg.effective_job_workers();
    let mut worker_handles = Vec::with_capacity(n);
    for id in 0..n {
        let s = state.clone();
        let rx = shutdown_tx.subscribe();
        worker_handles.push(tokio::spawn(queue::run_worker(s, id, rx)));
    }
    tracing::info!(workers = n, "job workers spawned");

    // Scheduler with shutdown support
    let sched_handle = {
        let s = state.clone();
        let rx = shutdown_tx.subscribe();
        tokio::spawn(scheduler::run(s, rx))
    };

    // Solana anchor retry — retries certs with missing on-chain proof
    let anchor_handle = {
        let s = state.clone();
        let rx = shutdown_tx.subscribe();
        tokio::spawn(anchor_retry::run(s, rx))
    };

    let app = Router::new()
        .route("/health", get(api::health::handler))
        .route("/submit", post(api::submit::handler))
        .route("/job/:id", get(api::status::handler))
        .route("/cert/:hash", get(api::certs::handler))
        .layer(TraceLayer::new_for_http())
        .with_state(state);

    let listener = tokio::net::TcpListener::bind(&cfg.listen).await?;
    tracing::info!("listening on {}", cfg.listen);

    // HTTP server with graceful shutdown
    let mut shutdown_rx = shutdown_tx.subscribe();
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            let _ = shutdown_rx.changed().await;
        })
        .await?;

    // Wait for workers to finish their current job
    tracing::info!("HTTP stopped — waiting for workers to finish current jobs");
    for (id, h) in worker_handles.into_iter().enumerate() {
        match h.await {
            Ok(()) => tracing::info!(worker_id = id, "worker exited"),
            Err(e) => tracing::error!(worker_id = id, "worker panicked: {e}"),
        }
    }
    let _ = sched_handle.await;
    let _ = anchor_handle.await;

    tracing::info!("shutdown complete");
    Ok(())
}

/// Wait for SIGTERM or Ctrl-C, whichever comes first.
async fn shutdown_signal() {
    let ctrl_c = tokio::signal::ctrl_c();

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to install SIGTERM handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}

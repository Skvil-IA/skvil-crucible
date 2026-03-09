use anyhow::{Context, Result};
use serde::Deserialize;

#[derive(Clone, Deserialize)]
pub struct Config {
    pub listen: String,
    pub database_url: String,
    pub skvil_api_url: String,
    pub skvil_admin_secret: String,
    pub genesis_url: Option<String>,
    pub genesis_api_key: Option<String>,
    pub arca_url: Option<String>,
    pub arca_api_key: Option<String>,
    pub callback_secret: Option<String>,
    pub worker_threads: usize,
    pub recert_interval_hours: u64,
    pub clone_timeout_secs: u64,
    pub max_file_size_bytes: u64,
    pub max_files_per_skill: usize,
    pub job_workers: Option<usize>,
    pub db_pool_size: Option<u32>,
    pub solana_rpc_url: Option<String>,
    pub solana_keypair_path: Option<String>,
    pub solana_network: Option<String>,
    pub webshare_api_key: Option<String>,
    pub clawhub_proxy_url: Option<String>,
    pub clawhub_max_retries: Option<u32>,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("listen", &self.listen)
            .field("database_url", &self.database_url)
            .field("skvil_api_url", &self.skvil_api_url)
            .field("skvil_admin_secret", &"[REDACTED]")
            .field("genesis_url", &self.genesis_url)
            .field(
                "genesis_api_key",
                &self.genesis_api_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("arca_url", &self.arca_url)
            .field(
                "arca_api_key",
                &self.arca_api_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "callback_secret",
                &self.callback_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("worker_threads", &self.worker_threads)
            .field("recert_interval_hours", &self.recert_interval_hours)
            .field("clone_timeout_secs", &self.clone_timeout_secs)
            .field("max_file_size_bytes", &self.max_file_size_bytes)
            .field("max_files_per_skill", &self.max_files_per_skill)
            .field("job_workers", &self.job_workers)
            .field("db_pool_size", &self.db_pool_size)
            .field("solana_rpc_url", &self.solana_rpc_url)
            .field(
                "solana_keypair_path",
                &self.solana_keypair_path.as_ref().map(|_| "[REDACTED]"),
            )
            .field("solana_network", &self.solana_network)
            .field(
                "webshare_api_key",
                &self.webshare_api_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "clawhub_proxy_url",
                &self.clawhub_proxy_url.as_ref().map(|_| "[REDACTED]"),
            )
            .field("clawhub_max_retries", &self.clawhub_max_retries)
            .finish()
    }
}

impl Config {
    pub fn load() -> Result<Self> {
        let path = std::env::var("CONFIG_PATH").unwrap_or_else(|_| "config.toml".into());
        let raw = std::fs::read_to_string(&path)
            .with_context(|| format!("failed to read config from {path}"))?;
        let mut config: Self =
            toml::from_str(&raw).with_context(|| format!("failed to parse config from {path}"))?;

        // Allow env override for blue-green (both instances share one config.toml)
        if let Ok(listen) = std::env::var("LISTEN_OVERRIDE") {
            config.listen = listen;
        }

        Ok(config)
    }

    pub fn effective_job_workers(&self) -> usize {
        self.job_workers.unwrap_or(2)
    }

    pub fn effective_db_pool_size(&self) -> u32 {
        self.db_pool_size
            .unwrap_or_else(|| (self.effective_job_workers() as u32) * 2 + 5)
    }

    pub fn solana_enabled(&self) -> bool {
        self.solana_rpc_url.is_some() && self.solana_keypair_path.is_some()
    }

    pub fn solana_network_str(&self) -> &str {
        self.solana_network.as_deref().unwrap_or("devnet")
    }

    pub fn effective_clawhub_max_retries(&self) -> u32 {
        self.clawhub_max_retries.unwrap_or(4)
    }
}

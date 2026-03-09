use anyhow::{Context, Result};
use rand::seq::SliceRandom;
use std::path::Path;
use tokio::time::{sleep, timeout, Duration};

// ── ProxyPool ────────────────────────────────────────────────────────────────

pub struct ProxyPool {
    proxies: Vec<String>,
}

impl ProxyPool {
    pub fn new(proxies: Vec<String>) -> Self {
        Self { proxies }
    }

    /// Pick a random proxy URL from the pool.
    pub fn pick_random(&self) -> Option<&str> {
        let mut rng = rand::thread_rng();
        self.proxies.choose(&mut rng).map(|s| s.as_str())
    }
}

// ── Webshare proxy fetching ──────────────────────────────────────────────────

#[derive(serde::Deserialize)]
struct WebshareResponse {
    results: Vec<WebshareProxy>,
}

#[derive(serde::Deserialize)]
struct WebshareProxy {
    proxy_address: String,
    port: u16,
    username: String,
    password: String,
}

/// Fetch the proxy list from Webshare API.
pub async fn fetch_webshare_proxies(api_key: &str) -> Result<Vec<String>> {
    let client = reqwest::Client::new();
    let resp = client
        .get("https://proxy.webshare.io/api/v2/proxy/list/?mode=direct&page=1&page_size=100")
        .header("Authorization", format!("Token {api_key}"))
        .send()
        .await
        .context("Webshare API request failed")?;

    anyhow::ensure!(
        resp.status().is_success(),
        "Webshare API returned HTTP {}",
        resp.status()
    );

    let body: WebshareResponse = resp
        .json()
        .await
        .context("failed to parse Webshare response")?;

    let proxies: Vec<String> = body
        .results
        .into_iter()
        .map(|p| {
            format!(
                "http://{}:{}@{}:{}",
                p.username, p.password, p.proxy_address, p.port
            )
        })
        .collect();

    tracing::info!(count = proxies.len(), "fetched Webshare proxies");
    Ok(proxies)
}

// ── ClawHub download with retry + proxy rotation ─────────────────────────────

/// Download a ClawHub skill ZIP with proxy rotation and 429 retry.
pub async fn clawhub_download_with_retry(
    pool: Option<&ProxyPool>,
    fallback_proxy: Option<&str>,
    slug: &str,
    dest: &Path,
    timeout_secs: u64,
    max_bytes: u64,
    max_retries: u32,
) -> Result<()> {
    let url = format!("https://clawhub.ai/api/v1/download?slug={slug}");

    for attempt in 0..max_retries {
        // Select proxy: pool → fallback → direct
        let proxy_url = pool.and_then(|p| p.pick_random()).or(fallback_proxy);

        let via = proxy_url
            .map(mask_proxy_url)
            .unwrap_or_else(|| "direct".into());
        tracing::info!(slug, attempt, via = %via, "downloading skill from ClawHub");

        let client = build_clawhub_client(proxy_url)?;

        let resp = match timeout(Duration::from_secs(timeout_secs), client.get(&url).send()).await {
            Ok(Ok(resp)) => resp,
            Ok(Err(e)) => {
                tracing::warn!(slug, attempt, "ClawHub request failed: {e}");
                if attempt + 1 < max_retries {
                    let wait = backoff_secs(attempt);
                    tracing::info!(slug, wait_secs = wait, "retrying after request error");
                    sleep(Duration::from_secs(wait)).await;
                    continue;
                }
                return Err(e).context("ClawHub download request failed (all retries exhausted)");
            }
            Err(_) => {
                tracing::warn!(
                    slug,
                    attempt,
                    "ClawHub download timed out after {timeout_secs}s"
                );
                if attempt + 1 < max_retries {
                    let wait = backoff_secs(attempt);
                    tracing::info!(slug, wait_secs = wait, "retrying after timeout");
                    sleep(Duration::from_secs(wait)).await;
                    continue;
                }
                anyhow::bail!(
                    "ClawHub download timed out after {timeout_secs}s (all retries exhausted)"
                );
            }
        };

        let status = resp.status();

        if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
            let retry_after = resp
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| parse_retry_after(Some(s)));

            let wait = retry_after.unwrap_or_else(|| backoff_secs(attempt));
            tracing::warn!(slug, attempt, wait_secs = wait, "ClawHub 429 — backing off");

            if attempt + 1 < max_retries {
                sleep(Duration::from_secs(wait)).await;
                continue;
            }
            anyhow::bail!("ClawHub rate-limited (429) after {max_retries} retries");
        }

        anyhow::ensure!(
            status.is_success(),
            "ClawHub download failed: HTTP {status}"
        );

        let bytes = resp
            .bytes()
            .await
            .context("failed to read ClawHub response body")?;
        anyhow::ensure!(
            (bytes.len() as u64) <= max_bytes,
            "ClawHub ZIP too large ({} bytes, max {max_bytes})",
            bytes.len()
        );

        // Extract ZIP with security checks (blocking I/O)
        let dest_owned = dest.to_path_buf();
        let bytes_vec = bytes.to_vec();
        tokio::task::spawn_blocking(move || extract_zip_safe(&bytes_vec, &dest_owned))
            .await
            .context("ZIP extraction task panicked")??;

        tracing::info!(slug, attempt, "ClawHub download successful");
        return Ok(());
    }

    anyhow::bail!("ClawHub download failed after {max_retries} retries")
}

// ── Private helpers ──────────────────────────────────────────────────────────

/// Build an ephemeral reqwest client with an optional HTTP proxy.
fn build_clawhub_client(proxy_url: Option<&str>) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder();
    if let Some(url) = proxy_url {
        let proxy = reqwest::Proxy::all(url)
            .with_context(|| format!("invalid proxy URL: {}", mask_proxy_url(url)))?;
        builder = builder.proxy(proxy);
    }
    builder
        .build()
        .context("failed to build ClawHub HTTP client")
}

/// Exponential backoff: min(2^(attempt+1), 60) seconds.
fn backoff_secs(attempt: u32) -> u64 {
    2u64.saturating_pow(attempt + 1).min(60)
}

/// Parse `Retry-After` header value (seconds only, not HTTP-date).
fn parse_retry_after(header: Option<&str>) -> Option<u64> {
    header.and_then(|s| s.trim().parse::<u64>().ok())
}

/// Mask credentials in proxy URL for safe logging.
fn mask_proxy_url(url: &str) -> String {
    // http://user:pass@host:port → http://***:***@host:port
    if let Some(at_pos) = url.rfind('@') {
        if let Some(scheme_end) = url.find("://") {
            return format!("{}://***:***{}", &url[..scheme_end], &url[at_pos..]);
        }
    }
    url.to_string()
}

// ── ZIP extraction (moved from queue/mod.rs) ─────────────────────────────────

/// Extract a ZIP archive into `dest` with zip-slip and symlink protection.
pub fn extract_zip_safe(data: &[u8], dest: &Path) -> Result<()> {
    let cursor = std::io::Cursor::new(data);
    let mut archive = zip::ZipArchive::new(cursor).context("invalid ZIP from ClawHub")?;
    let dest_canonical = std::fs::canonicalize(dest).context("failed to canonicalize dest")?;

    for i in 0..archive.len() {
        let mut file = archive.by_index(i).context("failed to read ZIP entry")?;

        // mangled_name() sanitizes path traversal components (../ etc.)
        let outpath = dest.join(file.mangled_name());

        // Zip-slip defense-in-depth: verify resolved path stays within dest
        if let Some(parent) = outpath.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if outpath.exists() {
            let resolved = std::fs::canonicalize(&outpath)?;
            anyhow::ensure!(
                resolved.starts_with(&dest_canonical),
                "zip-slip detected: {}",
                file.name()
            );
        }

        if file.is_dir() {
            std::fs::create_dir_all(&outpath)?;
        } else if file.is_symlink() {
            tracing::warn!(entry = %file.name(), "skipping symlink in ClawHub ZIP");
        } else {
            let mut outfile = std::fs::File::create(&outpath)
                .with_context(|| format!("failed to create {}", outpath.display()))?;
            std::io::copy(&mut file, &mut outfile)?;
        }
    }

    Ok(())
}

/// If a ZIP extracts into a single top-level directory, return that directory
/// as the skill root (common packaging pattern). Otherwise return `dir` itself.
pub fn find_skill_root(dir: &Path) -> std::path::PathBuf {
    let entries: Vec<_> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok())
        .collect();

    if entries.len() == 1 {
        let path = entries[0].path();
        if path.is_dir() {
            return path;
        }
    }
    dir.to_path_buf()
}

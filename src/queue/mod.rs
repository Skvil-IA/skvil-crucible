use anyhow::{Context, Result};
use chrono::Utc;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::time::{sleep, timeout, Duration};

use crate::{
    analysis, clients,
    clients::solana::OnchainResult,
    models::{BehavioralFinding, CallbackPayload, DynamicReport},
    AppState,
};

struct ParsedSkillUrl {
    owner_repo: String,
    branch: Option<String>,
    subpath: Option<String>,
}

/// Parse a GitHub URL that may point to a monorepo subdirectory.
///
/// Supports formats:
/// - `https://github.com/Org/repo`                          → owner_repo=`Org/repo`
/// - `https://github.com/Org/repo/tree/main/skill`          → branch=`main`, subpath=`skill`
/// - `https://github.com/openclaw/skills#skill:skills/path`  → subpath=`skills/path`
fn parse_skill_url(url: &str) -> ParsedSkillUrl {
    // 1. Handle `#skill:` fragment (ClawHub collector format)
    let (base_url, fragment_subpath) = if let Some(idx) = url.find("#skill:") {
        let sub = url[idx + "#skill:".len()..].trim_matches('/');
        let sub = if sub.is_empty() {
            None
        } else {
            Some(sub.to_string())
        };
        (&url[..idx], sub)
    } else {
        (url, None)
    };

    // 2. Handle `/tree/` path (branch + optional subpath)
    let (repo_base, branch, tree_subpath) = if let Some(idx) = base_url.find("/tree/") {
        let repo = &base_url[..idx];
        let rest = &base_url[idx + "/tree/".len()..];
        let (branch, sub) = match rest.find('/') {
            Some(slash) => {
                let s = rest[slash + 1..].trim_end_matches('/');
                let s = if s.is_empty() {
                    None
                } else {
                    Some(s.to_string())
                };
                (&rest[..slash], s)
            }
            None => (rest, None),
        };
        (repo, Some(branch.to_string()), sub)
    } else {
        (base_url, None, None)
    };

    // 3. Extract owner/repo from the base URL path
    let owner_repo = repo_base
        .trim_start_matches("https://github.com/")
        .trim_start_matches("http://github.com/")
        .trim_end_matches(".git")
        .trim_end_matches('/')
        .to_string();

    // Fragment subpath takes precedence over tree subpath
    let subpath = fragment_subpath.or(tree_subpath);

    ParsedSkillUrl {
        owner_repo,
        branch,
        subpath,
    }
}

// ── ClawHub support ──────────────────────────────────────────────────────────

/// Returns true if the URL points to a ClawHub skill (not a git repo).
fn is_clawhub_url(url: &str) -> bool {
    url.contains("clawhub.ai")
}

/// Extract the slug from a ClawHub URL.
///
/// Accepted formats:
/// - `https://clawhub.ai/owner/slug`
/// - `https://clawhub.ai/skills/slug`
/// - `clawhub.ai/owner/slug`
fn parse_clawhub_slug(url: &str) -> Result<String> {
    let path = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .unwrap_or(url);
    let path = path
        .strip_prefix("clawhub.ai/")
        .context("not a ClawHub URL")?;
    let slug = path.strip_prefix("skills/").unwrap_or(path);
    let slug = slug.trim_end_matches('/');

    anyhow::ensure!(!slug.is_empty(), "empty ClawHub slug");
    // Validate slug: alphanumeric start, word chars/dots/hyphens, optional /owner
    anyhow::ensure!(
        slug.chars().all(|c| c.is_ascii_alphanumeric()
            || c == '/'
            || c == '-'
            || c == '_'
            || c == '.'),
        "invalid ClawHub slug: {slug}"
    );

    Ok(slug.to_string())
}

pub async fn run_worker(
    state: Arc<AppState>,
    worker_id: usize,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    tracing::info!(worker_id, "job worker started");
    loop {
        if *shutdown.borrow() {
            break;
        }

        match process_next(&state, worker_id).await {
            Ok(true) => {} // processed a job, check shutdown then try next
            Ok(false) => {
                // Empty queue — interruptible sleep
                tokio::select! {
                    _ = sleep(Duration::from_secs(2)) => {}
                    _ = shutdown.changed() => break,
                }
            }
            Err(e) => {
                tracing::error!(worker_id, "worker error: {e:#}");
                tokio::select! {
                    _ = sleep(Duration::from_secs(5)) => {}
                    _ = shutdown.changed() => break,
                }
            }
        }
    }
    tracing::info!(worker_id, "worker exited cleanly");
}

/// Claim and process one pending job atomically (UPDATE...RETURNING).
/// Returns Ok(true) if a job was processed, Ok(false) if queue was empty.
async fn process_next(state: &Arc<AppState>, worker_id: usize) -> Result<bool> {
    // Atomic claim: prevents two workers from grabbing the same job
    let job: Option<crate::models::Job> = sqlx::query_as(
        "UPDATE jobs
         SET status = 'running', started_at = ?
         WHERE id = (
             SELECT id FROM jobs WHERE status = 'pending'
             ORDER BY priority DESC, created_at ASC
             LIMIT 1
         )
         RETURNING *",
    )
    .bind(Utc::now().to_rfc3339())
    .fetch_optional(&state.db)
    .await?;

    let job = match job {
        Some(j) => j,
        None => return Ok(false),
    };

    tracing::info!(worker_id, job_id = %job.id, url = %job.skill_url, "processing job");

    let job_id = job.id.clone();
    let db = state.db.clone();
    let started = std::time::Instant::now();

    let pipeline_result = run_pipeline(state, &job).await;
    let duration_ms = started.elapsed().as_millis() as u64;
    let now = Utc::now().to_rfc3339();

    match pipeline_result {
        Ok(analysis) => {
            let result_json = serde_json::to_string(&analysis)?;
            let passed = analysis.risk_level != "danger";
            let certified = analysis.risk_level == "safe"; // score ≥ 80
            let status = if passed { "passed" } else { "failed" };

            sqlx::query(
                "UPDATE jobs SET status = ?, result_json = ?, completed_at = ? WHERE id = ?",
            )
            .bind(status)
            .bind(&result_json)
            .bind(&now)
            .bind(&job_id)
            .execute(&db)
            .await?;

            let mut onchain_result: Option<OnchainResult> = None;

            if passed {
                let cert_level = if analysis.dynamic.is_some() {
                    "dynamic"
                } else {
                    "static"
                };
                // UPSERT: preserves onchain_tx and revoked_at/revoked_reason on re-certification
                sqlx::query(
                    "INSERT INTO certificates
                     (composite_hash, skill_url, job_id, level, score, provider, agent, issued_at)
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                     ON CONFLICT(composite_hash) DO UPDATE SET
                       skill_url = excluded.skill_url,
                       job_id = excluded.job_id,
                       level = excluded.level,
                       score = excluded.score,
                       provider = excluded.provider,
                       agent = excluded.agent,
                       issued_at = excluded.issued_at,
                       revoked_at = NULL,
                       revoked_reason = NULL",
                )
                .bind(&analysis.composite_hash)
                .bind(&job.skill_url)
                .bind(&job_id)
                .bind(cert_level)
                .bind(analysis.score as i64)
                .bind(&job.provider)
                .bind(&job.agent)
                .bind(&now)
                .execute(&db)
                .await?;

                tracing::info!(
                    job_id = %job_id,
                    hash = %analysis.composite_hash,
                    score = analysis.score,
                    level = cert_level,
                    "certificate issued"
                );

                // On-chain anchor (Solana SPL Memo) — only for safe (score ≥ 80)
                if certified {
                    if let Some(ref sol) = state.solana {
                        // Dedup: skip if this hash already has an on-chain anchor
                        let already_anchored: Option<(Option<String>,)> = sqlx::query_as(
                            "SELECT onchain_tx FROM certificates WHERE composite_hash = ?",
                        )
                        .bind(&analysis.composite_hash)
                        .fetch_optional(&db)
                        .await
                        .ok()
                        .flatten();

                        let skip = already_anchored
                            .as_ref()
                            .and_then(|(tx,)| tx.as_deref())
                            .is_some_and(|s| !s.is_empty());

                        if skip {
                            tracing::info!(
                                job_id = %job_id,
                                hash = %analysis.composite_hash,
                                "on-chain anchor already exists — skipping Solana write"
                            );
                            // Restore existing onchain data for notifications
                            if let Some((Some(ref json_str),)) = already_anchored {
                                onchain_result = serde_json::from_str(json_str).ok();
                            }
                        } else {
                            match sol
                                .certify_onchain(
                                    &analysis.composite_hash,
                                    cert_level,
                                    analysis.score,
                                )
                                .await
                            {
                                Ok(result) => {
                                    match serde_json::to_string(&result) {
                                        Ok(onchain_json) => {
                                            if let Err(e) = sqlx::query(
                                                "UPDATE certificates SET onchain_tx = ? \
                                                 WHERE composite_hash = ?",
                                            )
                                            .bind(&onchain_json)
                                            .bind(&analysis.composite_hash)
                                            .execute(&db)
                                            .await
                                            {
                                                tracing::warn!(
                                                    job_id = %job_id,
                                                    "failed to persist onchain_tx to DB \
                                                     (tx sent but reference lost): {e}"
                                                );
                                            }
                                        }
                                        Err(e) => {
                                            tracing::warn!(
                                                job_id = %job_id,
                                                "failed to serialize OnchainResult: {e}"
                                            );
                                        }
                                    }
                                    onchain_result = Some(result);
                                }
                                Err(e) => {
                                    tracing::warn!(
                                        job_id = %job_id,
                                        "Solana write failed (cert still valid): {e:#}"
                                    );
                                }
                            }
                        }
                    }
                }

                // TODO: notify skvil API — clients::skvil::certify(...)
            } else {
                // Revoke any existing certificate for this skill URL (fix #3)
                let rows_affected = sqlx::query(
                    "UPDATE certificates SET revoked_at = ?, revoked_reason = ?
                     WHERE skill_url = ? AND revoked_at IS NULL",
                )
                .bind(&now)
                .bind("failed re-certification")
                .bind(&job.skill_url)
                .execute(&db)
                .await?
                .rows_affected();

                if rows_affected > 0 {
                    tracing::info!(
                        job_id = %job_id,
                        skill_url = %job.skill_url,
                        "certificate revoked — skill failed re-certification"
                    );

                    // TODO: clients::skvil::revoke(&http_client, &config, ...).await?;
                }

                tracing::info!(job_id = %job_id, score = analysis.score, "job failed — skill did not pass");
            }

            // Callback notification (best-effort)
            if let Some(ref url) = job.callback_url {
                let cb_status = match analysis.risk_level.as_str() {
                    "safe" => "clean",
                    "caution" => "suspicious",
                    _ => "malicious",
                };
                let findings = analysis
                    .findings
                    .iter()
                    .map(|f| BehavioralFinding {
                        syscall: None,
                        target: f.file.clone().into(),
                        severity: f.severity.clone(),
                        description: f.description.clone(),
                    })
                    .collect();
                let payload = CallbackPayload {
                    scan_id: job.scan_id,
                    composite_hash: Some(format!("sha256:{}", analysis.composite_hash)),
                    status: cb_status.into(),
                    behavioral_findings: findings,
                    certified,
                    crucible_score: analysis.score as f64,
                    sandbox_duration_ms: duration_ms,
                    agent: job.agent.clone(),
                    onchain: onchain_result.clone(),
                };
                let secret = state.config.callback_secret.as_deref();
                clients::callback::notify(&state.http_client, url, secret, &payload).await;
            }
        }
        Err(e) => {
            tracing::error!(job_id = %job_id, "job error: {e:#}");
            // Sanitize error: strip internal paths that could leak server filesystem layout
            let sanitized_error = e
                .to_string()
                .replace(
                    std::env::current_dir()
                        .unwrap_or_default()
                        .to_str()
                        .unwrap_or(""),
                    "[cwd]",
                )
                .replace("/tmp/", "[tmp]/");
            sqlx::query(
                "UPDATE jobs SET status = 'error', error = ?, completed_at = ? WHERE id = ?",
            )
            .bind(&sanitized_error)
            .bind(&now)
            .bind(&job_id)
            .execute(&db)
            .await?;

            // Callback notification for errors (best-effort)
            // Pipeline errors (git timeout, spawn failure, etc.) are NOT evidence of
            // malice — report "error" so the backend doesn't blacklist innocent skills.
            if let Some(ref url) = job.callback_url {
                let payload = CallbackPayload {
                    scan_id: job.scan_id,
                    composite_hash: None,
                    status: "error".into(),
                    behavioral_findings: vec![],
                    certified: false,
                    crucible_score: 0.0,
                    sandbox_duration_ms: duration_ms,
                    agent: job.agent.clone(),
                    onchain: None,
                };
                let secret = state.config.callback_secret.as_deref();
                clients::callback::notify(&state.http_client, url, secret, &payload).await;
            }
        }
    }

    Ok(true)
}

/// Download skill source (tarball or ClawHub ZIP), then run static + optional dynamic analysis.
async fn run_pipeline(
    state: &Arc<AppState>,
    job: &crate::models::Job,
) -> Result<crate::models::AnalysisResult> {
    let skill_url = job.skill_url.clone();
    let config = state.config.clone();
    let clone_secs = config.clone_timeout_secs;

    let tmp = tempfile::tempdir()?;

    // Branch: ClawHub ZIP download vs GitHub tarball download
    let analysis_dir: PathBuf = if is_clawhub_url(&skill_url) {
        let slug = parse_clawhub_slug(&skill_url)?;
        tracing::debug!(slug = %slug, "ClawHub skill detected");

        clients::clawhub::clawhub_download_with_retry(
            state.proxy_pool.as_ref(),
            state.config.clawhub_proxy_url.as_deref(),
            &slug,
            tmp.path(),
            clone_secs,
            config.max_file_size_bytes,
            config.effective_clawhub_max_retries(),
        )
        .await?;

        clients::clawhub::find_skill_root(tmp.path())
    } else {
        let parsed = parse_skill_url(&skill_url);
        tracing::debug!(
            owner_repo = %parsed.owner_repo,
            branch = ?parsed.branch,
            subpath = ?parsed.subpath,
            "parsed skill URL"
        );

        // Build tarball URL (GitHub serves .tar.gz for any branch or HEAD)
        let tarball_url = match &parsed.branch {
            Some(b) => format!(
                "https://github.com/{}/archive/refs/heads/{}.tar.gz",
                parsed.owner_repo, b
            ),
            None => format!(
                "https://github.com/{}/archive/HEAD.tar.gz",
                parsed.owner_repo
            ),
        };

        // Download tarball with timeout
        let resp = timeout(
            Duration::from_secs(clone_secs),
            state.http_client.get(&tarball_url).send(),
        )
        .await
        .map_err(|_| anyhow::anyhow!("tarball download timed out after {clone_secs}s"))?
        .map_err(|e| anyhow::anyhow!("tarball download failed: {e}"))?;

        if !resp.status().is_success() {
            anyhow::bail!(
                "tarball download failed: HTTP {} for {}",
                resp.status(),
                tarball_url
            );
        }

        let bytes = resp
            .bytes()
            .await
            .map_err(|e| anyhow::anyhow!("failed to read tarball body: {e}"))?;

        tracing::debug!(bytes = bytes.len(), "tarball downloaded");

        // Extract tar.gz (CPU-bound decompression in blocking thread)
        let tmp_path = tmp.path().to_path_buf();
        let bytes_vec = bytes.to_vec();
        tokio::task::spawn_blocking(move || extract_tarball(&bytes_vec, &tmp_path)).await??;

        // GitHub tarballs have a single top-level dir (e.g. "repo-main/")
        let skill_root = find_single_child_dir(tmp.path())?;

        // Resolve analysis directory (subpath for monorepos / fragment skills)
        match &parsed.subpath {
            Some(sub) => {
                let dir = skill_root.join(sub);
                anyhow::ensure!(dir.is_dir(), "subpath '{sub}' not found in archive");
                dir
            }
            None => skill_root,
        }
    };

    // CPU-bound static analysis in a dedicated blocking thread
    let mut result = tokio::task::spawn_blocking(move || {
        let r = analysis::run_static(&analysis_dir, &skill_url, &config);
        drop(tmp); // explicit cleanup of tempdir (must outlive analysis_dir)
        r
    })
    .await??;

    // AI triage — downgrade false positives using embeddings + LLM
    let arca_enabled = state.config.arca_url.is_some() && state.config.arca_api_key.is_some();
    if arca_enabled && !result.findings.is_empty() {
        match analysis::triage::run_triage(&state.http_client, &state.config, &mut result.findings)
            .await
        {
            Ok(downgraded) if downgraded > 0 => {
                let old_score = result.score;
                let (new_score, new_risk) = analysis::scorer::score(&result.findings);
                tracing::info!(
                    job_id = %job.id,
                    downgraded,
                    old_score,
                    new_score,
                    "AI triage adjusted"
                );

                result.score = new_score;
                result.risk_level = new_risk;
            }
            Ok(_) => {}
            Err(e) => tracing::warn!(job_id = %job.id, "AI triage failed (regex-only): {e:#}"),
        }
    }

    // Dynamic phase — only when genesis is configured and static analysis passed
    let genesis_enabled =
        state.config.genesis_url.is_some() && state.config.genesis_api_key.is_some();

    if result.risk_level != "danger" && genesis_enabled {
        tracing::info!(job_id = %job.id, "static passed — starting dynamic analysis");

        match run_dynamic(state, &job.skill_url).await {
            Ok(report) => {
                tracing::info!(
                    job_id = %job.id,
                    agent_id = %report.agent_id,
                    dynamic_passed = report.passed,
                    behaviors = report.behaviors.len(),
                    "dynamic analysis complete"
                );

                if !report.passed {
                    result.risk_level = "danger".into();
                    // Ensure score is consistent with danger risk level
                    result.score = result.score.min(49);
                }
                result.dynamic = Some(report);
            }
            Err(e) => {
                // Log and continue — static cert still issued if genesis is unavailable
                tracing::warn!(job_id = %job.id, "dynamic analysis error (static cert): {e:#}");
            }
        }
    }

    Ok(result)
}

/// Spawn a cobaia agent, collect its behavioral report, then destroy it.
/// Polls the report endpoint every 10 s for up to 2 minutes.
async fn run_dynamic(state: &Arc<AppState>, skill_url: &str) -> Result<DynamicReport> {
    let client = &state.http_client;
    let config = &state.config;

    let spawned = clients::genesis::spawn_cobaia(client, config, skill_url).await?;
    let agent_id = spawned.agent_id.clone();
    tracing::debug!(agent_id = %agent_id, "cobaia spawned");

    let report = timeout(Duration::from_secs(120), async {
        loop {
            sleep(Duration::from_secs(10)).await;
            match clients::genesis::collect_report(client, config, &agent_id).await {
                Ok(r) => return Ok::<DynamicReport, anyhow::Error>(r),
                Err(e) => tracing::debug!(agent_id = %agent_id, "report not ready yet: {e}"),
            }
        }
    })
    .await;

    let report = match report {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            let _ = clients::genesis::destroy_cobaia(client, config, &agent_id).await;
            return Err(e);
        }
        Err(_elapsed) => {
            let _ = clients::genesis::destroy_cobaia(client, config, &agent_id).await;
            anyhow::bail!("dynamic analysis timed out after 120s (agent_id={agent_id})");
        }
    };

    let _ = clients::genesis::destroy_cobaia(client, config, &agent_id).await;
    Ok(report)
}

/// Extract a `.tar.gz` archive into `dest`.
fn extract_tarball(data: &[u8], dest: &Path) -> Result<()> {
    use flate2::read::GzDecoder;
    use tar::Archive;

    let decoder = GzDecoder::new(data);
    let mut archive = Archive::new(decoder);
    archive.set_overwrite(false);
    archive.unpack(dest)?;
    Ok(())
}

/// GitHub tarballs extract into a single top-level directory (e.g. `repo-main/`).
/// Returns the path to that directory, or `dir` itself as fallback.
fn find_single_child_dir(dir: &Path) -> Result<PathBuf> {
    let mut dirs = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        if name.to_str().is_some_and(|n| n.starts_with('.')) {
            continue;
        }
        if entry.file_type()?.is_dir() {
            dirs.push(entry.path());
        }
    }
    if dirs.len() == 1 {
        Ok(dirs.into_iter().next().unwrap())
    } else {
        Ok(dir.to_path_buf())
    }
}

use std::sync::Arc;
use tokio::time::{sleep, Duration};

use crate::AppState;

/// Periodic re-certification scheduler.
///
/// Runs every `recert_interval_hours`. When idle, picks the oldest certified
/// skills and enqueues them as low-priority (0) background jobs.
/// All sleeps are interruptible via the shutdown watch channel.
pub async fn run(state: Arc<AppState>, mut shutdown: tokio::sync::watch::Receiver<bool>) {
    let interval_h = state.config.recert_interval_hours;
    tracing::info!("scheduler started (re-cert every {interval_h}h)");

    // Wait one full interval before first run — interruptible
    tokio::select! {
        _ = sleep(Duration::from_secs(interval_h * 3600)) => {}
        _ = shutdown.changed() => {
            tracing::info!("scheduler exiting (shutdown during initial wait)");
            return;
        }
    }

    loop {
        if *shutdown.borrow() {
            break;
        }

        if let Err(e) = enqueue_recerts(&state).await {
            tracing::error!("scheduler error: {e:#}");
        }

        tokio::select! {
            _ = sleep(Duration::from_secs(interval_h * 3600)) => {}
            _ = shutdown.changed() => break,
        }
    }

    tracing::info!("scheduler exited cleanly");
}

async fn enqueue_recerts(state: &Arc<AppState>) -> anyhow::Result<()> {
    // Only enqueue if there are no pending or running jobs (worker is idle)
    let busy: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM jobs WHERE status IN ('pending', 'running')")
            .fetch_one(&state.db)
            .await?;

    if busy > 0 {
        tracing::debug!("scheduler: {busy} jobs in queue, skipping re-cert run");
        return Ok(());
    }

    // Find certs not re-tested recently (older than recert_interval_hours)
    let threshold =
        chrono::Utc::now() - chrono::Duration::hours(state.config.recert_interval_hours as i64);

    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT composite_hash, skill_url FROM certificates
         WHERE revoked_at IS NULL AND issued_at < ?
           AND skill_url NOT IN (
               SELECT skill_url FROM jobs WHERE status IN ('pending', 'running')
           )
         ORDER BY issued_at ASC
         LIMIT 50",
    )
    .bind(threshold.to_rfc3339())
    .fetch_all(&state.db)
    .await?;

    if rows.is_empty() {
        return Ok(());
    }

    let now = chrono::Utc::now().to_rfc3339();
    for (_, skill_url) in &rows {
        let job_id = uuid::Uuid::new_v4().to_string();
        sqlx::query(
            "INSERT INTO jobs (id, skill_url, priority, status, created_at)
             VALUES (?, ?, 0, 'pending', ?)",
        )
        .bind(&job_id)
        .bind(skill_url)
        .bind(&now)
        .execute(&state.db)
        .await?;
    }

    tracing::info!(count = rows.len(), "scheduler: enqueued re-cert jobs");

    Ok(())
}

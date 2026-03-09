use std::sync::Arc;
use tokio::time::{sleep, Duration};

use crate::AppState;

/// Interval between retry sweeps.
const RETRY_INTERVAL_SECS: u64 = 5 * 60; // 5 minutes

/// Max certificates to retry per sweep.
const BATCH_SIZE: i32 = 10;

/// Background task that retries Solana on-chain anchoring for certificates
/// where the initial anchor attempt failed (onchain_tx IS NULL).
///
/// Runs every 5 minutes. Processes certs sequentially to avoid overloading
/// the Solana RPC. Interruptible via the shutdown watch channel.
pub async fn run(state: Arc<AppState>, mut shutdown: tokio::sync::watch::Receiver<bool>) {
    // Only run if Solana is configured
    if state.solana.is_none() {
        tracing::debug!("anchor retry task not started (Solana not configured)");
        return;
    }

    tracing::info!("anchor retry task started (every 5m)");

    loop {
        // Sleep first — gives the system time to settle on startup
        tokio::select! {
            _ = sleep(Duration::from_secs(RETRY_INTERVAL_SECS)) => {}
            _ = shutdown.changed() => break,
        }

        if *shutdown.borrow() {
            break;
        }

        if let Err(e) = retry_sweep(&state).await {
            tracing::error!("anchor retry sweep error: {e:#}");
        }
    }

    tracing::info!("anchor retry task exited cleanly");
}

async fn retry_sweep(state: &Arc<AppState>) -> anyhow::Result<()> {
    let sol = state.solana.as_ref().expect("checked in run()");

    let rows: Vec<(String, String, i64)> = sqlx::query_as(
        "SELECT composite_hash, level, score
         FROM certificates
         WHERE onchain_tx IS NULL
           AND revoked_at IS NULL
           AND score >= 80
         ORDER BY issued_at ASC
         LIMIT ?",
    )
    .bind(BATCH_SIZE)
    .fetch_all(&state.db)
    .await?;

    if rows.is_empty() {
        return Ok(());
    }

    tracing::info!(
        count = rows.len(),
        "anchor retry: found certificates to anchor"
    );

    let mut anchored = 0u32;
    for (hash, level, score) in &rows {
        match sol.certify_onchain(hash, level, *score as i32).await {
            Ok(result) => match serde_json::to_string(&result) {
                Ok(json) => {
                    if let Err(e) = sqlx::query(
                        "UPDATE certificates SET onchain_tx = ? WHERE composite_hash = ?",
                    )
                    .bind(&json)
                    .bind(hash)
                    .execute(&state.db)
                    .await
                    {
                        tracing::warn!(
                            hash = %hash,
                            "anchor retry: tx sent but failed to persist: {e}"
                        );
                    } else {
                        anchored += 1;
                    }
                }
                Err(e) => {
                    tracing::warn!(hash = %hash, "anchor retry: failed to serialize result: {e}");
                }
            },
            Err(e) => {
                tracing::warn!(hash = %hash, "anchor retry: Solana write failed: {e:#}");
            }
        }
    }

    if anchored > 0 {
        tracing::info!("anchor retry: anchored {anchored} certificate(s)");
    }

    Ok(())
}

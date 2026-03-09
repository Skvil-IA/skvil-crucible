use anyhow::Result;
use sqlx::{
    sqlite::{SqliteConnectOptions, SqlitePoolOptions},
    SqlitePool,
};
use std::str::FromStr;

pub async fn init(database_url: &str, max_connections: u32) -> Result<SqlitePool> {
    // Ensure data directory exists
    if let Some(path) = database_url
        .strip_prefix("sqlite:")
        .map(|p| p.trim_start_matches('/'))
    {
        if let Some(parent) = std::path::Path::new(path).parent() {
            std::fs::create_dir_all(parent)?;
        }
    }

    let opts = SqliteConnectOptions::from_str(database_url)?.create_if_missing(true);

    let pool = SqlitePoolOptions::new()
        .max_connections(max_connections)
        .connect_with(opts)
        .await?;

    // Enable WAL mode for concurrent reads
    sqlx::query("PRAGMA journal_mode=WAL")
        .execute(&pool)
        .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS jobs (
            id              TEXT PRIMARY KEY,
            skill_url       TEXT NOT NULL,
            submitter_key   TEXT,
            priority        INTEGER NOT NULL DEFAULT 0,
            status          TEXT NOT NULL DEFAULT 'pending',
            result_json     TEXT,
            error           TEXT,
            callback_url    TEXT,
            scan_id         INTEGER,
            created_at      TEXT NOT NULL,
            started_at      TEXT,
            completed_at    TEXT
        )",
    )
    .execute(&pool)
    .await?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_jobs_queue
         ON jobs(status, priority DESC, created_at)",
    )
    .execute(&pool)
    .await?;

    // Migrate existing DBs: add callback columns if missing
    for col in ["callback_url TEXT", "scan_id INTEGER"] {
        let sql = format!("ALTER TABLE jobs ADD COLUMN {col}");
        // Ignore "duplicate column" errors from already-migrated DBs
        let _ = sqlx::query(&sql).execute(&pool).await;
    }

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS certificates (
            composite_hash  TEXT PRIMARY KEY,
            skill_url       TEXT NOT NULL,
            job_id          TEXT NOT NULL,
            level           TEXT NOT NULL,
            score           INTEGER NOT NULL,
            issued_at       TEXT NOT NULL,
            revoked_at      TEXT,
            revoked_reason  TEXT
        )",
    )
    .execute(&pool)
    .await?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_certs_url
         ON certificates(skill_url)",
    )
    .execute(&pool)
    .await?;

    // Migrate existing DBs: add provider + agent columns if missing
    for col in ["provider TEXT", "agent TEXT"] {
        let sql = format!("ALTER TABLE jobs ADD COLUMN {col}");
        let _ = sqlx::query(&sql).execute(&pool).await;
        let sql = format!("ALTER TABLE certificates ADD COLUMN {col}");
        let _ = sqlx::query(&sql).execute(&pool).await;
    }

    // Migrate existing DBs: add on-chain column if missing
    if let Err(e) = sqlx::query("ALTER TABLE certificates ADD COLUMN onchain_tx TEXT")
        .execute(&pool)
        .await
    {
        let msg = e.to_string();
        if !msg.contains("duplicate column") {
            tracing::error!("migration failed (ALTER TABLE certificates ADD onchain_tx): {msg}");
            anyhow::bail!("migration failed: {msg}");
        }
    }

    tracing::info!("database ready at {database_url}");
    Ok(pool)
}

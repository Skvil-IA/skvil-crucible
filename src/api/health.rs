use axum::{extract::State, http::StatusCode, Json};
use serde_json::{json, Value};
use std::sync::{atomic::Ordering, Arc};

use crate::AppState;

pub async fn handler(State(state): State<Arc<AppState>>) -> (StatusCode, Json<Value>) {
    let draining = state.draining.load(Ordering::Relaxed);
    let db_ok = sqlx::query("SELECT 1").fetch_one(&state.db).await.is_ok();

    let http_status = if draining || !db_ok {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::OK
    };

    let pending: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM jobs WHERE status = 'pending'")
        .fetch_one(&state.db)
        .await
        .unwrap_or(0);
    let running: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM jobs WHERE status = 'running'")
        .fetch_one(&state.db)
        .await
        .unwrap_or(0);

    let status_str = if draining {
        "draining"
    } else if db_ok {
        "ok"
    } else {
        "degraded"
    };

    (
        http_status,
        Json(json!({
            "status": status_str,
            "service": "skvil-crucible",
            "version": env!("CARGO_PKG_VERSION"),
            "db": if db_ok { "ok" } else { "error" },
            "draining": draining,
            "queue": { "pending": pending, "running": running },
            "workers": state.config.effective_job_workers(),
        })),
    )
}

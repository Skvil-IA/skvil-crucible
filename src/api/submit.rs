use axum::{extract::State, http::StatusCode, Json};
use chrono::Utc;
use std::sync::Arc;
use uuid::Uuid;

use crate::{
    error::ApiError,
    models::{SubmitRequest, SubmitResponse},
    AppState,
};

/// Auto-detect the skill source from the URL.
fn detect_provider(url: &str) -> &str {
    if url.contains("github.com") {
        "github"
    } else if url.contains("gitlab.com") {
        "gitlab"
    } else if url.contains("clawhub.ai") {
        "clawhub"
    } else {
        "unknown"
    }
}

pub async fn handler(
    State(state): State<Arc<AppState>>,
    Json(req): Json<SubmitRequest>,
) -> Result<(StatusCode, Json<SubmitResponse>), ApiError> {
    let provider = detect_provider(&req.skill_url);
    if !matches!(provider, "github" | "clawhub") {
        return Err(ApiError::BadRequest(
            "skill_url must be a GitHub or ClawHub HTTPS URL".into(),
        ));
    }

    // Return the existing job if one is already pending/running for this URL
    let existing: Option<String> = sqlx::query_scalar(
        "SELECT id FROM jobs WHERE skill_url = ? AND status IN ('pending', 'running') LIMIT 1",
    )
    .bind(&req.skill_url)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| ApiError::Internal(e.into()))?;

    if let Some(existing_id) = existing {
        tracing::debug!(job_id = %existing_id, url = %req.skill_url, "job already queued, returning existing");
        return Ok((
            StatusCode::ACCEPTED,
            Json(SubmitResponse {
                job_id: existing_id,
                status: "pending".into(),
                message: "job already queued for this URL — poll /job/:id for status".into(),
            }),
        ));
    }

    let job_id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    // Dev submissions (with api_key) get higher priority
    let priority: i64 = if req.api_key.is_some() { 10 } else { 0 };

    sqlx::query(
        "INSERT INTO jobs (id, skill_url, submitter_key, callback_url, scan_id, provider, agent, priority, status, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)",
    )
    .bind(&job_id)
    .bind(&req.skill_url)
    .bind(&req.api_key)
    .bind(&req.callback_url)
    .bind(req.scan_id)
    .bind(provider)
    .bind(&req.agent)
    .bind(priority)
    .bind(&now)
    .execute(&state.db)
    .await
    .map_err(|e| ApiError::Internal(e.into()))?;

    tracing::info!(job_id = %job_id, url = %req.skill_url, "job enqueued");

    Ok((
        StatusCode::ACCEPTED,
        Json(SubmitResponse {
            job_id,
            status: "pending".into(),
            message: "job enqueued — poll /job/:id for status".into(),
        }),
    ))
}

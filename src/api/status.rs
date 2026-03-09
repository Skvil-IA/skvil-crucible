use axum::{
    extract::{Path, State},
    Json,
};
use std::sync::Arc;

use crate::{
    error::ApiError,
    models::{Job, JobStatusResponse},
    AppState,
};

pub async fn handler(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<JobStatusResponse>, ApiError> {
    let job: Option<Job> = sqlx::query_as("SELECT * FROM jobs WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| ApiError::Internal(e.into()))?;

    let job = job.ok_or(ApiError::NotFound)?;

    let result = job
        .result_json
        .as_deref()
        .and_then(|j| serde_json::from_str(j).ok());

    Ok(Json(JobStatusResponse {
        id: job.id,
        skill_url: job.skill_url,
        status: job.status,
        result,
        error: job.error,
        provider: job.provider,
        agent: job.agent,
        created_at: job.created_at,
        completed_at: job.completed_at,
    }))
}

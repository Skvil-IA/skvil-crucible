use axum::{
    extract::{Path, State},
    Json,
};
use std::sync::Arc;

use crate::{
    error::ApiError,
    models::{CertResponse, Certificate, OnchainResult},
    AppState,
};

pub async fn handler(
    State(state): State<Arc<AppState>>,
    Path(hash): Path<String>,
) -> Result<Json<CertResponse>, ApiError> {
    let cert: Option<Certificate> =
        sqlx::query_as("SELECT * FROM certificates WHERE composite_hash = ?")
            .bind(&hash)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| ApiError::Internal(e.into()))?;

    match cert {
        None => Ok(Json(CertResponse {
            certified: false,
            composite_hash: hash,
            skill_url: None,
            level: None,
            score: None,
            provider: None,
            agent: None,
            issued_at: None,
            revoked: false,
            onchain: None,
        })),
        Some(c) => {
            let is_revoked = c.revoked_at.is_some();

            // Only return on-chain data for active (non-revoked) certificates.
            // Revoked certs should not present on-chain proof as valid.
            let onchain: Option<OnchainResult> = if is_revoked {
                None
            } else {
                match c.onchain_tx.as_deref() {
                    Some(json_str) => match serde_json::from_str(json_str) {
                        Ok(result) => Some(result),
                        Err(e) => {
                            tracing::warn!(
                                hash = %c.composite_hash,
                                "failed to deserialize onchain_tx: {e}"
                            );
                            None
                        }
                    },
                    None => None,
                }
            };

            Ok(Json(CertResponse {
                certified: !is_revoked,
                composite_hash: c.composite_hash,
                skill_url: Some(c.skill_url),
                level: Some(c.level),
                score: Some(c.score),
                provider: c.provider,
                agent: c.agent,
                issued_at: Some(c.issued_at),
                revoked: is_revoked,
                onchain,
            }))
        }
    }
}

// Not yet called from the worker — suppress dead_code until certify/revoke TODOs are resolved.
#![allow(dead_code)]

use anyhow::Result;
use reqwest::Client;
use serde_json::json;

use crate::config::Config;

/// Notify the skvil main API that a skill has been certified by the Pipeline.
///
/// TODO: add a dedicated `/pipeline/certify` endpoint in the skvil backend
/// so this doesn't reuse the admin secret. For now, calls /admin/certify.
pub async fn certify(
    client: &Client,
    config: &Config,
    composite_hash: &str,
    skill_url: &str,
    score: i32,
    level: &str,
) -> Result<()> {
    let resp = client
        .post(format!("{}/admin/certify", config.skvil_api_url))
        .header("X-Admin-Secret", &config.skvil_admin_secret)
        .json(&json!({
            "composite_hash": composite_hash,
            "skill_url":       skill_url,
            "score":           score,
            "level":           level,
            "certified_by":    "skvil-crucible",
        }))
        .send()
        .await?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        anyhow::bail!("skvil /admin/certify failed ({status}): {body}");
    }

    Ok(())
}

/// Revoke a certificate (e.g. after a failed re-cert).
pub async fn revoke(
    client: &Client,
    config: &Config,
    composite_hash: &str,
    reason: &str,
) -> Result<()> {
    let resp = client
        .post(format!("{}/admin/revoke", config.skvil_api_url))
        .header("X-Admin-Secret", &config.skvil_admin_secret)
        .json(&json!({
            "composite_hash": composite_hash,
            "reason":         reason,
        }))
        .send()
        .await?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        anyhow::bail!("skvil /admin/revoke failed ({status}): {body}");
    }

    Ok(())
}

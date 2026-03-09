/// skvil-genesis HTTP client — Dynamic analysis phase.
///
/// skvil-genesis is the agent sandbox system (formerly EvilFactory).
/// API base: https://genesis.skvil.com
/// Auth: Bearer <api-key>  (header: Authorization)
///
/// ── TODO ─────────────────────────────────────────────────────────────────────
/// Missing from genesis API (needed before dynamic analysis can run):
///   1. GET /api/v1/agents/{id}/report — behavioral report endpoint
///      Expected response: { behaviors, network_calls, file_writes, passed }
///   2. Profile `cobaia-skill-tester` must exist in genesis profiles
///   3. Confirm env vars can be passed in the spawn body
///
/// See: CLAUDE.md TODO section
/// ─────────────────────────────────────────────────────────────────────────────
use anyhow::Result;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::config::Config;
use crate::models::DynamicReport;

/// Subset of the AgentResponse returned by genesis on spawn/get.
#[derive(Debug, Serialize, Deserialize)]
pub struct SpawnedAgent {
    pub agent_id: String,
    pub ws_token: String,
    pub gateway_port: Option<u16>,
}

fn bearer(config: &Config) -> String {
    format!("Bearer {}", config.genesis_api_key.as_deref().unwrap_or(""))
}

/// Spawn a `cobaia-skill-tester` agent in skvil-genesis for sandbox analysis.
pub async fn spawn_cobaia(
    client: &Client,
    config: &Config,
    skill_url: &str,
) -> Result<SpawnedAgent> {
    let base = config
        .genesis_url
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("genesis_url not configured"))?;

    let resp = client
        .post(format!("{base}/api/v1/agents/spawn"))
        .header("Authorization", bearer(config))
        .json(&json!({
            "profile_type": "cobaia-skill-tester",
            "env": {
                "SKILL_URL": skill_url,
                "ANALYSIS_MODE": "true",
            }
        }))
        .send()
        .await?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        anyhow::bail!("genesis spawn failed ({status}): {body}");
    }

    Ok(resp.json::<SpawnedAgent>().await?)
}

/// Collect the dynamic analysis report from a cobaia agent.
pub async fn collect_report(
    client: &Client,
    config: &Config,
    agent_id: &str,
) -> Result<DynamicReport> {
    let base = config
        .genesis_url
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("genesis_url not configured"))?;

    let resp = client
        .get(format!("{base}/api/v1/agents/{agent_id}/report"))
        .header("Authorization", bearer(config))
        .send()
        .await?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        anyhow::bail!("genesis report failed ({status}): {body}");
    }

    Ok(resp.json::<DynamicReport>().await?)
}

/// Destroy the cobaia agent after analysis.
pub async fn destroy_cobaia(client: &Client, config: &Config, agent_id: &str) -> Result<()> {
    let base = config
        .genesis_url
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("genesis_url not configured"))?;

    let _ = client
        .delete(format!("{base}/api/v1/agents/{agent_id}"))
        .header("Authorization", bearer(config))
        .send()
        .await?;

    Ok(())
}

use serde::{Deserialize, Serialize};

// Re-export for convenience
pub use crate::clients::solana::OnchainResult;

// ── DB rows ──────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct Job {
    pub id: String,
    pub skill_url: String,
    pub submitter_key: Option<String>,
    pub priority: i64,
    pub status: String, // pending | running | passed | failed | error
    pub result_json: Option<String>,
    pub error: Option<String>,
    pub callback_url: Option<String>,
    pub scan_id: Option<i64>,
    pub provider: Option<String>,
    pub agent: Option<String>,
    pub created_at: String,
    pub started_at: Option<String>,
    pub completed_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct Certificate {
    pub composite_hash: String,
    pub skill_url: String,
    pub job_id: String,
    pub level: String, // static | dynamic
    pub score: i64,
    pub issued_at: String,
    pub revoked_at: Option<String>,
    pub revoked_reason: Option<String>,
    pub onchain_tx: Option<String>,
    pub provider: Option<String>,
    pub agent: Option<String>,
}

// ── API request / response ────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct SubmitRequest {
    pub skill_url: String,
    pub api_key: Option<String>,
    pub callback_url: Option<String>,
    pub scan_id: Option<i64>,
    pub agent: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct SubmitResponse {
    pub job_id: String,
    pub status: String,
    pub message: String,
}

#[derive(Debug, Serialize)]
pub struct JobStatusResponse {
    pub id: String,
    pub skill_url: String,
    pub status: String,
    pub result: Option<serde_json::Value>,
    pub error: Option<String>,
    pub provider: Option<String>,
    pub agent: Option<String>,
    pub created_at: String,
    pub completed_at: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct CertResponse {
    pub certified: bool,
    pub composite_hash: String,
    pub skill_url: Option<String>,
    pub level: Option<String>,
    pub score: Option<i64>,
    pub provider: Option<String>,
    pub agent: Option<String>,
    pub issued_at: Option<String>,
    pub revoked: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub onchain: Option<OnchainResult>,
}

// ── Callback types (kedavra integration) ─────────────────────────────────

#[derive(Debug, Serialize)]
pub struct CallbackPayload {
    pub scan_id: Option<i64>,
    pub composite_hash: Option<String>,
    pub status: String, // "clean" | "suspicious" | "malicious"
    pub behavioral_findings: Vec<BehavioralFinding>,
    pub certified: bool,
    pub crucible_score: f64,
    pub sandbox_duration_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub onchain: Option<OnchainResult>,
}

#[derive(Debug, Serialize)]
pub struct BehavioralFinding {
    pub syscall: Option<String>,
    pub target: Option<String>,
    pub severity: String, // "critical" | "high" | "medium" | "low"
    pub description: String,
}

// ── Analysis types ────────────────────────────────────────────────────────────

/// Behavioral report collected from a cobaia agent after dynamic analysis.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DynamicReport {
    pub agent_id: String,
    pub behaviors: Vec<String>,
    pub network_calls: Vec<String>,
    pub file_writes: Vec<String>,
    pub passed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisResult {
    pub composite_hash: String,
    pub file_count: usize,
    pub file_hashes: Vec<FileHash>,
    pub findings: Vec<Finding>,
    pub score: i32,
    pub risk_level: String, // "safe" | "caution" | "danger"
    /// Present when genesis dynamic analysis was executed.
    pub dynamic: Option<DynamicReport>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileHash {
    pub path: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriageVerdict {
    pub verdict: String, // "real_threat" | "false_positive" | "defensive_tool"
    pub confidence: f64, // 0.0–1.0
    pub original_severity: String, // severity before adjustment
    pub method: String,  // "embedding" | "llm"
    pub reasoning: Option<String>, // LLM explanation (None for embedding)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub category: String,
    pub severity: String, // low | medium | high | critical
    pub description: String,
    pub file: String,
    pub line: Option<usize>,
    pub snippet: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ai_triage: Option<TriageVerdict>,
}

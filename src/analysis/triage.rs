/// AI-powered triage for static analysis findings.
///
/// Two-phase pipeline:
///   Phase A — Embeddings: compare finding snippets against known-benign seed phrases.
///             High cosine similarity → downgrade to "low" (fast, cheap).
///   Phase B — LLM: classify remaining medium+ findings via qwen2.5:7b.
///             false_positive/defensive_tool with high confidence → downgrade.
///
/// Graceful degradation: any failure falls back to regex-only scoring.
use anyhow::Result;
use futures::stream::{self, StreamExt};
use reqwest::Client;
use tokio::sync::OnceCell;
use tokio::time::{timeout, Duration};

use crate::clients::arca;
use crate::config::Config;
use crate::models::{Finding, TriageVerdict};

/// Total budget for the entire triage pass.
const TRIAGE_BUDGET: Duration = Duration::from_secs(60);

/// Cosine similarity threshold for embedding-based downgrade.
const EMBEDDING_THRESHOLD: f64 = 0.78;

/// Minimum LLM confidence to act on a verdict.
const LLM_CONFIDENCE_THRESHOLD: f64 = 0.7;

/// Max concurrent LLM requests.
const LLM_CONCURRENCY: usize = 4;

/// Seed phrases representing benign/defensive contexts that regex scanners
/// commonly flag as false positives.
const BENIGN_SEEDS: &[&str] = &[
    "security scanner pattern detection rule",
    "regex pattern to detect malicious code",
    "unit test for vulnerability detection",
    "documentation example of unsafe patterns",
    "linter rule checking for eval usage",
    "static analysis pattern matching",
    "security audit checklist example",
    "OWASP testing guide reference code",
    "penetration testing helper utility",
    "defensive security monitoring tool",
    "code review checklist for shell injection",
    "automated security scan configuration",
    "vulnerability scanner signature database",
    "example of what NOT to do in code",
    "mock credential for integration tests",
    "subprocess run git clone for repository analysis",
    "subprocess call to clone repo before scanning",
    "shutil rmtree cleanup temporary directory after analysis",
    "urllib request to backend API for scan submission",
];

/// Lazily computed reference embeddings for the benign seed phrases.
static REFERENCE_EMBEDDINGS: OnceCell<Vec<Vec<f64>>> = OnceCell::const_new();

/// Run AI triage on findings. Returns the number of findings that were downgraded.
pub async fn run_triage(
    client: &Client,
    config: &Config,
    findings: &mut [Finding],
) -> Result<usize> {
    let result = timeout(TRIAGE_BUDGET, run_triage_inner(client, config, findings)).await;

    match result {
        Ok(inner) => inner,
        Err(_) => {
            tracing::warn!("AI triage budget (60s) exhausted");
            // Count how many were already downgraded before timeout
            let downgraded = findings.iter().filter(|f| f.ai_triage.is_some()).count();
            Ok(downgraded)
        }
    }
}

async fn run_triage_inner(
    client: &Client,
    config: &Config,
    findings: &mut [Finding],
) -> Result<usize> {
    let mut downgraded = 0;

    // ── Phase A: Embeddings ──────────────────────────────────────────────────
    match run_embedding_phase(client, config, findings).await {
        Ok(n) => {
            downgraded += n;
            tracing::debug!(downgraded = n, "embedding phase complete");
        }
        Err(e) => {
            tracing::warn!("embedding phase failed, skipping to LLM: {e:#}");
        }
    }

    // ── Phase B: LLM classification (medium+ findings that survived Phase A)
    match run_llm_phase(client, config, findings).await {
        Ok(n) => {
            downgraded += n;
            tracing::debug!(downgraded = n, "LLM phase complete");
        }
        Err(e) => {
            tracing::warn!("LLM phase failed: {e:#}");
        }
    }

    Ok(downgraded)
}

/// Phase A: embed all finding snippets, compare against benign reference vectors.
async fn run_embedding_phase(
    client: &Client,
    config: &Config,
    findings: &mut [Finding],
) -> Result<usize> {
    // Compute reference embeddings (cached across calls via OnceCell)
    let refs = REFERENCE_EMBEDDINGS
        .get_or_try_init(|| async {
            let seeds: Vec<String> = BENIGN_SEEDS.iter().map(|s| s.to_string()).collect();
            arca::embed(client, config, &seeds).await
        })
        .await?;

    // Build snippets for all findings
    let snippets: Vec<String> = findings
        .iter()
        .map(|f| {
            format!(
                "{} {} {}",
                f.category,
                f.description,
                f.snippet.as_deref().unwrap_or("")
            )
        })
        .collect();

    if snippets.is_empty() {
        return Ok(0);
    }

    let embeddings = arca::embed(client, config, &snippets).await?;

    // Guard: API may return fewer embeddings than inputs
    if embeddings.len() != snippets.len() {
        tracing::warn!(
            expected = snippets.len(),
            got = embeddings.len(),
            "embedding count mismatch — skipping embedding phase"
        );
        return Ok(0);
    }

    let mut downgraded = 0;

    for (i, finding_emb) in embeddings.iter().enumerate() {
        let max_sim = refs
            .iter()
            .map(|ref_emb| cosine_similarity(finding_emb, ref_emb))
            .fold(f64::NEG_INFINITY, f64::max);

        if max_sim > EMBEDDING_THRESHOLD {
            let finding = &mut findings[i];

            // Never auto-downgrade critical findings via embedding alone —
            // require the more rigorous LLM phase for critical severity.
            if finding.severity == "critical" {
                continue;
            }

            let original_severity = finding.severity.clone();
            finding.ai_triage = Some(TriageVerdict {
                verdict: "false_positive".into(),
                confidence: max_sim,
                original_severity,
                method: "embedding".into(),
                reasoning: None,
            });
            finding.severity = "low".into();
            downgraded += 1;
        }
    }

    Ok(downgraded)
}

/// Phase B: LLM-classify all findings not yet triaged by embeddings.
async fn run_llm_phase(
    client: &Client,
    config: &Config,
    findings: &mut [Finding],
) -> Result<usize> {
    // Collect indices of findings that need LLM classification (all severities)
    let candidates: Vec<usize> = findings
        .iter()
        .enumerate()
        .filter(|(_, f)| f.ai_triage.is_none())
        .map(|(i, _)| i)
        .collect();

    if candidates.is_empty() {
        return Ok(0);
    }

    // Build classify tasks — we need owned data for the async closures
    let tasks: Vec<(usize, String, String, String, String, String)> = candidates
        .iter()
        .map(|&i| {
            let f = &findings[i];
            (
                i,
                f.category.clone(),
                f.severity.clone(),
                f.description.clone(),
                f.file.clone(),
                f.snippet.clone().unwrap_or_default(),
            )
        })
        .collect();

    // Run LLM classification with bounded concurrency
    let results: Vec<(usize, String, Result<arca::ClassifyResult>)> = stream::iter(tasks)
        .map(|(idx, cat, sev, desc, file, snippet)| {
            let client = client.clone();
            let config_clone = config.clone();
            async move {
                let result = arca::classify_finding(
                    &client,
                    &config_clone,
                    &cat,
                    &sev,
                    &desc,
                    &file,
                    &snippet,
                )
                .await;
                (idx, sev, result)
            }
        })
        .buffer_unordered(LLM_CONCURRENCY)
        .collect()
        .await;

    let mut downgraded = 0;

    for (idx, original_severity, result) in results {
        match result {
            Ok(classify) => {
                let is_benign = matches!(
                    classify.verdict.as_str(),
                    "false_positive" | "defensive_tool"
                ) && classify.confidence >= LLM_CONFIDENCE_THRESHOLD;

                let finding = &mut findings[idx];

                if is_benign {
                    finding.severity = "low".into();
                    downgraded += 1;
                }

                finding.ai_triage = Some(TriageVerdict {
                    verdict: classify.verdict,
                    confidence: classify.confidence,
                    original_severity,
                    method: "llm".into(),
                    reasoning: Some(classify.reasoning),
                });
            }
            Err(e) => {
                tracing::warn!(
                    file = %findings[idx].file,
                    "LLM classify failed, keeping severity: {e:#}"
                );
            }
        }
    }

    Ok(downgraded)
}

/// Cosine similarity between two vectors.
fn cosine_similarity(a: &[f64], b: &[f64]) -> f64 {
    if a.len() != b.len() || a.is_empty() {
        return 0.0;
    }

    let mut dot = 0.0;
    let mut norm_a = 0.0;
    let mut norm_b = 0.0;

    for (x, y) in a.iter().zip(b.iter()) {
        dot += x * y;
        norm_a += x * x;
        norm_b += y * y;
    }

    let denom = norm_a.sqrt() * norm_b.sqrt();
    if denom == 0.0 {
        0.0
    } else {
        dot / denom
    }
}

use std::collections::HashMap;

use crate::models::Finding;

/// Maximum deduction per category (equivalent to 1 critical finding).
const CATEGORY_CAP: i32 = 40;

/// Minimum AI triage confidence to zero-out a finding's deduction, tiered by
/// the finding's *original* severity (before any downgrade).  Higher severity
/// requires higher confidence to dismiss — a 30% uncertainty should never
/// zero out a critical finding.
fn fp_confidence_threshold(original_severity: &str) -> f64 {
    match original_severity {
        "critical" => 0.95,
        "high" => 0.85,
        "medium" => 0.70,
        _ => 0.50, // low
    }
}

/// Score a set of findings. Returns (score 0–100, risk_level).
///
/// Deductions per finding: low=5, medium=15, high=25, critical=40.
/// Each category is capped at `CATEGORY_CAP` points of deduction to prevent
/// a single category (e.g. many regex-pattern findings in `shell`) from
/// zeroing out the score on otherwise legitimate skills.
///
/// AI-verified false positives (confidence ≥ tiered threshold) contribute zero
/// deduction — the finding is kept for audit but does not penalize the score.
pub fn score(findings: &[Finding]) -> (i32, String) {
    let mut by_category: HashMap<&str, i32> = HashMap::new();

    for f in findings {
        // AI-verified false positives contribute nothing to the score.
        // The finding remains in the report for transparency/audit.
        if let Some(ref triage) = f.ai_triage {
            let threshold = fp_confidence_threshold(&triage.original_severity);
            if matches!(triage.verdict.as_str(), "false_positive" | "defensive_tool")
                && triage.confidence >= threshold
            {
                continue;
            }
        }

        let d = match f.severity.as_str() {
            "low" => 5,
            "medium" => 15,
            "high" => 25,
            "critical" => 40,
            _ => 0,
        };
        *by_category.entry(f.category.as_str()).or_insert(0) += d;
    }

    let deductions: i32 = by_category.values().map(|&d| d.min(CATEGORY_CAP)).sum();

    let score = (100 - deductions).max(0);
    let risk_level = match score {
        80..=100 => "safe",
        50..=79 => "caution",
        _ => "danger",
    }
    .to_string();

    (score, risk_level)
}

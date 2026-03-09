pub mod collector;
pub mod hasher;
pub mod patterns;
pub mod scorer;
pub mod triage;

use anyhow::Result;
use std::path::Path;

use crate::{config::Config, models::AnalysisResult};

/// Run full static analysis on a cloned skill directory.
pub fn run_static(skill_dir: &Path, _skill_url: &str, config: &Config) -> Result<AnalysisResult> {
    // 1. Collect all code files
    let files = collector::collect(skill_dir, config)?;
    tracing::debug!("collected {} files", files.len());

    // 2. Hash all files in parallel (rayon)
    let file_hashes = hasher::hash_files(&files)?;
    let composite_hash = hasher::composite_hash(&file_hashes);
    tracing::debug!("composite hash: {}", composite_hash);

    // 3. Scan patterns in parallel (rayon)
    let findings = patterns::scan_all(&files)?;
    tracing::debug!("found {} findings", findings.len());

    // 4. Score
    let (score, risk_level) = scorer::score(&findings);

    Ok(AnalysisResult {
        composite_hash,
        file_count: files.len(),
        file_hashes,
        findings,
        score,
        risk_level,
        dynamic: None,
    })
}

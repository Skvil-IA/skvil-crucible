use anyhow::Result;
use rayon::prelude::*;
use sha2::{Digest, Sha256};

use crate::models::FileHash;

use super::collector::SkillFile;

/// Hash all files in parallel using rayon.
pub fn hash_files(files: &[SkillFile]) -> Result<Vec<FileHash>> {
    let mut hashes: Vec<FileHash> = files
        .par_iter()
        .map(|f| {
            let mut h = Sha256::new();
            h.update(f.content.as_bytes());
            FileHash {
                path: f.rel_path.clone(),
                sha256: hex::encode(h.finalize()),
            }
        })
        .collect();

    hashes.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(hashes)
}

/// Deterministic composite hash: SHA-256 of sorted "path:sha256\n" lines.
/// Must match the algorithm used in skvil-skill/lib/hasher.py.
pub fn composite_hash(file_hashes: &[FileHash]) -> String {
    let mut sorted = file_hashes.to_vec();
    sorted.sort_by(|a, b| a.path.cmp(&b.path));

    let mut h = Sha256::new();
    for fh in &sorted {
        h.update(format!("{}:{}\n", fh.path, fh.sha256).as_bytes());
    }
    hex::encode(h.finalize())
}

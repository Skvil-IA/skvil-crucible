use anyhow::Result;
use std::path::Path;

use crate::config::Config;

pub struct SkillFile {
    pub rel_path: String,
    pub content: String,
    /// false for documentation/config files (.md, .txt, .json, .toml, .yaml, .yml)
    pub is_executable: bool,
}

const NON_EXECUTABLE_EXTENSIONS: &[&str] = &["md", "txt", "json", "toml", "yaml", "yml"];

const CODE_EXTENSIONS: &[&str] = &[
    "py", "js", "ts", "mjs", "cjs", "jsx", "tsx", "sh", "bash", "zsh", "lua", "rb", "php", "go",
    "rs", "c", "cpp", "h", "hpp", "yaml", "yml", "toml", "json", "env", "md", "txt",
];

const SKIP_DIRS: &[&str] = &[
    "node_modules",
    "__pycache__",
    ".git",
    "target",
    "vendor",
    "dist",
    "build",
];

/// Collect all code files from a skill directory.
pub fn collect(root: &Path, config: &Config) -> Result<Vec<SkillFile>> {
    // Canonicalize once so symlink checks don't hit the filesystem on every entry.
    let canonical_root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let mut files = Vec::new();
    collect_dir(root, root, &canonical_root, &mut files, config)?;
    Ok(files)
}

fn collect_dir(
    root: &Path,
    dir: &Path,
    canonical_root: &Path,
    out: &mut Vec<SkillFile>,
    config: &Config,
) -> Result<()> {
    if out.len() >= config.max_files_per_skill {
        return Ok(());
    }

    let mut entries: Vec<_> = std::fs::read_dir(dir)?.filter_map(|e| e.ok()).collect();
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        if out.len() >= config.max_files_per_skill {
            break;
        }

        let path = entry.path();
        let name = path.file_name().unwrap_or_default().to_string_lossy();

        // Skip hidden and known noise dirs
        if name.starts_with('.') || SKIP_DIRS.contains(&name.as_ref()) {
            continue;
        }

        if path.is_dir() {
            // Guard against symlinks that escape the tempdir (e.g. `link -> /etc`).
            match path.canonicalize() {
                Ok(canonical) if canonical.starts_with(canonical_root) => {
                    collect_dir(root, &path, canonical_root, out, config)?;
                }
                Ok(_) => {
                    tracing::warn!("skipping path escaping skill directory: {}", path.display());
                }
                Err(e) => {
                    tracing::warn!("skipping unresolvable path {}: {e}", path.display());
                }
            }
        } else if is_code_file(&path) {
            let size = path.metadata().map(|m| m.len()).unwrap_or(0);
            if size > config.max_file_size_bytes {
                tracing::warn!("skipping large file: {} ({} bytes)", path.display(), size);
                continue;
            }
            let content = std::fs::read_to_string(&path).unwrap_or_default();
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            let is_executable = !path
                .extension()
                .and_then(|e| e.to_str())
                .map(|ext| NON_EXECUTABLE_EXTENSIONS.contains(&ext))
                .unwrap_or(false);
            out.push(SkillFile {
                rel_path: rel,
                content,
                is_executable,
            });
        }
    }

    Ok(())
}

fn is_code_file(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|ext| CODE_EXTENSIONS.contains(&ext))
        .unwrap_or(false)
}

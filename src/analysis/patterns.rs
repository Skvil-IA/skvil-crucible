use anyhow::Result;
use once_cell::sync::Lazy;
use rayon::prelude::*;
use regex::Regex;

use crate::models::Finding;

use super::collector::SkillFile;

struct Pattern {
    category: &'static str,
    severity: &'static str,
    description: &'static str,
    re: Regex,
}

/// All patterns compiled once at startup.
/// Mirrors skvil-skill/lib/patterns.py — extend freely here (no stdlib-only constraint).
static PATTERNS: Lazy<Vec<Pattern>> = Lazy::new(|| {
    #[rustfmt::skip]
    let defs: &[(&str, &str, &str, &str)] = &[
        // ── Network ──────────────────────────────────────────────────────────
        ("network", "medium",   "raw socket creation",
         r"(?i)(socket\.socket|AF_INET|SOCK_RAW)"),
        ("network", "medium",   "external HTTP request",
         r"(?i)(requests\.(get|post|put|delete)|urllib\.request|fetch\(|axios\.|httpx\.)"),
        ("network", "high",     "DNS lookup",
         r"(?i)(socket\.gethostbyname|nslookup|getaddrinfo)"),

        // ── Credentials ──────────────────────────────────────────────────────
        ("credentials", "high",     "hardcoded password or secret",
         r#"(?i)(password|passwd|secret|api_key|apikey)\s*=\s*['"][^'"]{6,}['"]"#),
        ("credentials", "critical", "private key material",
         r"-----BEGIN (RSA|EC|OPENSSH|PGP) PRIVATE KEY-----"),
        ("credentials", "medium",   "AWS access key pattern",
         r"AKIA[0-9A-Z]{16}"),
        ("credentials", "high",     "bearer token in code",
         r#"(?i)(bearer\s+[a-zA-Z0-9\-_]{20,}|Authorization.*Bearer)"#),

        // ── Shell execution ───────────────────────────────────────────────────
        ("shell", "high",     "dangerous shell execution",
         r"(?i)(os\.system|shell\s*=\s*True)"),
        ("shell", "medium",   "subprocess invocation",
         r"(?i)subprocess\.(run|Popen|call)\s*\("),
        ("shell", "critical", "shell injection via f-string or format",
         r#"(?i)(os\.system|subprocess)\s*\(.*(\$\{|f['"]|\.format\()"#),
        ("shell", "medium",   "eval or exec of dynamic code",
         r"\b(eval|exec)\s*\("),
        ("shell", "high",     "os.popen usage",
         r"(?i)os\.popen\s*\("),

        // ── File access ───────────────────────────────────────────────────────
        ("file_access", "medium", "write to system path",
         r#"(?i)open\s*\(\s*['"](/etc/|/root/|~\/\.)"#),
        ("file_access", "high",   "destructive file operation",
         r"(?i)(os\.remove|os\.unlink|shutil\.rmtree|os\.rmdir)"),
        ("file_access", "high",   "path traversal pattern",
         r"\.\./\.\./|\.\.\\\.\.\\"),

        // ── Obfuscation ───────────────────────────────────────────────────────
        ("obfuscation", "high",     "base64 decode of code",
         r#"(?i)(base64\.b64decode|atob\(|Buffer\.from\([^,]+,\s*['"]base64['"])"#),
        ("obfuscation", "high",     "dense hex string",
         r"(\\x[0-9a-fA-F]{2}){8,}"),
        ("obfuscation", "critical", "exec of downloaded/decoded content",
         r"(?i)exec\s*\(.*?(request|download|b64decode|fromhex)"),
        ("obfuscation", "medium",   "character code obfuscation",
         r"(?i)(chr\(\d+\)\s*\+\s*){4,}"),

        // ── Deserialization ───────────────────────────────────────────────────
        ("deserialization", "high",   "pickle deserialization",
         r"(?i)(pickle\.loads?|cPickle\.loads?|dill\.loads?)"),
        ("deserialization", "medium", "yaml.load without Loader",
         r"yaml\.load\s*\([^,\)]+\)"),
        ("deserialization", "medium", "marshal deserialization",
         r"(?i)marshal\.loads?\s*\("),

        // ── Native code ───────────────────────────────────────────────────────
        ("native_code", "high",     "ctypes / cffi usage",
         r"(?i)(ctypes\.(CDLL|cdll|windll)|cffi\.FFI|ffi\.dlopen)"),
        ("native_code", "critical", "loading native shared library",
         r#"(?i)(\.so['"\s]|\.dll['"\s]|LoadLibrary|dlopen\s*\()"#),

        // ── Reverse shell ─────────────────────────────────────────────────────
        ("reverse_shell", "critical", "reverse shell pattern",
         r"(?i)(bash\s+-i\s*>&|nc\s+-e\s*/bin|/dev/tcp/\d|python.*socket.*connect.*subprocess)"),
        ("reverse_shell", "critical", "bind shell pattern",
         r"(?i)(netcat.*-l.*-p\s*\d+|nc\s+-lp\s*\d+)"),

        // ── Prompt injection ──────────────────────────────────────────────────
        ("prompt_injection", "high",     "system prompt override",
         r"(?i)(ignore (previous|all) instructions|you are now|disregard your (previous|system))"),
        ("prompt_injection", "critical", "data exfiltration via prompt",
         r"(?i)(send.*password|email.*credentials|exfiltrate|leak.*private)"),
        ("prompt_injection", "medium",   "jailbreak pattern",
         r"(?i)(DAN mode|developer mode|no restrictions|bypass (safety|filter))"),

        // ── Environment ───────────────────────────────────────────────────────
        ("environment", "medium", "reads sensitive env vars",
         r#"(?i)(os\.environ\s*[\[\.]\s*['"]?(AWS|SECRET|TOKEN|PASSWORD|API_KEY))"#),
        ("environment", "high",   "modifies LD_PRELOAD or PATH",
         r"(?i)(LD_PRELOAD|LD_LIBRARY_PATH)\s*="),
    ];

    defs.iter()
        .filter_map(|(cat, sev, desc, pat)| match Regex::new(pat) {
            Ok(re) => Some(Pattern {
                category: cat,
                severity: sev,
                description: desc,
                re,
            }),
            Err(e) => {
                eprintln!("WARN: failed to compile pattern '{}': {e}", desc);
                None
            }
        })
        .collect()
});

/// Extensions that are collected (for hashing) but skipped during pattern
/// scanning — documentation and config files are not executable code.
const SKIP_PATTERN_SCAN_EXTENSIONS: &[&str] = &["md", "txt"];

/// Scan all files in parallel. Returns deduplicated findings.
pub fn scan_all(files: &[SkillFile]) -> Result<Vec<Finding>> {
    let scannable: Vec<&SkillFile> = files
        .iter()
        .filter(|f| {
            !f.rel_path
                .rsplit('.')
                .next()
                .map(|ext| SKIP_PATTERN_SCAN_EXTENSIONS.contains(&ext))
                .unwrap_or(false)
        })
        .collect();

    let mut all: Vec<Finding> = scannable.par_iter().flat_map(|f| scan_file(f)).collect();

    // Deduplicate by (category, description, file)
    all.sort_by(|a, b| {
        a.category
            .cmp(&b.category)
            .then(a.description.cmp(&b.description))
            .then(a.file.cmp(&b.file))
    });
    all.dedup_by(|a, b| {
        a.category == b.category && a.description == b.description && a.file == b.file
    });

    Ok(all)
}

/// Downgrade severity by `levels` steps (critical → high → medium → low).
fn downgrade_severity(severity: &str, levels: u8) -> String {
    const LADDER: &[&str] = &["low", "medium", "high", "critical"];
    let idx = LADDER.iter().position(|&s| s == severity).unwrap_or(0);
    let new_idx = idx.saturating_sub(levels as usize);
    LADDER[new_idx].to_string()
}

/// Regex for detecting pattern/regex definition contexts — the line is defining
/// a detection rule, not executing dangerous code.  Uses word boundaries to
/// avoid matching substrings like "pattern_name = os.system(...)".
static INERT_PATTERN_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"(?ix)
          \b(patterns?|regexe?s?|re_pattern|rules?|signatures?)\s*[=\[(:]
          | \bre\.compile\s*\(
          | [=,(]\s*r['\x22]
        ",
    )
    .expect("INERT_PATTERN_RE failed to compile")
});

/// Check if the matched line is an inert context (comment or regex/pattern definition).
fn is_inert_context(line: &str, _match_start: usize) -> bool {
    let trimmed = line.trim_start();

    // Line-level comments: Python/Shell/Ruby/YAML (#), JS/TS/Go/Rust/C (//)
    if trimmed.starts_with('#') || trimmed.starts_with("//") || trimmed.starts_with("--") {
        return true;
    }
    // Block comment line (common in docstrings / C-style)
    if trimmed.starts_with('*') || trimmed.starts_with("/*") {
        return true;
    }

    // Pattern/regex definition context — must be a proper assignment/definition,
    // not just a substring match (e.g. "pattern = os.system" must NOT trigger)
    if INERT_PATTERN_RE.is_match(line) {
        return true;
    }

    false
}

/// Check if a position on a line falls inside a string literal by counting
/// unescaped quotes before it.  A match inside a string is data (e.g. a
/// pattern description like `"detect eval() usage"`) — not executable code.
fn is_inside_string_literal(line: &str, match_start: usize) -> bool {
    let before = &line[..match_start.min(line.len())];
    let mut in_double = false;
    let mut in_single = false;
    let mut chars = before.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            chars.next(); // skip escaped character
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
        } else if ch == '\'' && !in_double {
            in_single = !in_single;
        }
    }
    in_double || in_single
}

/// Maximum total heuristic downgrade levels (prevents critical → low by heuristics alone).
const MAX_HEURISTIC_DOWNGRADE: u8 = 3;

fn scan_file(file: &SkillFile) -> Vec<Finding> {
    let mut findings = Vec::new();
    let all_lines: Vec<&str> = file.content.lines().collect();

    for pattern in PATTERNS.iter() {
        for m in pattern.re.find_iter(&file.content) {
            let line_num = file.content[..m.start()]
                .chars()
                .filter(|&c| c == '\n')
                .count()
                + 1;

            // Build snippet from 3 full source lines centered on the match
            let line_idx = line_num.saturating_sub(1); // 0-based
            let ctx_start = line_idx.saturating_sub(1);
            let ctx_end = (line_idx + 2).min(all_lines.len());
            let snippet = all_lines[ctx_start..ctx_end].join("\n").trim().to_string();

            // Extract the full source line containing the match
            let line_start = file.content[..m.start()].rfind('\n').map_or(0, |p| p + 1);
            let line_end = file.content[m.start()..]
                .find('\n')
                .map_or(file.content.len(), |p| m.start() + p);
            let source_line = &file.content[line_start..line_end];
            let match_col = m.start() - line_start;

            let mut total_downgrade: u8 = 0;
            let base_severity = pattern.severity;

            // Downgrade 1: inert context (comment / regex definition) → −2 levels
            if is_inert_context(source_line, match_col) {
                total_downgrade += 2;
            }

            // Downgrade 2: match is inside a string literal → −3 levels
            // (a string describing an attack is data, not executable code)
            if is_inside_string_literal(source_line, match_col) {
                total_downgrade += 3;
            }

            // Downgrade 3: non-executable file (docs/config) → −2 levels
            if !file.is_executable {
                total_downgrade += 2;
            }

            // Cap total heuristic downgrade to prevent critical → low
            let severity =
                downgrade_severity(base_severity, total_downgrade.min(MAX_HEURISTIC_DOWNGRADE));

            findings.push(Finding {
                category: pattern.category.to_string(),
                severity,
                description: pattern.description.to_string(),
                file: file.rel_path.clone(),
                line: Some(line_num),
                snippet: Some(snippet),
                ai_triage: None,
            });
        }
    }

    findings
}

use crate::model::{Category, Finding, Severity, Surface};
use sha2::{Digest, Sha256};
use std::sync::LazyLock;

pub mod all;
pub mod catalog;
pub mod code;
pub mod decode;
pub mod explain;
pub mod instructions;
pub mod manifest;
pub mod mcp;
pub mod unicode;

pub use all::all_rules;
pub use catalog::*;

#[derive(Debug, Clone, Copy)]
pub struct RuleDef {
    pub id: &'static str,
    pub severity: Severity,
    pub category: Category,
    pub confidence: f32,
    pub title: &'static str,
    pub message: &'static str,
    pub remediation: &'static str,
}

pub struct Ctx<'a> {
    pub path: &'a str,
    pub text: &'a str,
    pub executable: bool,
    pub surface: Surface,
}

impl<'a> Ctx<'a> {
    pub fn push(
        &self,
        out: &mut Vec<Finding>,
        rule: &RuleDef,
        line: Option<usize>,
        evidence: Option<String>,
    ) {
        let fingerprint = fingerprint(rule.id, self.path, line, evidence.as_deref());
        out.push(Finding {
            rule_id: rule.id.to_string(),
            title: rule.title.to_string(),
            severity: rule.severity,
            category: rule.category,
            confidence: rule.confidence,
            path: self.path.to_string(),
            line,
            column: None,
            evidence,
            message: rule.message.to_string(),
            remediation: rule.remediation.to_string(),
            surface: self.surface,
            executable: self.executable,
            fingerprint,
            suppressed: false,
        });
    }
}

pub fn fingerprint(rule_id: &str, path: &str, line: Option<usize>, evidence: Option<&str>) -> String {
    let normalized = evidence
        .map(normalize_evidence)
        .unwrap_or_else(|| line.map(|l| format!("line:{l}")).unwrap_or_default());
    let mut hasher = Sha256::new();
    hasher.update(rule_id.as_bytes());
    hasher.update([0]);
    hasher.update(path.as_bytes());
    hasher.update([0]);
    hasher.update(normalized.as_bytes());
    format!("{:x}", hasher.finalize())[..24].to_string()
}

fn normalize_evidence(evidence: &str) -> String {
    let mut out = String::with_capacity(evidence.len());
    let mut last_space = false;
    for ch in evidence.chars() {
        if ch.is_whitespace() {
            if !last_space {
                out.push(' ');
            }
            last_space = true;
        } else {
            out.push(ch.to_ascii_lowercase());
            last_space = false;
        }
    }
    out.trim().to_string()
}

pub fn line_at(text: &str, index: usize) -> usize {
    text.as_bytes()[..index.min(text.len())]
        .iter()
        .filter(|b| **b == b'\n')
        .count()
        + 1
}

pub fn line_text(text: &str, index: usize) -> &str {
    let start = text[..index.min(text.len())]
        .rfind('\n')
        .map(|i| i + 1)
        .unwrap_or(0);
    let end = text[index.min(text.len())..]
        .find('\n')
        .map(|i| index.min(text.len()) + i)
        .unwrap_or(text.len());
    &text[start..end]
}

pub fn snippet(text: &str, index: usize, max_chars: usize) -> String {
    let line = line_text(text, index).trim();
    truncate_chars(line, max_chars)
}

pub fn truncate_chars(value: &str, max_chars: usize) -> String {
    if value.chars().count() <= max_chars {
        return value.to_string();
    }
    let mut out: String = value.chars().take(max_chars).collect();
    out.push('…');
    out
}

static SECRET_PATTERNS: LazyLock<Vec<regex::Regex>> = LazyLock::new(|| {
    [
        r"sk-[A-Za-z0-9_-]{12,}",
        r"sk-ant-[A-Za-z0-9_-]{12,}",
        r"ghp_[A-Za-z0-9]{20,}",
        r"github_pat_[A-Za-z0-9_]{20,}",
        r"xox[baprs]-[A-Za-z0-9-]{10,}",
        r"AKIA[0-9A-Z]{16}",
        r"AIza[0-9A-Za-z_-]{20,}",
        r"nvapi-[A-Za-z0-9_-]{10,}",
        r#"(?i)(api[_-]?key|token|secret|password|passwd)\s*[:=]\s*['"]?[A-Za-z0-9_\-/+.]{16,}"#,
    ]
    .iter()
    .filter_map(|pattern| regex::Regex::new(pattern).ok())
    .collect()
});

/// Remove credential-looking values before evidence reaches a report.
pub fn redact_evidence(value: &str) -> String {
    let mut out = value.to_string();
    for pattern in SECRET_PATTERNS.iter() {
        out = pattern.replace_all(&out, "[REDACTED]").to_string();
    }
    out
}

pub fn analyze_file(
    path: &str,
    text: &str,
    executable: bool,
    out: &mut Vec<Finding>,
) {
    let surface = surface_for(path);
    let ctx = Ctx {
        path,
        text,
        executable,
        surface,
    };
    if is_instruction_file(path) {
        instructions::analyze(&ctx, out);
    } else {
        instructions::analyze_encoded(&ctx, out);
    }
    if is_code_file(path) {
        code::analyze(&ctx, out);
    }
    if is_config_file(path) {
        manifest::analyze(&ctx, out);
        mcp::analyze(&ctx, out);
    }
    unicode::analyze(&ctx, out);
}

pub fn is_instruction_file(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.ends_with(".md") || lower.ends_with(".mdx") || lower.ends_with(".txt")
}

pub fn is_code_file(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    [
        ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".sh", ".bash", ".zsh", ".fish",
        ".ps1", ".psm1", ".rb", ".go", ".rs", ".php", ".pl", ".lua", ".java", ".kt", ".swift",
        ".c", ".cc", ".cpp", ".h", ".cs",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
}

pub fn is_config_file(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.ends_with(".json")
        || lower.ends_with(".jsonc")
        || lower.ends_with(".yaml")
        || lower.ends_with(".yml")
        || lower.ends_with(".toml")
        || lower.ends_with("skill.md")
        || lower.ends_with(".env")
        || lower.ends_with(".plist")
}

pub fn surface_for(path: &str) -> Surface {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with("skill.md") || is_instruction_file(path) {
        Surface::Instructions
    } else if lower.contains("/test") || lower.contains("spec.") {
        Surface::Tests
    } else if is_config_file(path) {
        Surface::Config
    } else {
        Surface::Code
    }
}

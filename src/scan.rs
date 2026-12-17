use crate::baseline::Baseline;
use crate::config::Config;
use crate::model::{
    Category, Component, Coverage, Finding, Recommendation, Report, RiskAssessment, Severity,
    SkippedFile, SkillReport, TargetInfo, ToolInfo,
};
use crate::rules::{self, Ctx, R502};
use crate::score;
use anyhow::{Context, Result};
use globset::{Glob, GlobSet, GlobSetBuilder};
use std::path::{Path, PathBuf};
use std::time::Instant;
use walkdir::WalkDir;

const SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "__pycache__",
    ".venv",
    "venv",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".cache",
    "dist",
    "build",
    "vendor",
];

fn build_ignores(patterns: &[String]) -> Result<Option<GlobSet>> {
    if patterns.is_empty() {
        return Ok(None);
    }
    let mut builder = GlobSetBuilder::new();
    for pattern in patterns {
        builder.add(Glob::new(pattern).with_context(|| format!("invalid ignore glob: {pattern}"))?);
    }
    Ok(Some(builder.build()?))
}

fn is_skipped_dir(name: &str, include_hidden: bool) -> bool {
    if SKIP_DIRS.contains(&name) {
        return true;
    }
    !include_hidden && name.starts_with('.') && name != ".opencode"
}

fn has_skill_manifest(dir: &Path) -> bool {
    dir.join("SKILL.md").is_file() || dir.join("skill.md").is_file()
}

fn read_text(path: &Path) -> Result<Option<Vec<u8>>> {
    let bytes = std::fs::read(path).with_context(|| format!("failed to read {}", path.display()))?;
    Ok(Some(bytes))
}

fn is_binary(bytes: &[u8]) -> bool {
    let sample = &bytes[..bytes.len().min(8192)];
    sample.contains(&0)
}

fn declares_permission_frontmatter(text: &str) -> bool {
    let trimmed = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut lines = trimmed.lines();
    if lines.next().map(|l| l.trim()) != Some("---") {
        return false;
    }
    for line in lines {
        let trimmed = line.trim();
        if trimmed == "---" {
            break;
        }
        let key = trimmed.split(':').next().unwrap_or("").trim().to_ascii_lowercase();
        if matches!(
            key.as_str(),
            "allowed-tools" | "allowed_tools" | "permissions" | "permission" | "tools"
        ) {
            return true;
        }
    }
    false
}

fn unix_executable(metadata: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        false
    }
}

fn extension_executable(path: &Path) -> bool {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(
        ext.as_str(),
        "py" | "js" | "mjs" | "cjs" | "ts" | "tsx" | "sh" | "bash" | "zsh" | "fish" | "ps1"
            | "bat" | "cmd" | "rb" | "pl" | "php" | "go" | "rs" | "lua"
    )
}

fn now_iso() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

struct ScanAccumulator {
    findings: Vec<Finding>,
    components: Vec<Component>,
    coverage: Coverage,
    totals: u64,
    manifest_text: Option<String>,
    manifest_path: Option<String>,
}

fn scan_single(
    cfg: &Config,
    target_path: &Path,
    display_root: &str,
    is_file_target: bool,
) -> Result<ScanAccumulator> {
    let mut acc = ScanAccumulator {
        findings: Vec::new(),
        components: Vec::new(),
        coverage: Coverage::complete(),
        totals: 0,
        manifest_text: None,
        manifest_path: None,
    };
    let ignores = build_ignores(&cfg.scan.ignore)?;

    let files: Vec<PathBuf> = if is_file_target {
        vec![target_path.to_path_buf()]
    } else {
        let mut walker = WalkDir::new(target_path).follow_links(false).into_iter();
        let mut collected = Vec::new();
        loop {
            let entry = match walker.next() {
                Some(Ok(entry)) => entry,
                Some(Err(_)) => {
                    acc.coverage.is_complete = false;
                    acc.coverage.warnings.push("unreadable directory entry skipped".into());
                    continue;
                }
                None => break,
            };
            let path = entry.path();
            if entry.file_type().is_dir() {
                if entry.depth() > 0 {
                    let name = entry.file_name().to_string_lossy();
                    if is_skipped_dir(&name, cfg.scan.include_hidden) {
                        walker.skip_current_dir();
                    }
                }
                continue;
            }
            if !entry.file_type().is_file() {
                continue;
            }
            collected.push(path.to_path_buf());
        }
        collected.sort();
        collected
    };

    let base_for_rel = if is_file_target {
        target_path.parent().unwrap_or(Path::new("."))
    } else {
        target_path
    };

    for path in files {
        let rel = path
            .strip_prefix(base_for_rel)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        if let Some(ignore_set) = &ignores {
            if ignore_set.is_match(&rel) {
                acc.coverage.files_skipped += 1;
                acc.coverage.skipped.push(SkippedFile {
                    path: rel,
                    reason: "ignored by config".into(),
                });
                continue;
            }
        }
        let metadata = match std::fs::metadata(&path) {
            Ok(metadata) => metadata,
            Err(_) => {
                acc.coverage.files_skipped += 1;
                acc.coverage.is_complete = false;
                acc.coverage.skipped.push(SkippedFile {
                    path: rel,
                    reason: "unreadable metadata".into(),
                });
                continue;
            }
        };
        let size = metadata.len();
        if size as usize > cfg.scan.max_file_bytes {
            acc.coverage.files_skipped += 1;
            acc.coverage.is_complete = false;
            acc.coverage.skipped.push(SkippedFile {
                path: rel,
                reason: format!("exceeds max_file_bytes ({size} bytes)"),
            });
            acc.coverage
                .warnings
                .push(format!("file exceeds max_file_bytes: {}", path.display()));
            continue;
        }
        if acc.coverage.files_scanned >= cfg.scan.max_files {
            acc.coverage.is_complete = false;
            acc.coverage
                .warnings
                .push(format!("max_files limit ({}) reached", cfg.scan.max_files));
            break;
        }
        if acc.totals + size > cfg.scan.max_total_bytes {
            acc.coverage.is_complete = false;
            acc.coverage.warnings.push(format!(
                "max_total_bytes limit ({}) reached",
                cfg.scan.max_total_bytes
            ));
            break;
        }
        let bytes = match read_text(&path) {
            Ok(Some(bytes)) => bytes,
            _ => {
                acc.coverage.files_skipped += 1;
                acc.coverage.is_complete = false;
                acc.coverage.skipped.push(SkippedFile {
                    path: rel,
                    reason: "read error".into(),
                });
                continue;
            }
        };
        if is_binary(&bytes) {
            acc.coverage.files_skipped += 1;
            acc.coverage.skipped.push(SkippedFile {
                path: rel,
                reason: "binary content".into(),
            });
            continue;
        }
        acc.coverage.files_scanned += 1;
        acc.totals += size;
        acc.coverage.bytes_scanned += size;
        let text = String::from_utf8_lossy(&bytes);
        let executable = extension_executable(&path) || unix_executable(&metadata);
        let lines = text.lines().count();
        acc.components.push(Component {
            path: rel.clone(),
            kind: component_kind(&path),
            lines,
            executable,
            size_bytes: size,
        });
        if rel.eq_ignore_ascii_case("SKILL.md") {
            acc.manifest_text = Some(text.to_string());
            acc.manifest_path = Some(rel.clone());
        }
        rules::analyze_file(&rel, &text, executable, &mut acc.findings);
    }

    // A skill that declares no permissions but ships active code is missing a
    // permission declaration.
    if let Some(manifest_path) = &acc.manifest_path {
        let declared = acc
            .manifest_text
            .as_deref()
            .map(declares_permission_frontmatter)
            .unwrap_or(false);
        let uses_capability = acc.findings.iter().any(|f| {
            matches!(
                f.category,
                Category::Execution | Category::DataExfiltration | Category::Persistence
            )
        });
        if !declared && uses_capability {
            let manifest_text = acc.manifest_text.clone().unwrap_or_default();
            let ctx = Ctx {
                path: manifest_path,
                text: &manifest_text,
                executable: false,
                surface: crate::model::Surface::Instructions,
            };
            ctx.push(&mut acc.findings, &R502, Some(1), None);
        }
    }

    let _ = display_root;
    Ok(acc)
}

fn component_kind(path: &Path) -> String {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if name == "skill.md" {
        return "instructions".into();
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "md" | "mdx" | "txt" => "markdown",
        "py" => "python",
        "js" | "mjs" | "cjs" | "jsx" => "javascript",
        "ts" | "tsx" => "typescript",
        "sh" | "bash" | "zsh" => "shell",
        "json" | "jsonc" => "json",
        "yml" | "yaml" => "yaml",
        "toml" => "toml",
        "ps1" => "powershell",
        _ => "text",
    }
    .into()
}

fn finalize(
    cfg: &Config,
    target: TargetInfo,
    mut acc: ScanAccumulator,
    baseline: Option<&Baseline>,
    started: Instant,
) -> Report {
    // Drop disabled rules.
    if !cfg.rules.disable.is_empty() {
        let disabled = &cfg.rules.disable;
        acc.findings.retain(|f| !disabled.iter().any(|d| d.eq_ignore_ascii_case(&f.rule_id)));
    }

    acc.findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });

    acc.findings.dedup_by(|a, b| {
        a.rule_id == b.rule_id
            && a.path == b.path
            && a.line == b.line
            && a.evidence == b.evidence
    });

    let mut active = Vec::new();
    let mut suppressed = Vec::new();
    for mut finding in acc.findings {
        if baseline.map(|b| b.contains(&finding.fingerprint)).unwrap_or(false) {
            finding.suppressed = true;
            suppressed.push(finding);
        } else {
            active.push(finding);
        }
    }

    let mut coverage = acc.coverage;
    coverage.status = if coverage.is_complete {
        "complete".into()
    } else {
        "incomplete".into()
    };
    let risk = score::assess(&active, &coverage);
    let summary = score::summarize(&active);
    let _elapsed = started.elapsed();

    Report {
        tool: ToolInfo::current(),
        target,
        scanned_at: now_iso(),
        execution_successful: true,
        coverage,
        risk,
        summary,
        components: acc.components,
        findings: active,
        suppressed,
        skills: None,
    }
}

pub fn scan_target(
    cfg: &Config,
    target: &crate::input::ResolvedTarget,
    recursive: bool,
    baseline: Option<&Baseline>,
) -> Result<Report> {
    let started = Instant::now();
    let is_file = target.path.is_file();

    if recursive && !is_file {
        let mut children: Vec<PathBuf> = std::fs::read_dir(&target.path)
            .with_context(|| format!("cannot read target {}", target.path.display()))?
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.path())
            .filter(|path| path.is_dir() && has_skill_manifest(path))
            .collect();
        children.sort();
        if !children.is_empty() {
            let mut combined_findings = Vec::new();
            let mut combined_components = Vec::new();
            let mut combined_coverage = Coverage::complete();
            let mut skill_reports = Vec::new();
            let truncated = children.len() > cfg.scan.max_skills;
            if truncated {
                combined_coverage.is_complete = false;
                combined_coverage.warnings.push(format!(
                    "max_skills limit ({}) reached; {} skill(s) not scanned",
                    cfg.scan.max_skills,
                    children.len() - cfg.scan.max_skills
                ));
            }
            for child in children.into_iter().take(cfg.scan.max_skills) {
                let child_name = child
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("skill")
                    .to_string();
                let acc = scan_single(cfg, &child, &child_name, false)?;
                let report = finalize(
                    cfg,
                    TargetInfo {
                        name: child_name.clone(),
                        source: child.display().to_string(),
                        kind: "directory".into(),
                        resolved_commit: None,
                    },
                    acc,
                    baseline,
                    Instant::now(),
                );
                for mut finding in report.findings.clone() {
                    finding.path = format!("{child_name}/{}", finding.path);
                    combined_findings.push(finding);
                }
                for mut component in report.components.clone() {
                    component.path = format!("{child_name}/{}", component.path);
                    combined_components.push(component);
                }
                combined_coverage.files_scanned += report.coverage.files_scanned;
                combined_coverage.files_skipped += report.coverage.files_skipped;
                combined_coverage.bytes_scanned += report.coverage.bytes_scanned;
                combined_coverage.skipped.extend(report.coverage.skipped);
                combined_coverage.warnings.extend(report.coverage.warnings);
                if !report.coverage.is_complete {
                    combined_coverage.is_complete = false;
                }
                skill_reports.push(SkillReport {
                    name: child_name,
                    path: child.display().to_string(),
                    risk: report.risk,
                    summary: report.summary,
                });
            }
            combined_coverage.status = if combined_coverage.is_complete {
                "complete".into()
            } else {
                "incomplete".into()
            };
            combined_findings.sort_by(|a, b| b.severity.cmp(&a.severity));
            let risk = score::assess(&combined_findings, &combined_coverage);
            let summary = score::summarize(&combined_findings);
            return Ok(Report {
                tool: ToolInfo::current(),
                target: target.info.clone(),
                scanned_at: now_iso(),
                execution_successful: true,
                coverage: combined_coverage,
                risk,
                summary,
                components: combined_components,
                findings: combined_findings,
                suppressed: Vec::new(),
                skills: Some(skill_reports),
            });
        }
    }

    let display_source = if let Some(commit) = &target.info.resolved_commit {
        format!("{} @ {}", target.info.source, &commit[..commit.len().min(12)])
    } else {
        target.info.source.clone()
    };
    let _ = display_source;
    let acc = scan_single(cfg, &target.path, &target.info.name, is_file)?;
    Ok(finalize(cfg, target.info.clone(), acc, baseline, started))
}

/// Helper used by the CLI policy to decide whether a scan fails CI/install gates.
pub fn exceeds_threshold(risk: &RiskAssessment, coverage: &Coverage, fail_on: &str) -> bool {
    let mode = fail_on.to_ascii_lowercase();
    if matches!(mode.as_str(), "never" | "none" | "off") {
        return false;
    }
    if !coverage.is_complete {
        return true;
    }
    let threshold = match mode.as_str() {
        "critical" => Severity::Critical,
        "high" => Severity::High,
        "medium" => Severity::Medium,
        "low" => Severity::Low,
        "info" => Severity::Info,
        _ => Severity::High,
    };
    if let Some(max) = risk.max_issue_severity {
        if max >= threshold {
            return true;
        }
    }
    // A high overall score blocks regardless of the individual max threshold.
    risk.score > 50 || risk.recommendation == Recommendation::DoNotInstall
}

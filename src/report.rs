use crate::model::{Finding, Recommendation, Report, Severity};
use serde_json::{json, Value};
use std::fmt::Write as _;
use std::io::IsTerminal;

const RESET: &str = "\x1b[0m";
const BOLD: &str = "\x1b[1m";
const DIM: &str = "\x1b[2m";
const RED: &str = "\x1b[31m";
const YELLOW: &str = "\x1b[33m";
const GREEN: &str = "\x1b[32m";
const CYAN: &str = "\x1b[36m";
const MAGENTA: &str = "\x1b[35m";

fn severity_color(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => RED,
        Severity::High => MAGENTA,
        Severity::Medium => YELLOW,
        Severity::Low => CYAN,
        Severity::Info => DIM,
    }
}

fn rec_color(rec: Recommendation) -> &'static str {
    match rec {
        Recommendation::Safe => GREEN,
        Recommendation::Caution => YELLOW,
        Recommendation::DoNotInstall => RED,
    }
}

pub fn render_terminal(report: &Report, color: bool) -> String {
    let use_color =
        color && std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
    let c = |code: &str, text: &str| -> String {
        if use_color {
            format!("{code}{text}{RESET}")
        } else {
            text.to_string()
        }
    };
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} {} — {}",
        c(BOLD, "SkillScanDetector"),
        report.tool.version,
        c(BOLD, "Security Report")
    );
    let _ = writeln!(out, "{:<10}: {}", "Target", report.target.name);
    let _ = writeln!(
        out,
        "{:<10}: {}{}",
        "Source",
        report.target.source,
        report
            .target
            .resolved_commit
            .as_ref()
            .map(|v| format!(" @ {}", &v[..v.len().min(12)]))
            .unwrap_or_default()
    );
    let _ = writeln!(out, "{:<10}: {}", "Scanned", report.scanned_at);
    let _ = writeln!(out);

    let _ = writeln!(out, "{}", c(BOLD, "Risk Assessment"));
    let _ = writeln!(out, "  {:<17}: {}/100", "Score", report.risk.score);
    let _ = writeln!(
        out,
        "  {:<17}: {}",
        "Severity",
        c(
            severity_color(report.risk.severity),
            &report.risk.severity.to_string()
        )
    );
    let _ = writeln!(
        out,
        "  {:<17}: {}",
        "Recommendation",
        c(
            rec_color(report.risk.recommendation),
            &report.risk.recommendation.to_string()
        )
    );
    let max_issue = report
        .risk
        .max_issue_severity
        .map(|s| s.to_string())
        .unwrap_or_else(|| "NONE".into());
    let _ = writeln!(
        out,
        "  {:<17}: {}",
        "Max issue severity", max_issue
    );
    let _ = writeln!(
        out,
        "  {:<17}: critical = {} · high = {} · medium = {}",
        "Summary",
        report.summary.critical,
        report.summary.high,
        report.summary.medium
    );
    let _ = writeln!(
        out,
        "  {:<17}  low = {} · info = {}",
        "",
        report.summary.low,
        report.summary.info
    );
    let _ = writeln!(
        out,
        "  {:<17}: {} ({} files scanned)",
        "Coverage",
        report.coverage.status,
        report.coverage.files_scanned
    );
    if !report.coverage.is_complete {
        for warning in &report.coverage.warnings {
            let _ = writeln!(out, "  {}: {}", c(YELLOW, "Warning"), warning);
        }
    }
    let _ = writeln!(out);

    if report.findings.is_empty() {
        let _ = writeln!(out, "{}", c(GREEN, "No active findings."));
    } else {
        let _ = writeln!(
            out,
            "{} ({})",
            c(BOLD, "Issues"),
            report.findings.len()
        );
        for finding in &report.findings {
            render_terminal_finding(&mut out, finding, &c);
        }
    }

    if !report.suppressed.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "{} ({})",
            c(DIM, "Suppressed by baseline"),
            report.suppressed.len()
        );
        for finding in &report.suppressed {
            let _ = writeln!(
                out,
                "  {} {} {} {}",
                c(DIM, &finding.severity.to_string()),
                &finding.rule_id,
                finding.title,
                finding
                    .line
                    .map(|l| format!("({}:{})", finding.path, l))
                    .unwrap_or_else(|| format!("({})", finding.path))
            );
        }
    }

    if let Some(skills) = &report.skills {
        let _ = writeln!(out);
        let _ = writeln!(out, "{} ({})", c(BOLD, "Skills"), skills.len());
        for skill in skills {
            let _ = writeln!(
                out,
                "  {} — {}/100 {} {}",
                skill.name,
                skill.risk.score,
                skill.risk.severity,
                skill.risk.recommendation
            );
        }
    }
    out
}

fn render_terminal_finding(
    out: &mut String,
    finding: &Finding,
    c: &dyn Fn(&str, &str) -> String,
) {
    let _ = writeln!(
        out,
        "\n  {}: {} ({})",
        c(severity_color(finding.severity), &finding.severity.to_string()),
        c(BOLD, &finding.title),
        finding.rule_id
    );
    let location = finding
        .line
        .map(|line| format!("{}:{}", finding.path, line))
        .unwrap_or_else(|| finding.path.clone());
    let _ = writeln!(
        out,
        "    {}: {}{}",
        "Location",
        location,
        if finding.executable {
            " (executable)"
        } else {
            ""
        }
    );
    if let Some(evidence) = &finding.evidence {
        let _ = writeln!(out, "    {}: {}", "Evidence", evidence);
    }
    let _ = writeln!(
        out,
        "    {}: {:.0}%",
        "Confidence",
        finding.confidence * 100.0
    );
    let _ = writeln!(out, "    {}: {}", "Explanation", finding.message);
    let _ = writeln!(out, "    {}: {}", "Remediation", finding.remediation);
}

pub fn render_json(report: &Report) -> String {
    serde_json::to_string_pretty(report).unwrap_or_else(|_| "{}".into())
}

pub fn render_markdown(report: &Report) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# SkillScanDetector Report: {} — {}",
        report.target.name, report.tool.version
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "**Source:** `{}`  ", report.target.source);
    let _ = writeln!(out, "**Scanned:** {}  ", report.scanned_at);
    let _ = writeln!(
        out,
        "**Risk score:** {}/100 (`{}`)  ",
        report.risk.score, report.risk.severity
    );
    let _ = writeln!(
        out,
        "**Recommendation:** `{}`  ",
        report.risk.recommendation
    );
    let _ = writeln!(
        out,
        "**Coverage:** {} ({} files)  ",
        report.coverage.status, report.coverage.files_scanned
    );
    let _ = writeln!(out);

    let _ = writeln!(out, "## Summary");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "| Critical | High | Medium | Low | Info | Total | Max issue |"
    );
    let _ = writeln!(out, "|---:|---:|---:|---:|---:|---:|---|");
    let _ = writeln!(
        out,
        "| {} | {} | {} | {} | {} | {} | {} |",
        report.summary.critical,
        report.summary.high,
        report.summary.medium,
        report.summary.low,
        report.summary.info,
        report.summary.total,
        report
            .risk
            .max_issue_severity
            .map(|s| s.to_string())
            .unwrap_or_else(|| "NONE".into())
    );
    let _ = writeln!(out);

    if !report.findings.is_empty() {
        let _ = writeln!(out, "## Issues");
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "| Rule | Severity | Location | Finding | Remediation |"
        );
        let _ = writeln!(out, "|---|---|---|---|---|");
        for finding in &report.findings {
            let location = finding
                .line
                .map(|l| format!("`{}:{}`", finding.path, l))
                .unwrap_or_else(|| format!("`{}`", finding.path));
            let _ = writeln!(
                out,
                "| `{}` | {} | {} | {} | {} |",
                finding.rule_id,
                finding.severity,
                location,
                escape_md(&finding.title),
                escape_md(&finding.remediation)
            );
        }
        let _ = writeln!(out);
        for finding in &report.findings {
            let _ = writeln!(
                out,
                "### {} — {} ({}, {:.0}%)",
                finding.rule_id,
                finding.title,
                finding.severity,
                finding.confidence * 100.0
            );
            let location = finding
                .line
                .map(|l| format!("{}:{}", finding.path, l))
                .unwrap_or_else(|| finding.path.clone());
            let _ = writeln!(out, "- **Location:** `{}`", location);
            if let Some(evidence) = &finding.evidence {
                let _ = writeln!(
                    out,
                    "- **Evidence:** `{}`",
                    evidence.replace('`', "'")
                );
            }
            let _ = writeln!(out, "- **Explanation:** {}", finding.message);
            let _ = writeln!(out, "- **Remediation:** {}", finding.remediation);
            let _ = writeln!(out);
        }
    }

    if !report.suppressed.is_empty() {
        let _ = writeln!(out, "## Suppressed findings");
        let _ = writeln!(out);
        for finding in &report.suppressed {
            let _ = writeln!(
                out,
                "- `{}` {} — {}",
                finding.rule_id, finding.title, finding.path
            );
        }
        let _ = writeln!(out);
    }

    if !report.coverage.warnings.is_empty() {
        let _ = writeln!(out, "## Coverage warnings");
        let _ = writeln!(out);
        for warning in &report.coverage.warnings {
            let _ = writeln!(out, "- {warning}");
        }
    }
    out
}

fn escape_md(value: &str) -> String {
    value.replace('|', "\\|").replace('\n', " ")
}

pub fn render_sarif(report: &Report) -> String {
    let mut rule_ids: Vec<&str> = report
        .findings
        .iter()
        .map(|f| f.rule_id.as_str())
        .collect();
    rule_ids.sort_unstable();
    rule_ids.dedup();

    let rules: Vec<Value> = rule_ids
        .iter()
        .filter_map(|id| report.findings.iter().find(|f| f.rule_id == *id))
        .map(|f| {
            json!({
                "id": f.rule_id,
                "name": f.title,
                "shortDescription": { "text": f.message },
                "help": { "text": f.remediation },
                "properties": {
                    "severity": f.severity.to_string(),
                    "category": f.category.to_string(),
                    "confidence": f.confidence,
                    "tags": [f.category.to_string()]
                }
            })
        })
        .collect();

    let results: Vec<Value> = report
        .findings
        .iter()
        .map(|f| {
            let level = match f.severity {
                Severity::Critical | Severity::High => "error",
                Severity::Medium => "warning",
                Severity::Low | Severity::Info => "note",
            };
            let mut region = json!({ "startLine": f.line.unwrap_or(1) });
            if let Some(column) = f.column {
                region["startColumn"] = json!(column);
            }
            let mut properties = json!({
                "severity": f.severity.to_string(),
                "category": f.category.to_string(),
                "surface": f.surface,
                "confidence": f.confidence,
                "executable": f.executable
            });
            if let Some(evidence) = &f.evidence {
                properties["evidence"] = json!(evidence);
            }
            json!({
                "ruleId": f.rule_id,
                "level": level,
                "message": { "text": format!("{}: {}", f.title, f.message) },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": f.path },
                        "region": region
                    }
                }],
                "partialFingerprints": { "skillScanDetector/v1": f.fingerprint },
                "properties": properties
            })
        })
        .collect();

    let doc = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": report.tool.name,
                    "version": report.tool.version,
                    "informationUri": "https://github.com/rubigo/skillscandetector",
                    "rules": rules
                }
            },
            "automationDetails": {
                "id": format!("skillscandetector/{}/{}", report.target.name, report.risk.severity)
            },
            "results": results,
            "invocations": [{
                "executionSuccessful": report.execution_successful,
                "properties": {
                    "coverage": report.coverage.status,
                    "isComplete": report.coverage.is_complete,
                    "score": report.risk.score,
                    "recommendation": report.risk.recommendation.to_string()
                }
            }]
        }]
    });
    serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".into())
}

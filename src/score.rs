use crate::model::{Coverage, Finding, Recommendation, RiskAssessment, Severity, Summary};

pub fn assess(findings: &[Finding], coverage: &Coverage) -> RiskAssessment {
    let mut per_rule: std::collections::BTreeMap<&str, Vec<&Finding>> = std::collections::BTreeMap::new();
    for finding in findings {
        per_rule.entry(finding.rule_id.as_str()).or_default().push(finding);
    }

    let mut total = 0.0f32;
    for (_, mut group) in per_rule {
        group.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| b.confidence.partial_cmp(&a.confidence).unwrap_or(std::cmp::Ordering::Equal))
        });
        for (index, finding) in group.iter().enumerate() {
            let weight = match index {
                0 => 1.0,
                1 => 0.5,
                2 => 0.25,
                _ => 0.0,
            };
            if weight == 0.0 {
                continue;
            }
            let mut points = finding.severity.points() * finding.confidence.clamp(0.0, 1.0) * weight;
            if finding.executable {
                points *= 1.3;
            }
            total += points;
        }
    }
    let score = total.floor().clamp(0.0, 100.0) as u8;
    let severity = match score {
        0..=20 => Severity::Low,
        21..=50 => Severity::Medium,
        51..=80 => Severity::High,
        _ => Severity::Critical,
    };

    let max_issue_severity = findings.iter().map(|f| f.severity).max();
    let has_critical = findings.iter().any(|f| f.severity == Severity::Critical);
    let mut recommendation = if has_critical || score > 50 {
        Recommendation::DoNotInstall
    } else if score >= 21 {
        Recommendation::Caution
    } else {
        Recommendation::Safe
    };
    if !coverage.is_complete && recommendation == Recommendation::Safe {
        recommendation = Recommendation::Caution;
    }

    RiskAssessment {
        score,
        severity,
        recommendation,
        max_issue_severity,
    }
}

pub fn summarize(findings: &[Finding]) -> Summary {
    Summary::from_findings(findings)
}

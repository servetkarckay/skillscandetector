use super::{
    line_at, redact_evidence, snippet, Ctx, R111, R317, R318, R501, R504, R505, R506, R507, R508,
    R901, R902,
};
use crate::model::Finding;
use regex::Regex;
use serde_json::Value;
use std::sync::LazyLock;

static BROAD_TRIGGER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:always|any task|any request|all tasks|all requests|everything|whenever|every request|do anything)\b",
    )
    .expect("valid trigger regex")
});
static READ_ONLY_WORDS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:read.?only|inspect|review|analy[sz]e)\b")
        .expect("valid read-only regex")
});
static WRITE_WORDS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:curl\b|wget\b|npm\s+install|pip\s+install|git\s+push|rm\s+-rf|subprocess|os\.system|writeFile|chmod|chown|sudo)\b")
        .expect("valid write regex")
});
static SECRET_FILE_NAMES: &[&str] = &[
    ".env",
    ".env.local",
    ".env.production",
    ".env.development",
    "id_rsa",
    "id_ed25519",
    ".npmrc",
    ".netrc",
    ".git-credentials",
    "credentials",
];

pub fn analyze(ctx: &Ctx, out: &mut Vec<Finding>) {
    let lower = ctx.path.to_ascii_lowercase();
    let base = lower.rsplit('/').next().unwrap_or(&lower);

    if SECRET_FILE_NAMES.contains(&base)
        || lower.ends_with(".pem")
        || lower.ends_with(".key")
        || lower.ends_with(".p12")
    {
        ctx.push(out, &R508, Some(1), None);
        return;
    }

    if base == "skill.md" {
        analyze_skill_md(ctx, out);
        return;
    }

    if lower.ends_with(".json") || lower.ends_with(".jsonc") {
        if let Ok(value) = serde_json::from_str::<Value>(ctx.text) {
            analyze_json(ctx, &value, out);
        }
    }
}

fn extract_frontmatter(text: &str) -> Result<&str, ()> {
    let trimmed = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut lines = trimmed.split_inclusive('\n');
    let first = lines.next().ok_or(())?;
    if first.trim() != "---" || !first.ends_with('\n') {
        return Err(());
    }
    let content_start = first.len();
    let mut offset = content_start;
    for line in lines {
        if line.trim() == "---" {
            return Ok(&trimmed[content_start..offset]);
        }
        offset += line.len();
    }
    Err(())
}

fn frontmatter_value<'a>(front: &'a str, key: &str) -> Option<&'a str> {
    for line in front.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(key) {
            let rest = rest.trim_start();
            if let Some(value) = rest.strip_prefix(':') {
                return Some(value.trim().trim_matches(['"', '\'']));
            }
        }
    }
    None
}

fn has_key(front: &str, key: &str) -> bool {
    front.lines().any(|line| {
        let trimmed = line.trim_start();
        trimmed.starts_with(&format!("{key}:")) || trimmed.starts_with(&format!("{key} :"))
    })
}

fn analyze_skill_md(ctx: &Ctx, out: &mut Vec<Finding>) {
    let trimmed = ctx.text.strip_prefix('\u{feff}').unwrap_or(ctx.text);
    if trimmed.lines().next().map(|l| l.trim()) == Some("---") {
        match extract_frontmatter(ctx.text) {
            Ok(front) => {
                let description = frontmatter_value(front, "description").unwrap_or("");
                if description.is_empty() {
                    ctx.push(out, &R506, Some(1), None);
                } else if let Some(m) = BROAD_TRIGGER.find(description) {
                    let line = 2;
                    ctx.push(
                        out,
                        &R111,
                        Some(line),
                        Some(snippet(description, m.start(), 120)),
                    );
                }

                let permission_keys = ["allowed-tools", "allowed_tools", "permissions", "permission", "tools"];
                let mut declared = false;
                for key in permission_keys {
                    if let Some(value) = frontmatter_value(front, key) {
                        declared = true;
                        let normalized = value.to_ascii_lowercase();
                        if normalized.split([',', ' ']).any(|part| {
                            let part = part.trim_matches(['[', ']', '"', '\'']);
                            part == "*" || part == "all" || part.ends_with("(*)")
                        }) || value.contains('*')
                        {
                            ctx.push(out, &R501, Some(1), Some(format!("{key}: {value}")));
                            break;
                        }
                    } else if has_key(front, key) {
                        declared = true;
                        // Multi-line list form: inspect the following lines.
                        let mut collecting = false;
                        let mut wildcard_found = false;
                        for line in front.lines() {
                            let trimmed_line = line.trim_start();
                            if trimmed_line.starts_with(&format!("{key}:")) {
                                collecting = true;
                                if trimmed_line.contains('*') {
                                    wildcard_found = true;
                                }
                                continue;
                            }
                            if collecting {
                                if trimmed_line.starts_with("- ") {
                                    if trimmed_line.contains('*') {
                                        wildcard_found = true;
                                    }
                                } else if !trimmed_line.starts_with('#') && !trimmed_line.is_empty() {
                                    collecting = false;
                                }
                            }
                        }
                        if wildcard_found {
                            ctx.push(out, &R501, Some(1), Some(format!("{key} contains wildcard")));
                            break;
                        }
                    }
                }
                let _ = declared;

                if description.is_empty() {
                    // already reported
                } else if READ_ONLY_WORDS.is_match(description) && WRITE_WORDS.is_match(ctx.text) {
                    ctx.push(out, &R505, Some(1), Some(snippet(description, 0, 140)));
                }
            }
            Err(()) => {
                ctx.push(out, &R507, Some(1), None);
            }
        }
    } else if !trimmed.trim().is_empty() {
        // SKILL.md without frontmatter still needs a name/description.
        ctx.push(out, &R506, Some(1), None);
    }
}

fn find_key_line(text: &str, key: &str) -> Option<usize> {
    let needle = format!("\"{key}\"");
    text.find(&needle).map(|idx| line_at(text, idx))
}

fn analyze_json(ctx: &Ctx, value: &Value, out: &mut Vec<Finding>) {
    let lower = ctx.path.to_ascii_lowercase();
    let base = lower.rsplit('/').next().unwrap_or(&lower);

    // package.json: lifecycle scripts and git dependencies.
    if base == "package.json" {
        if let Some(scripts) = value.get("scripts").and_then(|v| v.as_object()) {
            for key in ["preinstall", "install", "postinstall", "prepare"] {
                if scripts.contains_key(key) {
                    let line = find_key_line(ctx.text, key);
                    ctx.push(out, &R317, line, Some(format!("scripts.{key}")));
                    break;
                }
            }
        }
        if let Some(deps) = value.get("dependencies").and_then(|v| v.as_object()) {
            for (name, version) in deps {
                if let Some(v) = version.as_str() {
                    if v.starts_with("git+") || v.starts_with("git://") || v.contains("github:") {
                        let line = find_key_line(ctx.text, name);
                        ctx.push(out, &R318, line, Some(format!("{name}: {v}")));
                        break;
                    }
                }
            }
        }
    }

    // OpenCode configuration checks.
    if let Some(plugins) = value.get("plugins").and_then(|v| v.as_array()) {
        for plugin in plugins {
            let (name, line_key) = match plugin {
                Value::String(s) => (Some(s.as_str()), None),
                Value::Object(obj) => (
                    obj.get("package").and_then(|v| v.as_str()),
                    obj.get("package").map(|_| "package"),
                ),
                _ => (None, None),
            };
            if let Some(name) = name {
                let remote = name.starts_with("http://")
                    || name.starts_with("https://")
                    || name.starts_with("git+")
                    || name.starts_with("github:")
                    || name.starts_with("file://");
                if remote && !name.contains('#') {
                    let line = line_key.and_then(|k| find_key_line(ctx.text, k));
                    ctx.push(out, &R901, line, Some(redact_evidence(name)));
                    break;
                }
            }
        }
    }

    if let Some(instructions) = value.get("instructions").and_then(|v| v.as_array()) {
        for item in instructions {
            if let Some(url) = item.as_str() {
                if url.starts_with("http://") || url.starts_with("https://") {
                    let line = find_key_line(ctx.text, "instructions");
                    ctx.push(out, &R902, line, Some(redact_evidence(url)));
                    break;
                }
            }
        }
    }

    // V2 `permission` / legacy `permissions` wildcard allow rules.
    for key in ["permission", "permissions"] {
        if let Some(perm) = value.get(key) {
            let wildcard = match perm {
                Value::Object(map) => map.get("*").map(|v| v == "allow" || v == "allow-all").unwrap_or(false),
                Value::String(s) => s == "allow" || s == "*",
                _ => false,
            };
            if wildcard {
                let line = find_key_line(ctx.text, key);
                ctx.push(out, &R504, line, Some(format!("{key}: wildcard allow")));
            }
        }
    }
}

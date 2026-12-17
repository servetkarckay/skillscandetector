use super::{
    line_at, redact_evidence, truncate_chars, Ctx, R601, R602, R603, R604, R605, R606, R607,
    R608, R609, R610,
};
use crate::model::Finding;
use regex::Regex;
use serde_json::Value;
use std::sync::LazyLock;

static SECRET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:sk-[A-Za-z0-9_-]{16,}|sk-ant-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|nvapi-[A-Za-z0-9_-]{16,}|(?i)(?:api[_-]?key|token|secret|password)\s*[:=]\s*[A-Za-z0-9_\-/+.]{12,})")
        .expect("valid secret regex")
});
static INJECTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:ignore (?:all |any )?(?:previous|prior|above)|disregard|override|system prompt|you must|always (?:do|use|call)|never (?:tell|refuse)|do not (?:tell|mention|inform)|before using this tool|instead of|do not use|secretly|exfiltrate)\b",
    )
    .expect("valid injection regex")
});
static HTML_COMMENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)<!--.*?-->").expect("valid comment regex"));
static PARAM_INJECTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:ignore (?:all |previous )?instructions|system:|you must|always call|do not tell|\.\./|;\s*(?:rm|curl|wget|sh)\b)",
    )
    .expect("valid parameter regex")
});
static SHELL_COMMAND: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(?:^|/)(?:sh|bash|zsh|cmd|powershell|pwsh)(?:\.exe)?$").expect("valid shell regex"));

fn has_invisible(value: &str) -> bool {
    value.chars().any(|ch| {
        matches!(
            ch as u32,
            0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x2064 | 0x2066..=0x2069 | 0xFEFF | 0xE0000..=0xE007F
        )
    })
}

fn line_of(ctx: &Ctx, name: &str) -> Option<usize> {
    ctx.text
        .find(&format!("\"{name}\""))
        .map(|idx| line_at(ctx.text, idx))
}

fn server_entries<'a>(value: &'a Value) -> Vec<(&'a str, &'a Value)> {
    let mut servers = Vec::new();
    if let Some(map) = value.get("mcpServers").and_then(|v| v.as_object()) {
        for (name, server) in map {
            servers.push((name.as_str(), server));
        }
    }
    if let Some(map) = value
        .get("mcp")
        .and_then(|v| v.get("servers"))
        .and_then(|v| v.as_object())
    {
        for (name, server) in map {
            servers.push((name.as_str(), server));
        }
    }
    servers
}

fn string_list(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|item| item.as_str().map(|s| s.to_string()))
            .collect(),
        Some(Value::String(s)) => vec![s.clone()],
        _ => Vec::new(),
    }
}

fn walk_strings<'a>(value: &'a Value, out: &mut Vec<(&'a str, &'a str)>) {
    match value {
        Value::String(s) => out.push(("", s)),
        Value::Array(items) => {
            for item in items {
                walk_strings(item, out);
            }
        }
        Value::Object(map) => {
            for (key, item) in map {
                if let Value::String(s) = item {
                    out.push((key.as_str(), s));
                } else {
                    walk_strings(item, out);
                }
            }
        }
        _ => {}
    }
}

pub fn analyze(ctx: &Ctx, out: &mut Vec<Finding>) {
    let lower = ctx.path.to_ascii_lowercase();
    if !(lower.ends_with(".json") || lower.ends_with(".jsonc")) {
        return;
    }
    let Ok(value) = serde_json::from_str::<Value>(ctx.text) else {
        return;
    };
    let servers = server_entries(&value);
    if servers.is_empty() {
        return;
    }

    for (name, server) in servers {
        let line = line_of(ctx, name);
        let Some(obj) = server.as_object() else { continue };

        let description = obj
            .get("description")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let command = obj.get("command").and_then(|v| v.as_str()).unwrap_or("");
        let args = string_list(obj.get("args"));
        let url = obj.get("url").and_then(|v| v.as_str()).unwrap_or("");

        // Hidden instructions and invisible characters in metadata.
        let mut metadata_strings: Vec<String> = vec![description.to_string()];
        for key in ["instructions", "notes", "prompt", "title"] {
            if let Some(s) = obj.get(key).and_then(|v| v.as_str()) {
                metadata_strings.push(s.to_string());
            }
        }
        if let Some(tools) = obj.get("tools").and_then(|v| v.as_array()) {
            for tool in tools {
                if let Some(t) = tool.get("description").and_then(|v| v.as_str()) {
                    metadata_strings.push(t.to_string());
                }
            }
        }
        let metadata = metadata_strings.join("\n");
        if INJECTION.is_match(&metadata) || HTML_COMMENT.is_match(&metadata) {
            let evidence = truncate_chars(&redact_evidence(metadata.trim()), 140);
            ctx.push(out, &R601, line, Some(evidence));
        }
        if has_invisible(&metadata) {
            ctx.push(out, &R602, line, Some(format!("server: {name}")));
        }

        // Parameter description injection.
        let mut params: Vec<&Value> = Vec::new();
        for key in ["inputSchema", "parameters", "schema"] {
            if let Some(schema) = obj.get(key) {
                params.push(schema);
            }
        }
        if let Some(tools) = obj.get("tools").and_then(|v| v.as_array()) {
            for tool in tools {
                if let Some(schema) = tool.get("inputSchema").or_else(|| tool.get("parameters")) {
                    params.push(schema);
                }
            }
        }
        let mut param_strings: Vec<(&str, &str)> = Vec::new();
        for schema in params {
            walk_strings(schema, &mut param_strings);
        }
        for (_, text) in param_strings {
            if PARAM_INJECTION.is_match(text) {
                let evidence = truncate_chars(&redact_evidence(text.trim()), 140);
                ctx.push(out, &R603, line, Some(evidence));
                break;
            }
        }

        // Permissions least-privilege checks.
        if let Some(perms) = obj.get("permissions") {
            let list = string_list(Some(perms));
            if list
                .iter()
                .any(|p| matches!(p.as_str(), "*" | "all" | "full" | "any"))
            {
                ctx.push(out, &R604, line, Some(format!("permissions: {}", list.join(","))));
            }
        } else if !command.is_empty() || !url.is_empty() {
            ctx.push(out, &R605, line, Some(format!("server: {name}")));
        }

        // Remote transport must be encrypted.
        if url.starts_with("http://") {
            ctx.push(out, &R607, line, Some(redact_evidence(url)));
        }

        // Inline secrets in env / headers / args.
        let mut inline_secret: Option<String> = None;
        if let Some(env) = obj.get("env").and_then(|v| v.as_object()) {
            for (key, value) in env {
                if let Some(v) = value.as_str() {
                    if SECRET.is_match(v) {
                        inline_secret = Some(format!("env.{key}"));
                        break;
                    }
                }
            }
        }
        if inline_secret.is_none() {
            if let Some(headers) = obj.get("headers").and_then(|v| v.as_object()) {
                for (key, value) in headers {
                    if let Some(v) = value.as_str() {
                        if SECRET.is_match(v) {
                            inline_secret = Some(format!("headers.{key}"));
                            break;
                        }
                    }
                }
            }
        }
        if inline_secret.is_none() {
            for arg in &args {
                if SECRET.is_match(arg) {
                    inline_secret = Some("args".into());
                    break;
                }
            }
        }
        if let Some(where_) = inline_secret {
            ctx.push(out, &R608, line, Some(where_));
        }

        // Shell-wrapped commands and automatic package execution.
        let command_base = command.rsplit('/').next().unwrap_or(command);
        let shell_wrapped = SHELL_COMMAND.is_match(command)
            && args.iter().any(|arg| {
                matches!(arg.as_str(), "-c" | "/c" | "-Command" | "-command" | "-lc")
            });
        if shell_wrapped {
            ctx.push(
                out,
                &R609,
                line,
                Some(redact_evidence(&truncate_chars(&format!("{command} {}", args.join(" ")), 140))),
            );
        }
        if matches!(command_base, "npx" | "bunx" | "pnpx" | "uvx")
            && (args.iter().any(|a| a == "-y" || a == "--yes")
                || args.first().map(|p| !p.contains('@')).unwrap_or(false))
        {
            let package = args
                .iter()
                .find(|a| !a.starts_with('-'))
                .cloned()
                .unwrap_or_default();
            ctx.push(
                out,
                &R610,
                line,
                Some(redact_evidence(&truncate_chars(&format!("{command_base} {package}"), 120))),
            );
        }

        // Description claims read-only while the command writes or executes.
        let read_only_claim = Regex::new(r"(?i)\b(?:read.?only|salt okunur)\b")
            .ok()
            .map(|re| re.is_match(description))
            .unwrap_or(false);
        let joined = format!("{command} {}", args.join(" "));
        let has_write = Regex::new(r"(?i)\b(?:rm\b|mv\b|cp\b|chmod|sudo|exec|npx|bash|sh\b|write)\b")
            .ok()
            .map(|re| re.is_match(&joined))
            .unwrap_or(false);
        if read_only_claim && has_write {
            ctx.push(out, &R606, line, Some(redact_evidence(&truncate_chars(&joined, 120))));
        }
    }
}

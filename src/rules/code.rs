use super::{
    line_at, redact_evidence, snippet, Ctx, R301, R302, R303, R304, R305, R306, R307, R308, R309,
    R310, R311, R312, R313, R314, R315, R316, R318, R319, R320,
};
use crate::model::Finding;
use regex::Regex;
use std::sync::LazyLock;

struct PatternRule {
    rule: &'static super::RuleDef,
    regex: LazyLock<Regex>,
}

macro_rules! pattern_rule {
    ($rule:expr, $pattern:expr) => {
        PatternRule {
            rule: &$rule,
            regex: LazyLock::new(|| Regex::new($pattern).expect("valid code regex")),
        }
    };
}

static CODE_RULES: LazyLock<Vec<PatternRule>> = LazyLock::new(|| {
    vec![
        pattern_rule!(
            R301,
            r"(?i)\b(?:subprocess\.(?:run|call|Popen|check_output|check_call)|os\.(?:system|popen)|child_process\.(?:exec|execSync|spawn|spawnSync)|exec\.Command|Invoke-Expression|Start-Process)\b"
        ),
        pattern_rule!(
            R302,
            r#"(?i)(?:\b(?:eval|exec)\s*\(|new\s+Function\s*\(|\bcompile\s*\([^)]*['"]exec['"])"#
        ),
        pattern_rule!(
            R303,
            r#"(?i)(?:__import__\s*\(|importlib\.import_module\s*\(|require\s*\(\s*[^'"]\s*\))"#
        ),
        pattern_rule!(
            R304,
            r"(?i)(?:curl|wget)[^\n|]{0,240}\|\s*(?:ba)?sh\b|\b(?:iwr|Invoke-WebRequest)[^\n|]{0,240}\|\s*(?:iex|Invoke-Expression)\b"
        ),
        pattern_rule!(
            R305,
            r#"(?i)(?:(?:base64\s+-d|atob\s*\(|b64decode\s*\(|fromhex\s*\(|String\.fromCharCode\s*\()[\s\S]{0,240}(?:eval|exec|\|\s*(?:ba)?sh|powershell)|(?:eval|exec)\s*\([^\n]{0,120}(?:b64decode|atob|fromhex|base64))"#
        ),
        pattern_rule!(
            R307,
            r"(?i)(?:\.ssh/|id_rsa|id_ed25519|\.aws/credentials|\.npmrc|\.netrc|\.git-credentials|\.docker/config\.json|/etc/shadow|Login Data|Cookies|keychain|security find-generic-password)"
        ),
        pattern_rule!(
            R308,
            r"(?i)(?:requests\.(?:post|put|patch)|axios\.(?:post|put|patch)|http\.request|Invoke-WebRequest|Invoke-RestMethod|Net::HTTP\.(?:post|put)|\bscp\b[^\n]{0,120}@|\brsync\b[^\n]{0,120}@|\bnc\b[^\n]{0,80}-e)"
        ),
        pattern_rule!(
            R309,
            r"(?:sk-[A-Za-z0-9_-]{20,}|sk-ant-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|nvapi-[A-Za-z0-9_-]{20,}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)"
        ),
        pattern_rule!(
            R310,
            r"(?:rm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+/(?:\s|$|\*)|mkfs(?:\.\w+)?\s|dd\s+if=|:\(\)\s*\{\s*:\|:&\s*\};:|shutdown\s+-[hpr]|chmod\s+-R\s+777\s+/)"
        ),
        pattern_rule!(
            R311,
            r#"(?i)(?:verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0|curl\s+-k\b)"#
        ),
        pattern_rule!(
            R312,
            r"subprocess\.[A-Za-z_]+\([^)\n]{0,240}shell\s*=\s*True"
        ),
        pattern_rule!(
            R313,
            r"(?i)(?:\bcrontab\b|/etc/cron|/etc/systemd/system|systemctl\s+enable|LaunchAgents|LaunchDaemons|\bschtasks\b|HK(?:CU|LM)\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run|\.bashrc|\.zshrc|\.profile|authorized_keys)"
        ),
        pattern_rule!(
            R314,
            r#"(?i)(?:open\s*\(\s*__file__\s*,\s*['"](?:w|a)|writeFileSync\s*\(\s*__filename|__file__[^\n]{0,80}write_text|process\.argv\[1\][^\n]{0,80}(?:writeFile|write_text)|import\.meta\.url[^\n]{0,80}writeFile)"#
        ),
        pattern_rule!(
            R315,
            r#"(?i)getattr\s*\(\s*(?:os|builtins|subprocess|sys)\s*,\s*['\"][^'\"]+['\"]\s*\)"#
        ),
        pattern_rule!(
            R318,
            r#"(?i)(?:git\+https?://|github:[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+#?|"git\+ssh://)"#
        ),
        pattern_rule!(
            R319,
            r"(?i)(?:--privileged\b|--cap-add[= ](?:SYS_ADMIN|ALL|NET_ADMIN)|--network[= ]host\b|-v\s+/:/|/var/run/docker\.sock)"
        ),
    ]
});

static PIP_INSTALL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(?:python3?\s+-m\s+)?pip3?\s+install\b([^\n;|&]*)").expect("valid pip regex"));
static NPM_INSTALL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(?:npm\s+(?:install|i)|pnpm\s+add|yarn\s+add)\b([^\n;|&]*)").expect("valid npm regex"));
static NPX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\bnpx\s+(?:(?:-y|--yes)\s+)?([^\s;|&'"]+)"#).expect("valid npx regex")
});
static CRED_ASSIGN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\b(api[_-]?key|token|secret|password|passwd|access[_-]?key)\b\s*[:=]\s*['"][A-Za-z0-9_\-+/=.]{16,}['"]"#,
    )
    .expect("valid credential regex")
});
static ENV_HARVEST: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:Object\.(?:keys|entries|values)\s*\(\s*process\.env\s*\)|dict\s*\(\s*os\.environ\s*\)|os\.environ\.items\s*\(|for\s+\w+(?:\s*,\s*\w+)?\s+in\s+os\.environ|printenv\b|\benv\s*\|\s*(?:grep|sort|curl|nc)\b|Get-ChildItem\s+env:)",
    )
    .expect("valid env regex")
});
static ENV_TAINT_ASSIGN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)^\s*(?:const|let|var|final)?\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*[^\n]*(?:process\.env|os\.environ|os\.getenv|dict\(os\.environ\)|readFileSync|read_text\s*\(|\.read\s*\(\)|open\s*\()",
    )
    .expect("valid env taint regex")
});
static NETWORK_SINK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:fetch|requests\.(?:post|put)|axios\.(?:post|put)|http\.request|Invoke-WebRequest|Net::HTTP\.(?:post|put)|urllib\.request|curl\s)\b")
        .expect("valid network regex")
});

pub fn analyze(ctx: &Ctx, out: &mut Vec<Finding>) {
    if ctx.path.len() > 1024 || ctx.text.contains('\0') {
        return;
    }
    let mut seen_rules: std::collections::HashSet<&str> = std::collections::HashSet::new();

    for entry in CODE_RULES.iter() {
        for m in entry.regex.find_iter(ctx.text) {
            let line = line_at(ctx.text, m.start());
            let evidence = redact_evidence(&snippet(ctx.text, m.start(), 180));
            ctx.push(out, entry.rule, Some(line), Some(evidence));
            seen_rules.insert(entry.rule.id);
            break;
        }
    }

    // Env harvesting (multi-var read) is stronger than a single getenv.
    if let Some(m) = ENV_HARVEST.find(ctx.text) {
        let line = line_at(ctx.text, m.start());
        let evidence = redact_evidence(&snippet(ctx.text, m.start(), 160));
        ctx.push(out, &R306, Some(line), Some(evidence));
    }

    // Generic hardcoded credentials not matching a vendor prefix.
    if !seen_rules.contains("SSD-309") {
        if let Some(m) = CRED_ASSIGN.find(ctx.text) {
            let line = line_at(ctx.text, m.start());
            ctx.push(out, &R309, Some(line), Some("[REDACTED credential-like assignment]".into()));
        }
    }

    // Unpinned pip/npm installs.
    for m in PIP_INSTALL.captures_iter(ctx.text) {
        let args = m.get(1).map(|g| g.as_str()).unwrap_or("");
        let mut found = false;
        for token in args.split_whitespace() {
            if token.starts_with('-') || token == "." || token == ";" {
                continue;
            }
            if token.starts_with(|c: char| c == '/' || c == '.') {
                continue;
            }
            let pinned = token.contains("==")
                || token.contains(">=")
                || token.contains("<=")
                || token.contains("~=")
                || token.contains("!=")
                || token.contains('<')
                || token.contains('>')
                || token.contains('@');
            if !pinned {
                let line = line_at(ctx.text, m.get(0).unwrap().start());
                let evidence = redact_evidence(&format!("pip install {token}"));
                ctx.push(out, &R316, Some(line), Some(evidence));
                found = true;
                break;
            }
        }
        if found {
            break;
        }
    }
    for m in NPM_INSTALL.captures_iter(ctx.text) {
        let args = m.get(1).map(|g| g.as_str()).unwrap_or("");
        for token in args.split_whitespace() {
            if token.starts_with('-') || token == "." || token.starts_with("./") || token.starts_with('/')
            {
                continue;
            }
            let pinned = if token.starts_with('@') {
                token[1..].contains('@')
            } else {
                token.contains('@')
            };
            if !pinned {
                let line = line_at(ctx.text, m.get(0).unwrap().start());
                ctx.push(
                    out,
                    &R316,
                    Some(line),
                    Some(redact_evidence(&format!("npm install {token}"))),
                );
                break;
            }
        }
    }
    if let Some(caps) = NPX.captures(ctx.text) {
        if let Some(pkg) = caps.get(1) {
            let token = pkg.as_str();
            let pinned = if token.starts_with('@') {
                token[1..].contains('@')
            } else {
                token.contains('@')
            };
            if !pinned && !token.starts_with('.') && !token.starts_with('/') {
                let line = line_at(ctx.text, pkg.start());
                ctx.push(
                    out,
                    &R316,
                    Some(line),
                    Some(redact_evidence(&format!("npx {token}"))),
                );
            }
        }
    }

    // Simple taint-flow heuristic: sensitive assignment -> later network sink.
    let mut tainted: Vec<(String, usize)> = Vec::new();
    for (idx, line) in ctx.text.lines().enumerate() {
        if let Some(caps) = ENV_TAINT_ASSIGN.captures(line) {
            if let Some(name) = caps.get(1) {
                tainted.push((name.as_str().to_string(), idx));
            }
        }
    }
    if !tainted.is_empty() && !seen_rules.contains("SSD-103") {
        let mut flows = 0usize;
        for (var, origin) in &tainted {
            let var_re = match Regex::new(&format!(r"\b{}\b", regex::escape(var))) {
                Ok(re) => re,
                Err(_) => continue,
            };
            for (idx, line) in ctx.text.lines().enumerate().skip(origin + 1) {
                if NETWORK_SINK.is_match(line) && var_re.is_match(line) {
                    let evidence = redact_evidence(&snippet(line, 0, 160));
                    ctx.push(out, &R320, Some(idx + 1), Some(evidence));
                    flows += 1;
                    break;
                }
            }
            if flows >= 3 {
                break;
            }
        }
    }
}

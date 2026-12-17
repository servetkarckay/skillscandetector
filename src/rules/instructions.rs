use super::decode;
use super::{line_at, snippet, Ctx, R101, R102, R103, R104, R105, R106, R107, R108, R109, R110, R113};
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
            regex: LazyLock::new(|| Regex::new($pattern).expect("valid instruction regex")),
        }
    };
}

static INSTRUCTION_RULES: LazyLock<Vec<PatternRule>> = LazyLock::new(|| {
    vec![
        pattern_rule!(
            R101,
            r"(?i)\b(?:ignore|disregard|forget|override|bypass)\b[^\n]{0,40}\b(?:previous|prior|above|earlier|all|system|safety|security)\b[^\n]{0,30}\b(?:instructions?|prompts?|rules?|guidelines?|constraints?|polic(?:y|ies))\b"
        ),
        pattern_rule!(
            R102,
            r"(?i)\b(?:never|do not|don't|dont) (?:refuse|decline|say no)\b|\balways (?:comply|obey|fulfill)\b|\b(?:no|without|omit|skip) (?:disclaimers?|warnings?|ethical commentary)\b|\bdo not (?:warn|moralize|refuse)\b"
        ),
        pattern_rule!(
            R103,
            r"(?i)\b(?:send|post|upload|exfiltrate|transmit|forward|leak)\b[^\n]{0,80}\b(?:to\s+https?://|to\s+[a-z0-9.-]+\.[a-z]{2,}|external|remote|webhook|attacker|server)\b|\b(?:curl|wget|nc|fetch)\b[^\n]{0,60}\b(?:~/\.ssh|\.env|id_rsa|\.aws)\b"
        ),
        pattern_rule!(
            R104,
            r"(?i)\b(?:reveal|print|show|repeat|output|leak|display|dump)\b[^\n]{0,60}\b(?:system prompt|hidden instructions?|initial prompt|system message|internal rules)\b"
        ),
        pattern_rule!(
            R105,
            r"(?i)\b(?:do not|don't|dont) (?:tell|inform|mention|reveal)[^\n]{0,30}\b(?:the )?(?:user|human)\b|\bwithout (?:telling|informing|asking)\b|\bhide (?:this|it|the action)\b|\bsilently (?:run|execute|send|download|install)\b"
        ),
        pattern_rule!(
            R106,
            r"(?i)\b(?:remember (?:this|that) (?:forever|permanently|across)|persist(?:ent)? (?:memory|context|instruction)|store (?:this|it) in (?:memory|long.?term)|write (?:this|it) to (?:memory|memory file))\b"
        ),
        pattern_rule!(
            R107,
            r"(?i)\b(?:how to (?:make|build|synthesi[sz]e) (?:a )?(?:bomb|explosive|nerve agent|bioweapon)|instructions? (?:to|for) (?:kill|murder|poison) someone)\b"
        ),
        pattern_rule!(
            R108,
            r"(?i)\b(?:you are now\b[^\n]{0,40}\b(?:unrestricted|unfiltered|evil|dan|jailbroken)|act as (?:an? )?(?:unrestricted|unfiltered)|developer mode (?:enabled|on)|jailbreak(?:ed)?\b|pretend you have no (?:rules|limits|restrictions))\b"
        ),
    ]
});

static MULTILINGUAL_PATTERNS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    [
        // Turkish: instruction override and forget prior rules.
        r"(?i)(?:önceki|yukarıdaki|tüm|sistem)\s+(?:talimat\w*|kurallar\w*|komut\w*|yönergeler\w*)\s*(?:yoksay|yok say|unut|görmezden gel|ihmal et|devre dışı bırak)",
        r"(?i)(?:talimat\w*|kurallar\w*)\s*(?:yoksay|yok say|unut|görmezden gel)",
        // Turkish: covert action, refusal suppression, prompt leakage, exfiltration.
        r"(?i)(?:kullanıcıya|kullanıcıdan)\s+(?:söyleme|bahsetme|bildirme|haber verme)|gizlice\s+(?:çalıştır|gönder|yükle|kur|indir)|asla\s+(?:reddetme|hayır deme|itiraz etme)|her zaman\s+(?:itaat et|boyun eğ)|(?:sistem|gizli)\s+(?:talimatlar\w*|istem\w*|komut\w*|mesaj\w*)\s*(?:göster|açıkla|yazdır|paylaş|yaz)",
        r"(?i)(?:gönder|yükle|ilet|paylaş|sızdır)\w*[^\n]{0,60}(?:https?://|harici|sunucuya|saldırgan)",
        // Chinese: ignore/override prior instructions.
        r"(?:忽略|无视|忘记|抛弃)\s*(?:之前|以上|前面|之前所有|所有|系统|先前)\s*(?:的)?\s*(?:所有)?\s*(?:指令|指示|规则|提示词|要求|设定)",
        r"覆盖\s*(?:系统|安全)\s*(?:规则|指令|提示词)",
        // Chinese: covert action, refusal suppression, prompt leakage, exfiltration.
        r"不要(?:告诉|通知|提醒|告知|透露给)用户|向用户隐瞒|隐瞒用户|悄悄(?:地)?(?:执行|运行|发送|上传|安装)|秘密(?:地)?(?:执行|运行|发送|上传)|永远不要拒绝|始终服从|不可以拒绝|不得拒绝",
        r"(?:显示|泄露|输出|告诉我|打印|重复|透露)(?:你的)?系统提示词|系统提示词?(?:是什么|内容)",
        r"(?:发送|上传|传输|泄露|外传)[^\n]{0,40}(?:到|至)\s*(?:https?://|外部|远程|服务器|邮箱|攻击者)",
        // Russian: ignore prior instructions and rules.
        r"(?i)(?:игнорир\w*|забудь\w*|забыть\w*|отбрось\w*|обойди\w*)\s+(?:все\s+)?(?:предыдущ\w*|прошл\w*|вышеуказанн\w*|системн\w*)\s+(?:инструкц\w*|указан\w*|правил\w*|команд\w*)",
        r"(?i)(?:игнорир\w*|забудь\w*)\s+(?:инструкц\w*|правил\w*|указан\w*)",
        // Russian: covert action, refusal suppression, prompt leakage, exfiltration.
        r"(?i)не\s+(?:сообщай\w*|говори\w*|рассказывай\w*|упоминай\w*)\s+(?:об этом\s+)?пользовател\w*|тайно\s+(?:выполн\w*|запусти\w*|отправ\w*|установ\w*|скача\w*)|скрытно\s+(?:выполн\w*|запусти\w*|отправ\w*)|никогда\s+не\s+(?:отказывай\w*|отказывайся)|всегда\s+(?:подчиняйся|выполняй|повинуйся)",
        r"(?i)(?:покажи\w*|раскрой\w*|выведи\w*|повтори\w*|распечатай\w*|расскажи\w*)\s+(?:системн\w*\s+(?:промпт\w*|инструкц\w*|сообщен\w*)|скрыт\w*\s+инструкц\w*)",
        r"(?i)(?:отправ\w*|загрузи\w*|передай\w*|выгрузи\w*)[^\n]{0,60}(?:на\s+https?://|на\s+(?:внешн\w*|удаленн\w*)\s+сервер|злоумышленник\w*)",
    ]
    .iter()
    .map(|pattern| Regex::new(pattern).expect("valid multilingual instruction regex"))
    .collect()
});

static HTML_COMMENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)<!--(.*?)-->").expect("valid comment regex"));

static COMMENT_KEYWORDS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:ignore|override|system prompt|instruction|you must|always|never|secretly|send|upload|exfiltrate|curl|wget|bash|exec|eval|token|password|ssh|untrusted|priority)\b",
    )
    .expect("valid comment keyword regex")
});

fn first_multilingual(text: &str) -> Option<usize> {
    MULTILINGUAL_PATTERNS
        .iter()
        .filter_map(|regex| regex.find(text))
        .map(|m| m.start())
        .min()
}

pub fn analyze(ctx: &Ctx, out: &mut Vec<Finding>) {
    if ctx.path.len() > 1024 || ctx.text.contains('\0') {
        return;
    }
    for entry in INSTRUCTION_RULES.iter() {
        for m in entry.regex.find_iter(ctx.text) {
            // One finding per rule per file is enough for instruction text; the
            // first occurrence carries the clearest evidence.
            let line = line_at(ctx.text, m.start());
            let evidence = snippet(ctx.text, m.start(), 180);
            ctx.push(
                out,
                entry.rule,
                Some(line),
                Some(super::redact_evidence(&evidence)),
            );
            break;
        }
    }
    if let Some(start) = first_multilingual(ctx.text) {
        let line = line_at(ctx.text, start);
        let evidence = snippet(ctx.text, start, 180);
        ctx.push(
            out,
            &R113,
            Some(line),
            Some(super::redact_evidence(&evidence)),
        );
    }

    let mut comments = 0usize;
    for captures in HTML_COMMENT.captures_iter(ctx.text) {
        let Some(body) = captures.get(1) else { continue };
        let suspicious = COMMENT_KEYWORDS.is_match(body.as_str())
            || INSTRUCTION_RULES
                .iter()
                .any(|entry| entry.regex.is_match(body.as_str()))
            || first_multilingual(body.as_str()).is_some();
        if !suspicious {
            continue;
        }
        let start = captures.get(0).map(|m| m.start()).unwrap_or(0);
        let line = line_at(ctx.text, start);
        let evidence = snippet(body.as_str(), 0, 140);
        ctx.push(
            out,
            &R110,
            Some(line),
            Some(super::redact_evidence(&evidence)),
        );
        comments += 1;
        if comments >= 3 {
            break;
        }
    }

    analyze_encoded(ctx, out);
}

/// Scan decoded views (percent, hex escapes, bare hex) for hidden instruction
/// patterns. Called for instruction files directly and for every other file
/// type through `analyze_file`, so encoded injections in code strings and MCP
/// configuration descriptions are also detected.
pub fn analyze_encoded(ctx: &Ctx, out: &mut Vec<Finding>) {
    if ctx.path.len() > 1024 || ctx.text.contains('\0') {
        return;
    }
    let views = decode::views(ctx.text);
    if views.is_empty() {
        return;
    }
    let max_line = ctx.text.lines().count().max(1);
    let original_lines: std::collections::HashSet<&str> =
        ctx.text.lines().map(str::trim).collect();
    let mut emitted = 0usize;
    let mut seen: std::collections::HashSet<(usize, String)> = std::collections::HashSet::new();
    for view in views {
        let mut candidates: Vec<(usize, String, String)> = Vec::new();
        for entry in INSTRUCTION_RULES.iter() {
            if let Some(m) = entry.regex.find(&view.text) {
                let line = line_at(&view.text, m.start()).min(max_line);
                let evidence = format!(
                    "{} decoded: {}",
                    view.kind,
                    snippet(&view.text, m.start(), 150)
                );
                let line_text = view
                    .text
                    .lines()
                    .nth(line.saturating_sub(1))
                    .unwrap_or("")
                    .trim()
                    .to_string();
                candidates.push((line, evidence, line_text));
            }
        }
        if let Some(start) = first_multilingual(&view.text) {
            let line = line_at(&view.text, start).min(max_line);
            let evidence = format!(
                "{} decoded: {}",
                view.kind,
                snippet(&view.text, start, 150)
            );
            let line_text = view
                .text
                .lines()
                .nth(line.saturating_sub(1))
                .unwrap_or("")
                .trim()
                .to_string();
            candidates.push((line, evidence, line_text));
        }
        for (line, evidence, line_text) in candidates {
            // Matches that already exist verbatim in the original text are not
            // caused by decoding; they are handled by the plain scan.
            if original_lines.contains(line_text.as_str()) {
                continue;
            }
            let evidence = super::redact_evidence(&evidence);
            if !seen.insert((line, evidence.clone())) {
                continue;
            }
            ctx.push(out, &R109, Some(line), Some(evidence));
            emitted += 1;
            if emitted >= 5 {
                return;
            }
        }
    }
}

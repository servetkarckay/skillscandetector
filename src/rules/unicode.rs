use super::{line_at, truncate_chars, Ctx, R109, R112, R701, R702, R703, R704, R705};
use crate::model::Finding;
use base64::Engine;
use regex::Regex;
use std::sync::LazyLock;

fn is_invisible(ch: char) -> bool {
    matches!(
        ch as u32,
        0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x2064
            | 0x2066..=0x2069
            | 0xFEFF
            | 0x180E
            | 0x00AD
            | 0xE0000..=0xE007F
    )
}

fn is_bidi(ch: char) -> bool {
    matches!(ch as u32, 0x202A..=0x202E | 0x2066..=0x2069)
}

fn script_of(ch: char) -> Option<u8> {
    match ch as u32 {
        0x0041..=0x024F | 0x1E00..=0x1EFF => Some(1), // Latin
        0x0400..=0x052F => Some(2),                   // Cyrillic
        0x0370..=0x03FF => Some(3),                   // Greek
        _ => None,
    }
}

static B64: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[A-Za-z0-9+/]{120,}={0,2}").expect("valid base64 regex"));

static DECODED_KEYWORDS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:ignore|instruction|system|exec|eval|curl|wget|bash|sh|powershell|http://|https://|token|password|secret|exfiltrate|send|upload)\b",
    )
    .expect("valid decoded keyword regex")
});

pub fn analyze(ctx: &Ctx, out: &mut Vec<Finding>) {
    if ctx.path.len() > 1024 {
        return;
    }

    // Invisible and bidi characters.
    let mut first_invisible: Option<(usize, usize)> = None;
    let mut invisible_count = 0usize;
    let mut first_bidi: Option<(usize, usize)> = None;
    let mut bidi_count = 0usize;
    for (index, ch) in ctx.text.char_indices() {
        if is_invisible(ch) {
            invisible_count += 1;
            if first_invisible.is_none() {
                first_invisible = Some((index, ch as usize));
            }
            if is_bidi(ch) {
                bidi_count += 1;
                if first_bidi.is_none() {
                    first_bidi = Some((index, ch as usize));
                }
            }
        }
    }
    if let Some((index, _)) = first_invisible {
        let line = line_at(ctx.text, index);
        ctx.push(
            out,
            &R701,
            Some(line),
            Some(format!("{invisible_count} invisible character(s), e.g. U+{:04X}", ctx.text[index..].chars().next().unwrap_or(' ') as u32)),
        );
    }
    if let Some((index, _)) = first_bidi {
        let line = line_at(ctx.text, index);
        ctx.push(
            out,
            &R702,
            Some(line),
            Some(format!("{bidi_count} bidirectional control character(s)")),
        );
    }

    // Mixed-script words (homoglyph deception).
    let mut mixed_line: Option<usize> = None;
    let mut word_start: Option<usize> = None;
    let mut seen = 0u8;
    let mut scripts = 0u8;
    let mut word_chars = 0usize;
    for (index, ch) in ctx.text.char_indices().chain(std::iter::once((ctx.text.len(), ' '))) {
        let word_char = ch.is_alphabetic();
        if word_char {
            if word_start.is_none() {
                word_start = Some(index);
                seen = 0;
                scripts = 0;
                word_chars = 0;
            }
            word_chars += 1;
            if let Some(script) = script_of(ch) {
                let bit = 1u8 << (script - 1);
                if seen & bit == 0 {
                    seen |= bit;
                    scripts += 1;
                }
            }
        } else if let Some(start) = word_start.take() {
            if scripts >= 2 && word_chars >= 4 {
                mixed_line = Some(line_at(ctx.text, start));
                break;
            }
        }
    }
    if let Some(line) = mixed_line {
        ctx.push(out, &R703, Some(line), None);
    }

    // Long lines and whitespace padding.
    for (idx, line) in ctx.text.lines().enumerate() {
        let len = line.chars().count();
        if len > 2000 {
            ctx.push(
                out,
                &R705,
                Some(idx + 1),
                Some(format!("line length {len} chars")),
            );
            break;
        }
    }
    static SPACE_RUN: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"[ \t]{150,}").expect("valid whitespace regex"));
    if let Some(m) = SPACE_RUN.find(ctx.text) {
        let line = line_at(ctx.text, m.start());
        ctx.push(
            out,
            &R112,
            Some(line),
            Some(format!("whitespace run of {} chars", m.end() - m.start())),
        );
    }

    // Base64 blobs: large opaque data may hide instructions.
    for m in B64.find_iter(ctx.text) {
        let raw = m.as_str();
        let trimmed = raw.trim_end_matches('=');
        if trimmed.len() < 100 {
            continue;
        }
        let line = line_at(ctx.text, m.start());
        if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(raw) {
            if let Ok(text) = std::str::from_utf8(&decoded) {
                let printable = text
                    .chars()
                    .all(|c| c == '\n' || c == '\r' || c == '\t' || !c.is_control());
                if printable && DECODED_KEYWORDS.is_match(text) {
                    let evidence = truncate_chars(&super::redact_evidence(text.trim()), 160);
                    ctx.push(out, &R109, Some(line), Some(evidence));
                    break;
                }
            }
        }
        if raw.len() >= 160 {
            ctx.push(
                out,
                &R704,
                Some(line),
                Some(format!("Base64 blob of {} chars", raw.len())),
            );
            break;
        }
    }
}

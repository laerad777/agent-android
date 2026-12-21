//! Unicode normalization, confusable folding, and invisible-character stripping.
//!
//! Shared by [`crate::policy`], [`crate::redaction`], and downstream kernel crates
//! so keyword matching and evasion resistance have a single source of truth.

/// Returns `true` for zero-width, formatting, and invisible characters that can
/// be injected to evade keyword or PII detection.
pub(crate) fn is_invisible(ch: char) -> bool {
    matches!(
        ch as u32,
        0x00AD
            | 0x034F
            | 0x061C
            | 0x115F..=0x1160
            | 0x17B4..=0x17B5
            | 0x180B..=0x180F
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x206F
            | 0x2800
            | 0x3164
            | 0xFE00..=0xFE0F
            | 0xFEFF
            | 0xFFA0
            | 0x000E_0000..=0x000E_007F
            | 0xE0100..=0xE01EF
    )
}

/// Returns `true` for `is_invisible(ch)` or Unicode whitespace.
pub(crate) fn is_invisible_or_whitespace(ch: char) -> bool {
    ch.is_whitespace() || is_invisible(ch)
}

/// Map common Cyrillic, Greek, and mathematical lookalike characters to their
/// ASCII equivalents.
pub(crate) fn homoglyph(ch: char) -> Option<char> {
    Some(match ch {
        // Cyrillic
        'а' | 'А' => 'a',
        'в' | 'В' => 'b',
        'е' | 'Е' => 'e',
        'к' | 'К' => 'k',
        'м' | 'М' => 'm',
        'н' | 'Н' => 'h',
        'о' | 'О' => 'o',
        'р' | 'Р' => 'p',
        'с' | 'С' => 'c',
        'т' | 'Т' => 't',
        'у' | 'У' => 'y',
        'х' | 'Х' => 'x',
        'і' | 'І' => 'i',
        'ј' | 'Ј' => 'j',
        'ѕ' | 'Ѕ' => 's',
        'ԁ' => 'd',
        'ԛ' => 'q',
        'ԝ' => 'w',
        'ɡ' => 'g',
        // Greek
        'α' | 'Α' => 'a',
        'β' | 'Β' => 'b',
        'ε' | 'Ε' => 'e',
        'ζ' | 'Ζ' => 'z',
        'η' => 'n',
        'ι' | 'Ι' => 'i',
        'κ' | 'Κ' => 'k',
        'μ' | 'Μ' => 'm',
        'ν' | 'Ν' => 'v',
        'ο' | 'Ο' => 'o',
        'ρ' | 'Ρ' => 'p',
        'σ' => 's',
        'τ' | 'Τ' => 't',
        'υ' | 'Υ' => 'u',
        'χ' | 'Χ' => 'x',
        'ω' => 'w',
        // Misc lookalikes
        'K' => 'k',
        'ℎ' => 'h',
        'Ⅰ' | 'ⅰ' => 'i',
        'ⅼ' | 'Ｌ' => 'l',
        _ => return None,
    })
}

/// Map a single character for confusable-folded scanning: strips invisibles,
/// folds fullwidth ASCII and dash/tilde/space variants, and maps homoglyphs.
fn fold_char(ch: char) -> Option<char> {
    if is_invisible(ch) {
        return None;
    }
    let folded = match ch as u32 {
        0x3000 | 0x00A0 => ' ',
        0xFF01..=0xFF5E => char::from_u32(ch as u32 - 0xFEE0).unwrap_or(ch),
        0x2010..=0x2015 | 0x2212 | 0xFE58 | 0xFE63 => '-',
        _ => ch,
    };
    let folded = match folded {
        '~' | '\u{301C}' | '\u{223C}' | '\u{02DC}' => '-',
        other => other,
    };
    let mapped = homoglyph(folded).unwrap_or(folded);
    if is_invisible(mapped) {
        None
    } else {
        Some(mapped)
    }
}

/// Fold confusable characters (zero-width/invisible characters, fullwidth ASCII,
/// dash/tilde/space variants, and Cyrillic/Greek homoglyphs) and lowercase.
pub fn fold_confusables(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for raw in input.chars() {
        let Some(mapped) = fold_char(raw) else {
            continue;
        };
        for lower in mapped.to_lowercase() {
            if !is_invisible(lower) {
                out.push(lower);
            }
        }
    }
    out
}

/// Normalize text for case-insensitive keyword matching: fold confusables,
/// collapse all whitespace runs to a single ASCII space, and trim.
pub fn normalize_for_matching(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for raw in input.chars() {
        let Some(mapped) = fold_char(raw) else {
            continue;
        };
        for lower in mapped.to_lowercase() {
            if is_invisible(lower) {
                continue;
            }
            if lower.is_whitespace() {
                if !out.is_empty() && !out.ends_with(' ') {
                    out.push(' ');
                }
            } else {
                out.push(lower);
            }
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

pub(crate) fn is_hangul(ch: char) -> bool {
    matches!(ch as u32, 0xAC00..=0xD7A3 | 0x1100..=0x11FF | 0x3130..=0x318F)
}

pub(crate) fn leet_lower(ch: char) -> char {
    match ch {
        '0' => 'o',
        '1' => 'i',
        '3' => 'e',
        '4' => 'a',
        '5' => 's',
        '7' => 't',
        '8' => 'b',
        '9' => 'g',
        other => other.to_ascii_lowercase(),
    }
}

/// Tokenize normalized text into ASCII/Hangul tokens with leetspeak folding
/// applied to ASCII characters.
pub(crate) fn tokenize_with_leet(norm: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut current_ascii: Option<bool> = None;

    for ch in norm.chars() {
        if !ch.is_alphanumeric() {
            flush_token(&mut tokens, &mut current, &mut current_ascii);
            continue;
        }
        if !ch.is_ascii() && !is_hangul(ch) {
            flush_token(&mut tokens, &mut current, &mut current_ascii);
            continue;
        }
        let ascii = ch.is_ascii();
        if let Some(prev) = current_ascii {
            if prev != ascii {
                flush_token(&mut tokens, &mut current, &mut current_ascii);
            }
        }
        current_ascii = Some(ascii);
        if ascii {
            current.push(leet_lower(ch));
        } else {
            current.push(ch);
        }
    }
    flush_token(&mut tokens, &mut current, &mut current_ascii);
    tokens
}

fn flush_token(tokens: &mut Vec<String>, current: &mut String, current_ascii: &mut Option<bool>) {
    if !current.is_empty() {
        tokens.push(std::mem::take(current));
    }
    *current_ascii = None;
}

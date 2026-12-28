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
        'ё' | 'Ё' => 'e',
        'ї' | 'Ї' => 'i',
        'ь' | 'Ь' => 'b',
        'ς' => 's',
        'ϲ' | 'Ϲ' => 'c',
        // Letterlike symbols that fill gaps in the mathematical alphabets
        'ℊ' => 'g',
        'ℋ' | 'ℌ' | 'ℍ' => 'h',
        'ℐ' | 'ℑ' => 'i',
        'ℒ' | 'ℓ' => 'l',
        'ℕ' => 'n',
        '℘' | 'ℙ' => 'p',
        'ℚ' => 'q',
        'ℛ' | 'ℜ' | 'ℝ' => 'r',
        'ℤ' | 'ℨ' => 'z',
        'ℬ' => 'b',
        'ℭ' | 'ℂ' => 'c',
        'ℯ' | 'ℰ' => 'e',
        'ℱ' => 'f',
        'ℳ' => 'm',
        'ℴ' => 'o',
        _ => return None,
    })
}

/// Combining marks that decorate a base letter without changing how it reads.
fn is_combining_mark(ch: char) -> bool {
    matches!(
        ch as u32,
        0x0300..=0x036F | 0x1AB0..=0x1AFF | 0x1DC0..=0x1DFF | 0x20D0..=0x20FF | 0xFE20..=0xFE2F
    )
}

/// Control and annotation characters that render as nothing. Tabs and line
/// breaks separate words, so they stay.
fn is_stray_control(ch: char) -> bool {
    (ch.is_control() && !ch.is_whitespace()) || matches!(ch as u32, 0xFFF9..=0xFFFB)
}

/// Base ASCII letter of a precomposed Latin letter such as `á` or `Ñ`.
fn latin_base(ch: char) -> Option<char> {
    let lower = ch.to_lowercase().next().unwrap_or(ch);
    Some(match lower as u32 {
        0x00E0..=0x00E5 | 0x0101 | 0x0103 | 0x0105 => 'a',
        0x00E7 | 0x0107 | 0x0109 | 0x010B | 0x010D => 'c',
        0x010F | 0x0111 => 'd',
        0x00E8..=0x00EB | 0x0113 | 0x0115 | 0x0117 | 0x0119 | 0x011B => 'e',
        0x011D | 0x011F | 0x0121 | 0x0123 => 'g',
        0x0125 | 0x0127 => 'h',
        0x00EC..=0x00EF | 0x0129 | 0x012B | 0x012D | 0x012F | 0x0131 => 'i',
        0x013A | 0x013C | 0x013E | 0x0140 | 0x0142 => 'l',
        0x00F1 | 0x0144 | 0x0146 | 0x0148 => 'n',
        0x00F2..=0x00F6 | 0x00F8 | 0x014D | 0x014F | 0x0151 => 'o',
        0x0155 | 0x0157 | 0x0159 => 'r',
        0x015B | 0x015D | 0x015F | 0x0161 => 's',
        0x0163 | 0x0165 | 0x0167 => 't',
        0x00F9..=0x00FC | 0x0169 | 0x016B | 0x016D | 0x016F | 0x0171 | 0x0173 => 'u',
        0x00FD | 0x00FF | 0x0177 => 'y',
        0x017A | 0x017C | 0x017E => 'z',
        _ => return None,
    })
}

/// Plain letter or digit behind a Mathematical Alphanumeric Symbol (`𝐏`, `𝟏`).
fn math_alphanumeric(ch: char) -> Option<char> {
    let u = ch as u32;
    match u {
        // 13 Latin alphabets of 26 upper- then 26 lowercase letters.
        0x1D400..=0x1D6A3 => {
            let index = ((u - 0x1D400) % 52) as u8;
            Some(char::from(if index < 26 {
                b'A' + index
            } else {
                b'a' + index - 26
            }))
        }
        0x1D7CE..=0x1D7FF => Some(char::from(b'0' + ((u - 0x1D7CE) % 10) as u8)),
        _ => None,
    }
}

/// Map a single character for confusable-folded scanning: strips invisibles,
/// folds fullwidth ASCII and dash/tilde/space variants, and maps homoglyphs.
fn fold_char(ch: char) -> Option<char> {
    if is_invisible(ch) || is_combining_mark(ch) || is_stray_control(ch) {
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
    let mapped = homoglyph(folded)
        .or_else(|| halfwidth_jamo(folded))
        .or_else(|| math_alphanumeric(folded))
        .or_else(|| latin_base(folded))
        .unwrap_or(folded);
    if is_invisible(mapped) {
        None
    } else {
        Some(mapped)
    }
}

/// Compatibility jamo behind a halfwidth one (`\u{FFA1}` is `ㄱ`).
fn halfwidth_jamo(ch: char) -> Option<char> {
    let u = ch as u32;
    let compat = match u {
        0xFFA1..=0xFFBE => u - 0xFFA1 + 0x3131,
        0xFFC2..=0xFFC7 => u - 0xFFC2 + 0x314F,
        0xFFCA..=0xFFCF => u - 0xFFCA + 0x3155,
        0xFFD2..=0xFFD7 => u - 0xFFD2 + 0x315B,
        0xFFDA..=0xFFDC => u - 0xFFDA + 0x3161,
        _ => return None,
    };
    char::from_u32(compat)
}

/// Compatibility consonants in the order of the leading and trailing indices
/// used by precomposed syllables.
const LEADING_JAMO: &str = "ㄱㄲㄴㄷㄸㄹㅁㅂㅃㅅㅆㅇㅈㅉㅊㅋㅌㅍㅎ";
const TRAILING_JAMO: &str = "ㄱㄲㄳㄴㄵㄶㄷㄹㄺㄻㄼㄽㄾㄿㅀㅁㅂㅄㅅㅆㅇㅈㅊㅋㅌㅍㅎ";

fn jamo_index(order: &str, ch: char) -> Option<u32> {
    order.chars().zip(0..).find_map(|(c, i)| (c == ch).then_some(i))
}

fn leading_index(ch: char) -> Option<u32> {
    match ch as u32 {
        u @ 0x1100..=0x1112 => Some(u - 0x1100),
        0x3131..=0x314E => jamo_index(LEADING_JAMO, ch),
        _ => None,
    }
}

fn vowel_index(ch: char) -> Option<u32> {
    match ch as u32 {
        u @ 0x1161..=0x1175 => Some(u - 0x1161),
        u @ 0x314F..=0x3163 => Some(u - 0x314F),
        _ => None,
    }
}

/// Build precomposed syllables from decomposed Hangul: conjoining jamo as in
/// Unicode NFD, and standalone letters (`ㄱㅕㄹㅈㅔ`).
///
/// A standalone consonant closes a syllable only when that syllable was itself
/// spelled with standalone letters, so chat text such as `결제ㅋㅋ` is unchanged.
pub(crate) fn compose_hangul(text: String) -> String {
    if !text
        .chars()
        .any(|c| matches!(c as u32, 0x1100..=0x11FF | 0x3131..=0x3163))
    {
        return text;
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text.chars();
    while let Some(ch) = rest.next() {
        let mut ahead = rest.clone();
        let next = ahead.next();
        let (base, standalone) = match (leading_index(ch), next.and_then(vowel_index)) {
            (Some(lead), Some(vowel)) => {
                rest = ahead;
                let base = 0xAC00 + (lead * 21 + vowel) * 28;
                (base, matches!(ch as u32, 0x3131..=0x314E))
            }
            _ => match ch as u32 {
                u @ 0xAC00..=0xD7A3 if (u - 0xAC00) % 28 == 0 => (u, false),
                _ => {
                    out.push(ch);
                    continue;
                }
            },
        };
        let mut ahead = rest.clone();
        let trailing = ahead.next().and_then(|c| match c as u32 {
            u @ 0x11A8..=0x11C2 => Some(u - 0x11A7),
            0x3131..=0x314E if standalone => {
                let starts_next = ahead.clone().next().and_then(vowel_index).is_some();
                let index = jamo_index(TRAILING_JAMO, c)?;
                (!starts_next).then_some(index + 1)
            }
            _ => None,
        });
        if trailing.is_some() {
            rest = ahead;
        }
        out.extend(char::from_u32(base + trailing.unwrap_or(0)));
    }
    out
}

/// Fold text to the form every keyword comparison uses: drop zero-width and
/// control characters and combining marks, fold fullwidth ASCII, dash/tilde/space
/// variants, accented and mathematical Latin letters and Cyrillic/Greek
/// homoglyphs, lowercase, and compose decomposed Hangul.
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
    compose_hangul(out)
}

/// Normalize text for case-insensitive keyword matching: fold confusables,
/// collapse all whitespace runs to a single ASCII space, and trim.
pub fn normalize_for_matching(input: &str) -> String {
    let folded = fold_confusables(input);
    let mut out = String::with_capacity(folded.len());
    for word in folded.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(word);
    }
    out
}

/// Words written one letter at a time (`결 제 하 기`, `o.t.p`), rejoined and
/// separated by spaces. Text without such words yields an empty string.
pub fn rejoin_spaced_letters(folded: &str) -> String {
    let mut out = String::new();
    let mut run = String::new();
    let mut flush = |run: &mut String| {
        if run.chars().nth(1).is_some() {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(&compose_hangul(std::mem::take(run)));
        }
        run.clear();
    };
    for token in folded.split(|c: char| !c.is_alphanumeric()) {
        let mut chars = token.chars();
        match (chars.next(), chars.next()) {
            (None, _) => {}
            (Some(letter), None) => run.push(letter),
            _ => flush(&mut run),
        }
    }
    flush(&mut run);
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

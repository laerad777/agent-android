//! Unicode folding helpers shared by the sensitive-screen guard and the PII masker.

/// Zero-width / invisible formatting characters stripped before matching.
pub(crate) fn is_zero_width(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{E0100}'..='\u{E01EF}'
    )
}

fn fold_char(ch: char) -> Option<char> {
    if is_zero_width(ch) {
        return None;
    }
    let folded = match ch {
        '\u{FF01}'..='\u{FF5E}' => char::from_u32(ch as u32 - 0xFEE0).unwrap_or(ch),
        '\u{3000}' | '\u{00A0}' => ' ',
        '\u{2010}'..='\u{2015}' | '\u{2212}' | '\u{FE58}' | '\u{FE63}' => '-',
        '\u{FEFF}' => return None,
        other => other,
    };
    // Tilde-like separators (including full-width forms folded above) are RRN delimiters.
    let folded = match folded {
        '~' | '\u{301C}' | '\u{223C}' | '\u{02DC}' => '-',
        other => other,
    };
    if is_zero_width(folded) {
        None
    } else {
        Some(folded)
    }
}

/// Normalize text for case-insensitive keyword matching: fold full-width ASCII, unify
/// dash/tilde/space variants, strip zero-width characters, lowercase, collapse whitespace
/// to a single ASCII space, and trim.
pub(crate) fn normalize_for_matching(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        let Some(folded) = fold_char(ch) else {
            continue;
        };
        for lower in folded.to_lowercase() {
            if is_zero_width(lower) {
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

/// Normalize text while preserving a per-byte map back to `(orig_start, orig_end)` byte
/// offsets in `input`. Full-width ASCII is folded, dashes and tilde-like separators
/// unified, zero-width characters removed, and characters lowercased; whitespace is
/// preserved as-is.
pub(crate) fn normalize_with_map(input: &str) -> (String, Vec<(usize, usize)>) {
    let mut norm = String::with_capacity(input.len());
    let mut map = Vec::with_capacity(input.len());
    for (orig_start, ch) in input.char_indices() {
        let Some(folded) = fold_char(ch) else {
            continue;
        };
        let orig_end = orig_start + ch.len_utf8();
        for lower in folded.to_lowercase() {
            if is_zero_width(lower) {
                continue;
            }
            let mut buf = [0u8; 4];
            let encoded = lower.encode_utf8(&mut buf);
            norm.push_str(encoded);
            for _ in 0..encoded.len() {
                map.push((orig_start, orig_end));
            }
        }
    }
    (norm, map)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folds_fullwidth_case_and_zero_width() {
        assert_eq!(normalize_for_matching("P\u{200B}IN 번호"), "pin 번호");
        assert_eq!(normalize_for_matching("ＣＡＰＴＣＨＡ"), "captcha");
        assert_eq!(
            normalize_for_matching("  로봇이\u{00AD}  아닙니다 "),
            "로봇이 아닙니다"
        );
    }

    #[test]
    fn map_round_trips_byte_spans() {
        let input = "예 ４５３２-0151-1283-0366 끝";
        let (norm, map) = normalize_with_map(input);
        assert!(norm.contains("4532-0151-1283-0366"));
        let s = norm.find("4532").expect("card in normalized text");
        let e = s + "4532-0151-1283-0366".len();
        let orig_start = map[s].0;
        let orig_end = map[e - 1].1;
        assert_eq!(&input[orig_start..orig_end], "４５３２-0151-1283-0366");
    }
}

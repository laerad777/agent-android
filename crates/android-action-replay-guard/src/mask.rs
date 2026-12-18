//! Deterministic PII/secret masking with no external dependencies.
//!
//! Masks:
//! - RRN with any separator (or contiguous 13-digit card/RRN shape)
//! - Korean mobile/landline phones and generic international `+` numbers
//! - Card numbers (13-19 digits, contiguous or grouped)
//! - Standalone 6-digit OTP codes
//! - `Authorization`/`Auth`/`Cookie`/`Set-Cookie` headers, sensitive
//!   key=value pairs, and `Bearer`/`Basic` credentials
//!
//! Preserves 5-digit postal codes and 5-4-4 shaped non-card numbers.

/// Result of masking: masked text and number of replaced characters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Masked {
    pub text: String,
    pub redactions: usize,
}

/// Mask sensitive data and return the scrubbed text.
pub fn mask_sensitive(input: &str) -> String {
    mask_sensitive_with_count(input).text
}

/// Mask sensitive data and report how many characters were replaced.
pub fn mask_sensitive_with_count(input: &str) -> Masked {
    let chars: Vec<char> = input.chars().collect();
    let n = chars.len();
    let mut mask_digit = vec![false; n];
    let mut mask_nonws = vec![false; n];

    mark_headers(&chars, &mut mask_nonws);
    mark_key_values(&chars, &mut mask_nonws);
    mark_credentials(&chars, &mut mask_nonws);

    mark_rrn(&chars, &mut mask_digit);
    mark_international_phones(&chars, &mut mask_digit);
    mark_cards_and_phones(&chars, &mut mask_digit);
    mark_otp(&chars, &mut mask_digit);

    let mut text = String::with_capacity(input.len());
    let mut redactions = 0usize;
    for (i, &c) in chars.iter().enumerate() {
        let masked = if mask_nonws[i] {
            !c.is_whitespace()
        } else {
            mask_digit[i] && is_digit_char(c)
        };
        if masked {
            text.push('*');
            redactions += 1;
        } else {
            text.push(c);
        }
    }

    Masked { text, redactions }
}

fn digit_val(c: char) -> Option<u32> {
    match c {
        '0'..='9' => Some(c as u32 - '0' as u32),
        '\u{FF10}'..='\u{FF19}' => Some(c as u32 - 0xFF10),
        _ => None,
    }
}

fn is_digit_char(c: char) -> bool {
    digit_val(c).is_some()
}

fn is_ascii_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-'
}

fn is_generic_separator(c: char) -> bool {
    !c.is_alphanumeric() && c != '*' && c != '\n' && c != '\r'
}

fn is_numeric_separator(c: char) -> bool {
    matches!(c, '-' | ' ' | '\t' | '.' | '/')
}

fn sensitive_name(name: &str) -> bool {
    name.contains("auth")
        || name.contains("cookie")
        || name.contains("session")
        || name.contains("token")
        || matches!(name, "sid" | "jwt" | "credential" | "credentials")
}

fn mark_headers(chars: &[char], mask: &mut [bool]) {
    let n = chars.len();
    let mut i = 0;
    while i < n {
        let boundary = i == 0 || !is_ascii_word(chars[i - 1]);
        if boundary && chars[i].is_ascii_alphabetic() {
            let start = i;
            let mut j = i;
            while j < n && is_ascii_word(chars[j]) {
                j += 1;
            }
            let name: String = chars[start..j]
                .iter()
                .map(|c| c.to_ascii_lowercase())
                .collect();
            let mut k = j;
            while k < n && matches!(chars[k], ' ' | '\t') {
                k += 1;
            }
            if k < n && chars[k] == ':' && sensitive_name(&name) {
                let mut v = k + 1;
                while v < n && matches!(chars[v], ' ' | '\t') {
                    v += 1;
                }
                let mut end = v;
                while end < n && !matches!(chars[end], '\n' | '\r') {
                    end += 1;
                }
                for idx in v..end {
                    if !chars[idx].is_whitespace() {
                        mask[idx] = true;
                    }
                }
                i = end;
                continue;
            }
            i = j.max(i + 1);
        } else {
            i += 1;
        }
    }
}

fn mark_key_values(chars: &[char], mask: &mut [bool]) {
    let n = chars.len();
    let mut i = 0;
    while i < n {
        let boundary = i == 0 || !is_ascii_word(chars[i - 1]);
        if boundary && (chars[i].is_ascii_alphabetic() || chars[i] == '_') {
            let start = i;
            let mut j = i;
            while j < n && is_ascii_word(chars[j]) {
                j += 1;
            }
            let name: String = chars[start..j]
                .iter()
                .map(|c| c.to_ascii_lowercase())
                .collect();
            let mut k = j;
            while k < n && matches!(chars[k], ' ' | '\t') {
                k += 1;
            }
            if k < n && chars[k] == '=' && sensitive_name(&name) {
                let mut v = k + 1;
                while v < n && matches!(chars[v], ' ' | '\t') {
                    v += 1;
                }
                let mut end = v;
                while end < n {
                    let c = chars[end];
                    if c.is_whitespace()
                        || matches!(
                            c,
                            '&' | ';' | ',' | '"' | '\'' | ')' | ']' | '}' | '<' | '>'
                        )
                    {
                        break;
                    }
                    end += 1;
                }
                for idx in v..end {
                    if !chars[idx].is_whitespace() {
                        mask[idx] = true;
                    }
                }
                i = end.max(i + 1);
                continue;
            }
            i = j.max(i + 1);
        } else {
            i += 1;
        }
    }
}

fn mark_credentials(chars: &[char], mask: &mut [bool]) {
    let n = chars.len();
    let mut i = 0;
    while i < n {
        let boundary = i == 0 || !is_ascii_word(chars[i - 1]);
        if boundary && chars[i].is_ascii_alphabetic() {
            let start = i;
            let mut j = i;
            while j < n && chars[j].is_ascii_alphabetic() {
                j += 1;
            }
            let word: String = chars[start..j]
                .iter()
                .map(|c| c.to_ascii_lowercase())
                .collect();
            if word == "bearer" || word == "basic" {
                let mut v = j;
                while v < n && matches!(chars[v], ' ' | '\t') {
                    v += 1;
                }
                let mut end = v;
                while end < n {
                    let c = chars[end];
                    if c.is_whitespace()
                        || matches!(
                            c,
                            '&' | ';' | ',' | '"' | '\'' | ')' | ']' | '}' | '<' | '>'
                        )
                    {
                        break;
                    }
                    end += 1;
                }
                let token_len = end - v;
                let usable = if word == "basic" {
                    token_len >= 8
                        && chars[v..end].iter().all(|c| {
                            c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '-' | '_')
                        })
                } else {
                    token_len > 0
                };
                if usable {
                    for idx in v..end {
                        if !chars[idx].is_whitespace() {
                            mask[idx] = true;
                        }
                    }
                    i = end.max(i + 1);
                    continue;
                }
            }
            i = j;
        } else {
            i += 1;
        }
    }
}

fn mark_rrn(chars: &[char], mask: &mut [bool]) {
    let n = chars.len();
    let mut i = 0;
    while i < n {
        if is_digit_char(chars[i]) && (i == 0 || !is_digit_char(chars[i - 1])) {
            let start = i;
            let mut j = i;
            while j < n && is_digit_char(chars[j]) {
                j += 1;
            }
            if j - start == 6 {
                let mut k = j;
                while k < n && is_generic_separator(chars[k]) {
                    k += 1;
                }
                if k > j && k < n && is_digit_char(chars[k]) {
                    let second = k;
                    let mut k2 = k;
                    while k2 < n && is_digit_char(chars[k2]) {
                        k2 += 1;
                    }
                    if k2 - second == 7 {
                        mask[start..j].fill(true);
                        mask[second..k2].fill(true);
                    }
                }
            }
            i = j;
        } else {
            i += 1;
        }
    }
}

fn parse_groups(chars: &[char], start: usize) -> Vec<(usize, usize)> {
    let n = chars.len();
    let mut groups = Vec::new();
    let mut pos = start;
    loop {
        if pos >= n || !is_digit_char(chars[pos]) {
            break;
        }
        let gs = pos;
        while pos < n && is_digit_char(chars[pos]) {
            pos += 1;
        }
        groups.push((gs, pos));
        let mut k = pos;
        while k < n && is_numeric_separator(chars[k]) && k - pos < 2 {
            k += 1;
        }
        if k > pos && k < n && is_digit_char(chars[k]) {
            pos = k;
        } else {
            break;
        }
    }
    groups
}

fn group_digits(chars: &[char], groups: &[(usize, usize)]) -> Vec<u32> {
    let mut out = Vec::new();
    for &(s, e) in groups {
        for &c in &chars[s..e] {
            if let Some(v) = digit_val(c) {
                out.push(v);
            }
        }
    }
    out
}

fn area_code_valid(code: u32) -> bool {
    matches!(
        code,
        31 | 32 | 33 | 41 | 42 | 43 | 44 | 51 | 52 | 53 | 54 | 55 | 61 | 62 | 63 | 64
    )
}

fn phone_digits_valid(digits: &[u32]) -> bool {
    let len = digits.len();
    if !(9..=11).contains(&len) || digits[0] != 0 || digits[1] == 0 {
        return false;
    }
    match digits[1] {
        2 => len <= 10,
        1 => matches!(digits[2], 0 | 1 | 6 | 7 | 8 | 9) && (10..=11).contains(&len),
        3..=6 => {
            let code = digits[1] * 10 + digits[2];
            area_code_valid(code) && (10..=11).contains(&len)
        }
        _ => false,
    }
}

fn phone_prefix_len(digits: &[u32]) -> usize {
    if digits[1] == 2 { 2 } else { 3 }
}

fn phone_prefix_from_groups(chars: &[char], groups: &[(usize, usize)]) -> Option<usize> {
    if groups.is_empty() {
        return None;
    }
    if groups.len() == 1 {
        let (s, e) = groups[0];
        let digits = group_digits(chars, &groups[..1]);
        if e - s == digits.len() && phone_digits_valid(&digits) {
            return Some(1);
        }
        return None;
    }

    let lens: Vec<usize> = groups.iter().map(|&(s, e)| e - s).collect();
    let mut total = 0usize;
    let mut best = None;
    for k in 1..=groups.len() {
        total += lens[k - 1];
        if total > 11 {
            break;
        }
        if k == 1 {
            continue;
        }
        let digits = group_digits(chars, &groups[..k]);
        if digits.len() != total || !phone_digits_valid(&digits) {
            continue;
        }
        let prefix_len = phone_prefix_len(&digits);
        if lens[0] != prefix_len {
            continue;
        }
        let rest = &lens[1..k];
        let shape_ok = if rest.len() == 1 {
            (7..=8).contains(&rest[0])
        } else {
            rest.iter().all(|&l| (3..=4).contains(&l))
        };
        if shape_ok {
            best = Some(k);
        }
    }
    best
}

fn card_prefix_from_groups(chars: &[char], groups: &[(usize, usize)]) -> Option<usize> {
    let mut total = 0usize;
    let mut best = None;
    for (idx, &(s, e)) in groups.iter().enumerate() {
        total += e - s;
        if total > 19 {
            break;
        }
        if total < 13 {
            continue;
        }
        let lens: Vec<usize> = groups[..=idx].iter().map(|&(s, e)| e - s).collect();
        let is_544 = lens.as_slice() == [5, 4, 4];
        if is_544 {
            continue;
        }
        // A single group must be one contiguous digit run.
        if groups[..=idx]
            .iter()
            .all(|&(s, e)| chars[s..e].iter().all(|&c| is_digit_char(c)))
        {
            best = Some(idx + 1);
        }
    }
    best
}

fn mark_random_digits(chars: &[char], groups: &[(usize, usize)], mask: &mut [bool]) {
    for &(s, e) in groups {
        for (idx, &c) in chars.iter().enumerate().take(e).skip(s) {
            if is_digit_char(c) {
                mask[idx] = true;
            }
        }
    }
}

fn mark_international_phones(chars: &[char], mask: &mut [bool]) {
    let n = chars.len();
    let mut i = 0;
    while i < n {
        if chars[i] == '+' && i + 1 < n && is_digit_char(chars[i + 1]) {
            let groups = parse_groups(chars, i + 1);
            let mut total = 0usize;
            let mut best = None;
            for (idx, &(s, e)) in groups.iter().enumerate() {
                total += e - s;
                if total > 15 {
                    break;
                }
                if total >= 8 {
                    best = Some(idx + 1);
                }
            }
            if let Some(k) = best {
                mark_random_digits(chars, &groups[..k], mask);
            }
        } else if chars[i] == '0'
            && i + 3 < n
            && chars[i + 1] == '0'
            && chars[i + 2] == '8'
            && chars[i + 3] == '2'
            && (i == 0 || !is_digit_char(chars[i - 1]))
        {
            let groups = parse_groups(chars, i);
            let digits = group_digits(chars, &groups);
            if (11..=15).contains(&digits.len()) {
                mark_random_digits(chars, &groups, mask);
            }
        }
        i += 1;
    }
}

fn mark_cards_and_phones(chars: &[char], mask: &mut [bool]) {
    let n = chars.len();

    // Phones first so a following card pass can never steal their digits.
    let mut i = 0;
    while i < n {
        if is_digit_char(chars[i]) && (i == 0 || !is_digit_char(chars[i - 1])) {
            let groups = parse_groups(chars, i);
            if let Some(k) = phone_prefix_from_groups(chars, &groups) {
                mark_random_digits(chars, &groups[..k], mask);
                i = groups[k - 1].1;
                continue;
            }
        }
        i += 1;
    }

    // Cards next, skipping the matched prefix so a suffix of a numbered card
    // is not re-interpreted as another card.
    i = 0;
    while i < n {
        if is_digit_char(chars[i]) && (i == 0 || !is_digit_char(chars[i - 1])) {
            let groups = parse_groups(chars, i);
            if let Some(k) = card_prefix_from_groups(chars, &groups) {
                mark_random_digits(chars, &groups[..k], mask);
                i = groups[k - 1].1;
                continue;
            }
        }
        i += 1;
    }
}

fn mark_otp(chars: &[char], mask: &mut [bool]) {
    let n = chars.len();
    let mut i = 0;
    while i < n {
        if is_digit_char(chars[i]) && (i == 0 || !is_digit_char(chars[i - 1])) {
            let start = i;
            let mut j = i;
            while j < n && is_digit_char(chars[j]) {
                j += 1;
            }
            if j - start == 6 {
                mask[start..j].fill(true);
            }
            i = j;
        } else {
            i += 1;
        }
    }
}

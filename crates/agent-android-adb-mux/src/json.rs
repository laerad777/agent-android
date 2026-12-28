//! Minimal JSON helpers (std-only): string escaping and a flat-object parser
//! used by lock metadata files.

use std::fmt::Write as _;

/// Scalar JSON value accepted by the minimal flat-object parser.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Scalar {
    Str(String),
    U64(u64),
    Bool(bool),
    Null,
}

/// Escape a string for inclusion inside JSON quotes (quotes excluded).
pub(crate) fn escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                let _ = write!(&mut out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Append a quoted, escaped JSON string to `out`.
pub(crate) fn push_quoted(out: &mut String, input: &str) {
    out.push('"');
    out.push_str(&escape(input));
    out.push('"');
}

/// Parse a flat JSON object into ordered key/value scalars.
///
/// Nested objects and arrays are rejected. Numbers must be non-negative
/// integers. This is intentionally strict: lock metadata is written by this
/// crate and a malformed file must fail closed.
pub(crate) fn parse_flat_object(input: &str) -> Result<Vec<(String, Scalar)>, String> {
    let mut parser = Parser {
        chars: input.chars().collect(),
        pos: 0,
    };
    parser.skip_ws();
    parser.expect('{')?;
    let mut entries = Vec::new();
    parser.skip_ws();
    if parser.peek() == Some('}') {
        parser.pos += 1;
        parser.skip_ws();
        if parser.pos != parser.chars.len() {
            return Err("trailing characters after JSON object".to_string());
        }
        return Ok(entries);
    }
    loop {
        parser.skip_ws();
        let key = parser.parse_string()?;
        parser.skip_ws();
        parser.expect(':')?;
        parser.skip_ws();
        let value = parser.parse_scalar()?;
        entries.push((key, value));
        parser.skip_ws();
        match parser.peek() {
            Some(',') => {
                parser.pos += 1;
            }
            Some('}') => {
                parser.pos += 1;
                break;
            }
            other => {
                return Err(format!(
                    "expected ',' or '}}' in JSON object, found {:?}",
                    other
                ));
            }
        }
    }
    parser.skip_ws();
    if parser.pos != parser.chars.len() {
        return Err("trailing characters after JSON object".to_string());
    }
    Ok(entries)
}

struct Parser {
    chars: Vec<char>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<char> {
        let ch = self.peek()?;
        self.pos += 1;
        Some(ch)
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(' ' | '\n' | '\r' | '\t')) {
            self.pos += 1;
        }
    }

    fn expect(&mut self, expected: char) -> Result<(), String> {
        match self.next() {
            Some(ch) if ch == expected => Ok(()),
            other => Err(format!("expected {:?}, found {:?}", expected, other)),
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.expect('"')?;
        let mut out = String::new();
        loop {
            match self.next() {
                None => return Err("unterminated JSON string".to_string()),
                Some('"') => return Ok(out),
                Some('\\') => {
                    let esc = self
                        .next()
                        .ok_or_else(|| "unterminated escape sequence".to_string())?;
                    match esc {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        '/' => out.push('/'),
                        'b' => out.push('\u{08}'),
                        'f' => out.push('\u{0c}'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'u' => {
                            let code = self.parse_hex4()?;
                            let ch = char::from_u32(code)
                                .ok_or_else(|| format!("invalid unicode escape {:04x}", code))?;
                            out.push(ch);
                        }
                        other => return Err(format!("invalid JSON escape \\{other}")),
                    }
                }
                Some(ch) if (ch as u32) < 0x20 => {
                    return Err("unescaped control character in JSON string".to_string());
                }
                Some(ch) => out.push(ch),
            }
        }
    }

    fn parse_hex4(&mut self) -> Result<u32, String> {
        let mut value = 0u32;
        for _ in 0..4 {
            let ch = self
                .next()
                .ok_or_else(|| "truncated unicode escape".to_string())?;
            let digit = ch
                .to_digit(16)
                .ok_or_else(|| format!("invalid hex digit {ch:?} in unicode escape"))?;
            value = (value << 4) | digit;
        }
        Ok(value)
    }

    fn parse_scalar(&mut self) -> Result<Scalar, String> {
        match self.peek() {
            Some('"') => Ok(Scalar::Str(self.parse_string()?)),
            Some('t') => {
                self.parse_literal("true")?;
                Ok(Scalar::Bool(true))
            }
            Some('f') => {
                self.parse_literal("false")?;
                Ok(Scalar::Bool(false))
            }
            Some('n') => {
                self.parse_literal("null")?;
                Ok(Scalar::Null)
            }
            Some(ch) if ch.is_ascii_digit() => self.parse_u64(),
            Some(other) => Err(format!("unsupported JSON value starting with {other:?}")),
            None => Err("unexpected end of JSON input".to_string()),
        }
    }

    fn parse_literal(&mut self, literal: &str) -> Result<(), String> {
        for expected in literal.chars() {
            match self.next() {
                Some(ch) if ch == expected => {}
                other => return Err(format!("expected literal {literal}, got {other:?}")),
            }
        }
        Ok(())
    }

    fn parse_u64(&mut self) -> Result<Scalar, String> {
        let start = self.pos;
        while matches!(self.peek(), Some(ch) if ch.is_ascii_digit()) {
            self.pos += 1;
        }
        let digits: String = self.chars[start..self.pos].iter().collect();
        if digits.len() > 1 && digits.starts_with('0') {
            return Err("leading zero in JSON number".to_string());
        }
        let value = digits
            .parse::<u64>()
            .map_err(|_| format!("invalid unsigned integer {digits}"))?;
        Ok(Scalar::U64(value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_roundtrip_via_parser() {
        let original = "quote\" slash\\ newline\n tab\t ctrl\u{01} 한글";
        let mut json = String::from("{\"v\":");
        push_quoted(&mut json, original);
        json.push('}');
        let parsed = parse_flat_object(&json).expect("parse");
        assert_eq!(
            parsed,
            vec![("v".to_string(), Scalar::Str(original.to_string()))]
        );
    }

    #[test]
    fn rejects_nested_and_trailing() {
        assert!(parse_flat_object("{\"a\":{\"b\":1}}").is_err());
        assert!(parse_flat_object("{\"a\":1} trailing").is_err());
        assert!(parse_flat_object("{\"a\":-1}").is_err());
        assert!(parse_flat_object("{\"a\":01}").is_err());
    }
}

//! Minimal RFC 8259 JSON parser with bounded recursion depth and zero panics.

use std::{borrow::Cow, collections::BTreeMap, fmt::Write as _};

/// Maximum container nesting depth (`[` / `{`) accepted by the parser.
pub const MAX_DEPTH: usize = 32;

type Object<'a> = BTreeMap<Cow<'a, str>, Value<'a>>;

pub(crate) enum Value<'a> {
    Object(Object<'a>),
    String(Cow<'a, str>),
    Number(&'a str),
    Bool(bool),
    Other,
}

impl Value<'_> {
    pub(crate) fn get(&self, key: &str) -> Option<&Self> {
        match self {
            Self::Object(object) => object.get(key),
            _ => None,
        }
    }

    pub(crate) fn is_object(&self) -> bool {
        matches!(self, Self::Object(_))
    }

    pub(crate) fn text(&self) -> Option<&str> {
        match self {
            Self::String(text) => Some(text),
            _ => None,
        }
    }

    pub(crate) fn boolean(&self) -> Option<bool> {
        match self {
            Self::Bool(value) => Some(*value),
            _ => None,
        }
    }

    pub(crate) fn unsigned(&self) -> Option<u64> {
        match self {
            Self::Number(value) if value.bytes().all(|b| b.is_ascii_digit()) => value.parse().ok(),
            _ => None,
        }
    }
}

/// Returns `true` iff `input` is a valid, unique-key JSON value within [`MAX_DEPTH`].
pub fn validate(input: &str) -> bool {
    parse(input).is_some()
}

/// Parses a standalone JSON string literal (including UTF-16 surrogate pairs) and returns its
/// decoded UTF-8 contents, or `None` if malformed.
pub fn parse_string_literal(input: &str) -> Option<String> {
    match parse(input)? {
        Value::String(text) => Some(text.into_owned()),
        _ => None,
    }
}

pub(crate) fn parse(input: &str) -> Option<Value<'_>> {
    let mut parser = Parser(input);
    let value = parser.value(0)?;
    parser.whitespace();
    parser.0.is_empty().then_some(value)
}

struct Parser<'a>(&'a str);

impl<'a> Parser<'a> {
    fn whitespace(&mut self) {
        self.0 = self.0.trim_start_matches([' ', '\t', '\r', '\n']);
    }

    fn take(&mut self, token: &str) -> Option<()> {
        self.0 = self.0.strip_prefix(token)?;
        Some(())
    }

    fn value(&mut self, depth: usize) -> Option<Value<'a>> {
        if depth >= MAX_DEPTH {
            return None;
        }
        self.whitespace();
        Some(match *self.0.as_bytes().first()? {
            b'{' => Value::Object(self.object(depth)?),
            b'[' => {
                self.take("[")?;
                self.whitespace();
                if self.take("]").is_none() {
                    loop {
                        self.value(depth + 1)?;
                        self.whitespace();
                        if self.take("]").is_some() {
                            break;
                        }
                        self.take(",")?;
                    }
                }
                Value::Other
            }
            b'"' => Value::String(self.string()?),
            b't' => {
                self.take("true")?;
                Value::Bool(true)
            }
            b'f' => {
                self.take("false")?;
                Value::Bool(false)
            }
            b'n' => {
                self.take("null")?;
                Value::Other
            }
            _ => Value::Number(self.number()?),
        })
    }

    fn object(&mut self, depth: usize) -> Option<Object<'a>> {
        self.take("{")?;
        self.whitespace();
        let mut object = BTreeMap::new();
        if self.take("}").is_none() {
            loop {
                self.whitespace();
                let key = self.string()?;
                self.whitespace();
                self.take(":")?;
                let value = self.value(depth + 1)?;
                if object.insert(key, value).is_some() {
                    return None;
                }
                self.whitespace();
                if self.take("}").is_some() {
                    break;
                }
                self.take(",")?;
            }
        }
        Some(object)
    }

    fn string(&mut self) -> Option<Cow<'a, str>> {
        self.take("\"")?;
        let mut decoded: Option<String> = None;
        loop {
            let end = self
                .0
                .bytes()
                .position(|b| b <= 0x1f || matches!(b, b'"' | b'\\'))?;
            let (part, rest) = self.0.split_at_checked(end)?;
            let marker = *rest.as_bytes().first()?;
            self.0 = rest.get(1..)?;
            match marker {
                b'"' => {
                    return Some(match decoded {
                        Some(mut value) => {
                            value.push_str(part);
                            Cow::Owned(value)
                        }
                        None => Cow::Borrowed(part),
                    });
                }
                b'\\' => {
                    let out = decoded.get_or_insert_with(String::new);
                    out.push_str(part);
                    let escape = *self.0.as_bytes().first()?;
                    if !escape.is_ascii() {
                        return None;
                    }
                    self.0 = self.0.get(1..)?;
                    out.push(match escape {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{08}',
                        b'f' => '\u{0c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => self.unicode()?,
                        _ => return None,
                    });
                }
                _ => return None,
            }
        }
    }

    fn hex_quad(&mut self) -> Option<u16> {
        let hex = self.0.get(..4)?;
        if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        self.0 = self.0.get(4..)?;
        u16::from_str_radix(hex, 16).ok()
    }

    fn unicode(&mut self) -> Option<char> {
        let first = self.hex_quad()?;
        let code = if (0xd800..=0xdbff).contains(&first) {
            self.take("\\u")?;
            let second = self.hex_quad()?;
            if !(0xdc00..=0xdfff).contains(&second) {
                return None;
            }
            0x10000 + (u32::from(first - 0xd800) << 10) + u32::from(second - 0xdc00)
        } else {
            u32::from(first)
        };
        char::from_u32(code)
    }

    fn digits(&mut self) -> Option<()> {
        let rest = self.0.trim_start_matches(|c: char| c.is_ascii_digit());
        if rest.len() == self.0.len() {
            return None;
        }
        self.0 = rest;
        Some(())
    }

    fn number(&mut self) -> Option<&'a str> {
        let input = self.0;
        let _ = self.take("-");
        if self.take("0").is_none() {
            self.digits()?;
        }
        if self.take(".").is_some() {
            self.digits()?;
        }
        if self.take("e").or_else(|| self.take("E")).is_some() {
            let _ = self.take("+").or_else(|| self.take("-"));
            self.digits()?;
        }
        let consumed = input.len().checked_sub(self.0.len())?;
        input.get(..consumed)
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Quoted<'a>(pub(crate) &'a str);

impl std::fmt::Display for Quoted<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_char('"')?;
        let mut last = 0;
        for (index, ch) in self.0.char_indices() {
            let escape = match ch {
                '"' => "\\\"",
                '\\' => "\\\\",
                '\n' => "\\n",
                '\r' => "\\r",
                '\t' => "\\t",
                '\0'..='\u{1f}' => {
                    if let Some(chunk) = self.0.get(last..index) {
                        f.write_str(chunk)?;
                    }
                    write!(f, "\\u{:04x}", u32::from(ch))?;
                    last = index + 1;
                    continue;
                }
                _ => continue,
            };
            if let Some(chunk) = self.0.get(last..index) {
                f.write_str(chunk)?;
            }
            f.write_str(escape)?;
            last = index + 1;
        }
        if let Some(tail) = self.0.get(last..) {
            f.write_str(tail)?;
        }
        f.write_char('"')
    }
}

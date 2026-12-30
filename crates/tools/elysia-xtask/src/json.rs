//! Minimal strict JSON parser and serializer (`std`-only, bounded recursion).

use std::collections::BTreeMap;

/// Maximum JSON nesting depth accepted by [`parse_json`].
pub const MAX_JSON_DEPTH: usize = 64;

/// Parsed JSON value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JsonValue {
    /// JSON `null`.
    Null,
    /// JSON boolean.
    Bool(bool),
    /// Signed 64-bit integer.
    Int(i64),
    /// Exact decimal/scientific number representation preserved verbatim.
    Decimal(String),
    /// UTF-8 string.
    Str(String),
    /// Ordered JSON array.
    Array(Vec<JsonValue>),
    /// Sorted JSON object map.
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    /// Returns this value as an object map if it is [`JsonValue::Object`].
    pub fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            Self::Object(m) => Some(m),
            _ => None,
        }
    }

    /// Returns this value as a string slice if it is [`JsonValue::Str`].
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Returns this value as an `i64` if it is [`JsonValue::Int`].
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(n) => Some(*n),
            _ => None,
        }
    }

    /// Parses a non-negative integer or decimal JSON number as exact `(mantissa, scale)`
    /// representing `mantissa * 10^(-scale)` without floating-point rounding or truncation.
    pub fn as_nonneg_decimal(&self) -> Option<(u128, u32)> {
        match self {
            Self::Int(n) if *n >= 0 => Some((*n as u128, 0)),
            Self::Decimal(s) => parse_nonneg_decimal_str(s),
            _ => None,
        }
    }

    /// Returns this value as a `bool` if it is [`JsonValue::Bool`].
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// Returns this value as an array slice if it is [`JsonValue::Array`].
    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Array(a) => Some(a.as_slice()),
            _ => None,
        }
    }

    /// Escapes a string as a quoted JSON string literal.
    pub fn escape_string(s: &str) -> String {
        let mut out = String::with_capacity(s.len() + 2);
        out.push('"');
        for ch in s.chars() {
            match ch {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                c if (c as u32) < 0x20 => {
                    out.push_str(&format!("\\u{:04x}", c as u32));
                }
                c => out.push(c),
            }
        }
        out.push('"');
        out
    }

    /// Serializes a JSON value with indentation.
    pub fn to_pretty_string(&self) -> String {
        let mut out = String::new();
        self.write_pretty(&mut out, 0);
        out
    }

    fn write_pretty(&self, out: &mut String, indent: usize) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(true) => out.push_str("true"),
            Self::Bool(false) => out.push_str("false"),
            Self::Int(n) => out.push_str(&n.to_string()),
            Self::Decimal(s) => out.push_str(s),
            Self::Str(s) => out.push_str(&Self::escape_string(s)),
            Self::Array(items) => {
                if items.is_empty() {
                    out.push_str("[]");
                    return;
                }
                out.push_str("[\n");
                for (i, item) in items.iter().enumerate() {
                    for _ in 0..(indent + 2) {
                        out.push(' ');
                    }
                    item.write_pretty(out, indent + 2);
                    if i + 1 < items.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                for _ in 0..indent {
                    out.push(' ');
                }
                out.push(']');
            }
            Self::Object(map) => {
                if map.is_empty() {
                    out.push_str("{}");
                    return;
                }
                out.push_str("{\n");
                let len = map.len();
                for (i, (k, v)) in map.iter().enumerate() {
                    for _ in 0..(indent + 2) {
                        out.push(' ');
                    }
                    out.push_str(&Self::escape_string(k));
                    out.push_str(": ");
                    v.write_pretty(out, indent + 2);
                    if i + 1 < len {
                        out.push(',');
                    }
                    out.push('\n');
                }
                for _ in 0..indent {
                    out.push(' ');
                }
                out.push('}');
            }
        }
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, String> {
        if depth > MAX_JSON_DEPTH {
            return Err("JSON nesting depth limit exceeded".to_string());
        }
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err("unexpected EOF".to_string());
        };
        match b {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => self.parse_string().map(JsonValue::Str),
            b't' => self.expect_lit(b"true", JsonValue::Bool(true)),
            b'f' => self.expect_lit(b"false", JsonValue::Bool(false)),
            b'n' => self.expect_lit(b"null", JsonValue::Null),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(format!("unexpected byte '{}' at {}", b as char, self.pos)),
        }
    }

    fn expect_lit(&mut self, lit: &[u8], val: JsonValue) -> Result<JsonValue, String> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(format!("invalid literal at {}", self.pos))
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err("expected '\"'".to_string());
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'"' {
                return Ok(out);
            }
            if b == b'\\' {
                let Some(&esc) = self.bytes.get(self.pos) else {
                    return Err("truncated string escape".to_string());
                };
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        if self.pos + 4 > self.bytes.len() {
                            return Err("truncated unicode escape".to_string());
                        }
                        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                            .map_err(|_| "invalid unicode escape".to_string())?;
                        let code = u32::from_str_radix(hex, 16)
                            .map_err(|_| "invalid hex escape".to_string())?;
                        self.pos += 4;
                        let ch = char::from_u32(code)
                            .ok_or_else(|| "invalid unicode scalar".to_string())?;
                        out.push(ch);
                    }
                    _ => return Err(format!("unknown escape \\{}", esc as char)),
                }
            } else {
                // Rewind to decode valid multi-byte UTF-8 sequence.
                self.pos -= 1;
                let rest = std::str::from_utf8(&self.bytes[self.pos..])
                    .map_err(|_| "invalid UTF-8 in JSON string".to_string())?;
                let ch = rest
                    .chars()
                    .next()
                    .ok_or_else(|| "unexpected EOF in string".to_string())?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn parse_number(&mut self) -> Result<JsonValue, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() || b == b'.' || b == b'e' || b == b'E' || b == b'+' || b == b'-' {
                if (b == b'-' || b == b'+') && self.pos > start {
                    let prev = self.bytes[self.pos - 1];
                    if prev != b'e' && prev != b'E' {
                        break;
                    }
                }
                self.pos += 1;
            } else {
                break;
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid UTF-8 number".to_string())?;
        if let Ok(n) = s.parse::<i64>() {
            Ok(JsonValue::Int(n))
        } else if s.contains('.') || s.contains('e') || s.contains('E') {
            if s.parse::<f64>().is_err() {
                return Err(format!("invalid number '{s}'"));
            }
            Ok(JsonValue::Decimal(s.to_string()))
        } else {
            Err(format!("integer overflow or invalid number '{s}'"))
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, String> {
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err(format!("expected ',' or ']' at {}", self.pos)),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, String> {
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!("expected ':' at {}", self.pos));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => return Err(format!("expected ',' or '}}' at {}", self.pos)),
            }
        }
    }
}

/// Parses a non-negative plain decimal string (`"94"`, `"76.4"`, `"94.55"`) into
/// `(mantissa, scale)` representing `mantissa * 10^(-scale)`.
pub fn parse_nonneg_decimal_str(s: &str) -> Option<(u128, u32)> {
    if s.is_empty() || s.starts_with('-') || s.contains(['e', 'E']) {
        return None;
    }
    let (whole, frac) = match s.split_once('.') {
        Some((w, f)) => {
            if w.is_empty() || f.is_empty() || f.contains('.') {
                return None;
            }
            (w, f)
        }
        None => (s, ""),
    };
    if !whole.bytes().all(|b| b.is_ascii_digit()) || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let trimmed_frac = frac.trim_end_matches('0');
    let mut digits = String::with_capacity(whole.len() + trimmed_frac.len());
    digits.push_str(whole);
    digits.push_str(trimmed_frac);
    let mantissa: u128 = digits.parse().ok()?;
    let scale = u32::try_from(trimmed_frac.len()).ok()?;
    Some((mantissa, scale))
}

/// Compares two exact non-negative decimals `(m1, s1)` and `(m2, s2)` (`m * 10^(-s)`).
pub fn compare_nonneg_decimals(a: (u128, u32), b: (u128, u32)) -> Option<std::cmp::Ordering> {
    let (m1, s1) = a;
    let (m2, s2) = b;
    if s1 == s2 {
        return Some(m1.cmp(&m2));
    }
    if s1 < s2 {
        let pow = 10u128.checked_pow(s2 - s1)?;
        Some(m1.checked_mul(pow)?.cmp(&m2))
    } else {
        let pow = 10u128.checked_pow(s1 - s2)?;
        Some(m1.cmp(&m2.checked_mul(pow)?))
    }
}

/// Parses a JSON document strictly with bounded nesting depth.
pub fn parse_json(src: &str) -> Result<JsonValue, String> {
    let mut p = Parser::new(src);
    let val = p.parse_value(0)?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err(format!("trailing JSON content at {}", p.pos));
    }
    Ok(val)
}

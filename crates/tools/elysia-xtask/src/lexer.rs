//! Shared Rust/Lean comment stripping and safe integer expression evaluator.

/// Strips Rust `//` and nested `/* ... */` comments while preserving newlines.
pub fn strip_rust_comments(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    let mut depth = 0usize;
    let mut in_str = false;
    while i < bytes.len() {
        let ch = bytes[i];
        let nxt = bytes.get(i + 1).copied().unwrap_or(0);
        if depth > 0 {
            if ch == b'/' && nxt == b'*' {
                depth += 1;
                i += 2;
            } else if ch == b'*' && nxt == b'/' {
                depth -= 1;
                i += 2;
            } else if ch == b'\n' {
                out.push('\n');
                i += 1;
            } else {
                i += 1;
            }
            continue;
        }
        if in_str {
            let rest = &text[i..];
            let c = rest.chars().next().unwrap_or('\0');
            out.push(c);
            i += c.len_utf8();
            if ch == b'\\' && i < bytes.len() {
                let r2 = &text[i..];
                let c2 = r2.chars().next().unwrap_or('\0');
                out.push(c2);
                i += c2.len_utf8();
                continue;
            }
            if ch == b'"' {
                in_str = false;
            }
            continue;
        }
        if ch == b'/' && nxt == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if ch == b'/' && nxt == b'*' {
            depth = 1;
            i += 2;
            continue;
        }
        if ch == b'"' {
            in_str = true;
            out.push('"');
            i += 1;
            continue;
        }
        let rest = &text[i..];
        let c = rest.chars().next().unwrap_or('\0');
        out.push(c);
        i += c.len_utf8();
    }
    out
}

/// Strips Lean 4 `-- ...` and nested `/- ... -/` comments while preserving newlines.
pub fn strip_lean_comments(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    let mut depth = 0usize;
    while i < bytes.len() {
        let ch = bytes[i];
        let nxt = bytes.get(i + 1).copied().unwrap_or(0);
        if depth > 0 {
            if ch == b'/' && nxt == b'-' {
                depth += 1;
                i += 2;
            } else if ch == b'-' && nxt == b'/' {
                depth -= 1;
                i += 2;
            } else if ch == b'\n' {
                out.push('\n');
                i += 1;
            } else {
                i += 1;
            }
            continue;
        }
        if ch == b'-' && nxt == b'-' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if ch == b'/' && nxt == b'-' {
            depth = 1;
            i += 2;
            continue;
        }
        let rest = &text[i..];
        let c = rest.chars().next().unwrap_or('\0');
        out.push(c);
        i += c.len_utf8();
    }
    out
}

/// Strips trailing Rust integer suffixes (`u8`..`u128`, `usize`, `i8`..`i128`, `isize`).
fn strip_int_suffix(tok: &str) -> &str {
    for suf in [
        "usize", "isize", "u128", "i128", "u64", "i64", "u32", "i32", "u16", "i16", "u8", "i8",
    ] {
        if let Some(stem) = tok.strip_suffix(suf)
            && !stem.is_empty()
        {
            return stem.trim_end_matches('_');
        }
    }
    tok
}

/// Parses a single integer literal (`0x`, `0b`, `0o`, decimal, underscores, optional suffix).
pub fn parse_int_literal(raw: &str) -> Option<i128> {
    let trimmed = strip_int_suffix(raw.trim());
    let clean: String = trimmed.chars().filter(|c| *c != '_').collect();
    if clean.is_empty() {
        return None;
    }
    if let Some(h) = clean
        .strip_prefix("0x")
        .or_else(|| clean.strip_prefix("0X"))
    {
        i128::from_str_radix(h, 16).ok()
    } else if let Some(b) = clean
        .strip_prefix("0b")
        .or_else(|| clean.strip_prefix("0B"))
    {
        i128::from_str_radix(b, 2).ok()
    } else if let Some(o) = clean
        .strip_prefix("0o")
        .or_else(|| clean.strip_prefix("0O"))
    {
        i128::from_str_radix(o, 8).ok()
    } else {
        clean.parse::<i128>().ok()
    }
}

#[derive(Clone, Debug)]
enum ExprTok {
    Num(i128),
    Op(&'static str),
    LParen,
    RParen,
}

fn tokenize_int_expr(expr: &str) -> Option<Vec<ExprTok>> {
    let bytes = expr.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let b = bytes[i];
        if b == b'(' {
            out.push(ExprTok::LParen);
            i += 1;
        } else if b == b')' {
            out.push(ExprTok::RParen);
            i += 1;
        } else if b == b'<' && bytes.get(i + 1) == Some(&b'<') {
            out.push(ExprTok::Op("<<"));
            i += 2;
        } else if b == b'>' && bytes.get(i + 1) == Some(&b'>') {
            out.push(ExprTok::Op(">>"));
            i += 2;
        } else if b == b'+' {
            out.push(ExprTok::Op("+"));
            i += 1;
        } else if b == b'-' {
            out.push(ExprTok::Op("-"));
            i += 1;
        } else if b == b'*' {
            out.push(ExprTok::Op("*"));
            i += 1;
        } else if b.is_ascii_digit() {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let num = parse_int_literal(&expr[start..i])?;
            out.push(ExprTok::Num(num));
        } else {
            return None;
        }
    }
    Some(out)
}

struct ExprParser<'a> {
    toks: &'a [ExprTok],
    pos: usize,
}

impl<'a> ExprParser<'a> {
    fn parse_shift(&mut self) -> Option<i128> {
        let mut lhs = self.parse_add()?;
        while let Some(ExprTok::Op(op @ ("<<" | ">>"))) = self.toks.get(self.pos) {
            self.pos += 1;
            let rhs = self.parse_add()?;
            if !(0..=127).contains(&rhs) {
                return None;
            }
            lhs = if *op == "<<" {
                lhs.checked_shl(rhs as u32)?
            } else {
                lhs.checked_shr(rhs as u32)?
            };
        }
        Some(lhs)
    }

    fn parse_add(&mut self) -> Option<i128> {
        let mut lhs = self.parse_mul()?;
        while let Some(ExprTok::Op(op @ ("+" | "-"))) = self.toks.get(self.pos) {
            self.pos += 1;
            let rhs = self.parse_mul()?;
            lhs = if *op == "+" {
                lhs.checked_add(rhs)?
            } else {
                lhs.checked_sub(rhs)?
            };
        }
        Some(lhs)
    }

    fn parse_mul(&mut self) -> Option<i128> {
        let mut lhs = self.parse_atom()?;
        while let Some(ExprTok::Op("*")) = self.toks.get(self.pos) {
            self.pos += 1;
            let rhs = self.parse_atom()?;
            lhs = lhs.checked_mul(rhs)?;
        }
        Some(lhs)
    }

    fn parse_atom(&mut self) -> Option<i128> {
        match self.toks.get(self.pos)? {
            ExprTok::Num(n) => {
                self.pos += 1;
                Some(*n)
            }
            ExprTok::Op("-") => {
                self.pos += 1;
                self.parse_atom()?.checked_neg()
            }
            ExprTok::LParen => {
                self.pos += 1;
                let v = self.parse_shift()?;
                match self.toks.get(self.pos)? {
                    ExprTok::RParen => {
                        self.pos += 1;
                        Some(v)
                    }
                    _ => None,
                }
            }
            _ => None,
        }
    }
}

/// Safely evaluates a simple constant integer expression (shifts, `+`, `-`, `*`, parens).
pub fn eval_int_expr(expr: &str) -> Option<i128> {
    let toks = tokenize_int_expr(expr)?;
    if toks.is_empty() {
        return None;
    }
    let mut p = ExprParser {
        toks: &toks,
        pos: 0,
    };
    let v = p.parse_shift()?;
    if p.pos == toks.len() { Some(v) } else { None }
}

/// Returns `true` if `b` is a Rust identifier character (`[A-Za-z0-9_]`).
pub const fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Counts exact identifier-boundary occurrences of `needle` inside `haystack`.
pub fn count_word(haystack: &str, needle: &str) -> usize {
    if needle.is_empty() {
        return 0;
    }
    let hb = haystack.as_bytes();
    let nb = needle.as_bytes();
    let mut count = 0usize;
    let mut i = 0usize;
    while i + nb.len() <= hb.len() {
        if &hb[i..i + nb.len()] == nb {
            let left_ok = i == 0 || !is_ident_byte(hb[i - 1]);
            let right_ok = i + nb.len() == hb.len() || !is_ident_byte(hb[i + nb.len()]);
            if left_ok && right_ok {
                count += 1;
                i += nb.len();
                continue;
            }
        }
        i += 1;
    }
    count
}

//! Pure-Rust replacement for `scripts/proof-ratchet.sh` + `proof-ratchet-scan.awk`
//! (zero `jq`, `awk`, or Python dependencies).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::json::{JsonValue, compare_nonneg_decimals, parse_json};
use crate::lexer::is_ident_byte;

/// Measured proof counts across all `.rs` files in the workspace.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProofCounts {
    /// Count of `proof fn` definitions.
    pub verus_proof_fns: u64,
    /// Count of `#[kani::proof]` / `#[kani::proof_for_contract]` attributes.
    pub kani_harnesses: u64,
    /// Count of `loom::model(` / `loom::model::Builder` invocations.
    pub loom_tests: u64,
    /// Count of cfg-filtered `#[test]` functions run by workflow `cargo miri test` steps.
    pub miri_tests: u64,
    /// Count of runnable doc-test fences covered by non-`--lib` workflow `cargo miri test` steps.
    pub miri_doctests: u64,
}

/// One grouped proof escape site `(kind, file, code)`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct EscapeKey {
    /// Escape category (e.g. `kani::assume`, `verus::admit`, `verus::external_body`).
    pub kind: String,
    /// Repository-relative file path.
    pub file: String,
    /// Normalized statement or attribute text.
    pub code: String,
}

/// Aggregated proof-escape occurrences for a single `(kind, file, code)`.
#[derive(Clone, Debug, Default)]
pub struct EscapeSite {
    /// Number of occurrences in the file.
    pub count: u64,
    /// Source line numbers where the escape appeared.
    pub lines: Vec<usize>,
}

/// Full scan output including counts and detected escape sites.
#[derive(Clone, Debug, Default)]
pub struct ScanReport {
    /// Monotonic proof counts.
    pub counts: ProofCounts,
    /// Grouped escape sites found across the workspace.
    pub escapes: BTreeMap<EscapeKey, EscapeSite>,
}

const KANI_ESCAPES: &[&str] = &["assume", "stub", "stub_verified", "any_where"];
const KANI_LEAVES: &[&str] = &[
    "assume",
    "stub",
    "stub_verified",
    "any_where",
    "proof",
    "proof_for_contract",
];

fn verus_spec_kw() -> String {
    ["assume", "_specification"].concat()
}

fn is_verus_escape(leaf: &str) -> bool {
    matches!(leaf, "assume" | "admit") || leaf == verus_spec_kw()
}

fn is_verus_leaf(leaf: &str) -> bool {
    is_verus_escape(leaf)
}

fn collect_rs(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| e.to_string())?
        .filter_map(|e| e.ok().map(|x| x.path()))
        .collect();
    entries.sort();
    for p in entries {
        let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if p.is_dir() {
            if name == "target" || name.starts_with('.') {
                continue;
            }
            collect_rs(&p, out)?;
        } else if p.is_file() && name.ends_with(".rs") {
            out.push(p);
        }
    }
    Ok(())
}

/// Cleans one line of comments and literals, keeping state across lines like `proof-ratchet-scan.awk`.
struct LineCleaner {
    in_block: usize,
    in_str: bool,
    raw_hashes: Option<usize>,
}

impl LineCleaner {
    fn new() -> Self {
        Self {
            in_block: 0,
            in_str: false,
            raw_hashes: None,
        }
    }

    fn clean_line(&mut self, line: &str) -> String {
        let bytes = line.as_bytes();
        let n = bytes.len();
        let mut i = 0usize;
        let mut out = String::with_capacity(n);
        let mut str_start: Option<usize> = None;

        while i < n {
            if self.in_block > 0 {
                if i + 1 < n && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    self.in_block -= 1;
                    i += 2;
                    if self.in_block == 0 {
                        out.push(' ');
                    }
                } else if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    self.in_block += 1;
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
            if self.in_str {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    self.in_str = false;
                    if let Some(s0) = str_start.take() {
                        let inner = &line[s0..i];
                        if !inner.is_empty()
                            && inner.bytes().all(|b| {
                                b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')
                            })
                        {
                            out.push_str(inner);
                        }
                    }
                    out.push('"');
                }
                i += 1;
                continue;
            }
            if let Some(hashes) = self.raw_hashes {
                if bytes[i] == b'"' {
                    let mut ok = true;
                    for h in 0..hashes {
                        if i + 1 + h >= n || bytes[i + 1 + h] != b'#' {
                            ok = false;
                            break;
                        }
                    }
                    if ok {
                        i += 1 + hashes;
                        self.raw_hashes = None;
                        out.push('"');
                        continue;
                    }
                }
                i += 1;
                continue;
            }
            if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'/' {
                break;
            }
            if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                self.in_block = 1;
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                self.in_str = true;
                out.push('"');
                i += 1;
                str_start = Some(i);
                continue;
            }
            if (bytes[i] == b'r' || bytes[i] == b'b') && (i == 0 || !is_ident_byte(bytes[i - 1])) {
                let mut k = i;
                if bytes[k] == b'b' {
                    k += 1;
                }
                if k < n && bytes[k] == b'r' {
                    k += 1;
                    let mut h = 0usize;
                    while k < n && bytes[k] == b'#' {
                        h += 1;
                        k += 1;
                    }
                    if k < n && bytes[k] == b'"' {
                        self.raw_hashes = Some(h);
                        out.push('"');
                        i = k + 1;
                        continue;
                    }
                }
            }
            if bytes[i] == b'\'' {
                if i + 1 < n && bytes[i + 1] == b'\\' {
                    let mut j = i + 2;
                    let lim = n.min(i + 14);
                    while j < lim && bytes[j] != b'\'' {
                        j += 1;
                    }
                    if j < n && bytes[j] == b'\'' {
                        out.push_str("''");
                        i = j + 1;
                        continue;
                    }
                } else if i + 1 < n {
                    let ch_len = line[i + 1..]
                        .chars()
                        .next()
                        .map(|c| c.len_utf8())
                        .unwrap_or(1);
                    if i + 1 + ch_len < n && bytes[i + 1 + ch_len] == b'\'' {
                        out.push_str("''");
                        i = i + 1 + ch_len + 1;
                        continue;
                    }
                }
            }
            let ch = line[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8();
        }
        if self.in_str {
            out.push('"');
        }
        out
    }
}

fn collapse_ws_and_colons(s: &str) -> String {
    let mut collapsed = String::with_capacity(s.len());
    let mut prev_ws = true;
    for ch in s.chars() {
        if ch.is_whitespace() {
            if !prev_ws {
                collapsed.push(' ');
                prev_ws = true;
            }
        } else {
            collapsed.push(ch);
            prev_ws = false;
        }
    }
    let trimmed = collapsed.trim();
    // Drop single spaces immediately around `::`.
    let bytes = trimmed.as_bytes();
    let mut out = String::with_capacity(trimmed.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b' ' && i + 2 < bytes.len() && bytes[i + 1] == b':' && bytes[i + 2] == b':' {
            i += 1;
            continue;
        }
        if i + 2 < bytes.len() && bytes[i] == b':' && bytes[i + 1] == b':' && bytes[i + 2] == b' ' {
            out.push_str("::");
            i += 3;
            continue;
        }
        let ch = trimmed[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out.trim().to_string()
}

fn normalize_attr(raw: &str) -> String {
    let mut s = collapse_ws_and_colons(raw);
    for (pat, rep) in [
        (" (", "("),
        ("( ", "("),
        (" )", ")"),
        (") ", ")"),
        (" [", "["),
        ("[ ", "["),
        (" ]", "]"),
        ("] ", "]"),
        (" ,", ","),
        (" =", "="),
        ("= ", "="),
    ] {
        while s.contains(pat) {
            s = s.replace(pat, rep);
        }
    }
    s = s.replace(", ", ",");
    s = s.replace(',', ", ");
    if let Some(rest) = s.strip_prefix("# !") {
        s = format!("#!{rest}");
    }
    s
}

fn is_path_or_ident_byte(b: u8) -> bool {
    is_ident_byte(b) || b == b'.' || b == b':'
}

fn contains_call(s: &str, name: &str) -> bool {
    let bytes = s.as_bytes();
    let nb = name.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = s[start..].find(name) {
        let pos = start + rel;
        let left_ok = pos == 0 || !is_path_or_ident_byte(bytes[pos - 1]);
        let after = pos + nb.len();
        let right_ok = if after < bytes.len() && bytes[after] == b'(' {
            true
        } else {
            after + 1 < bytes.len() && bytes[after] == b' ' && bytes[after + 1] == b'('
        };
        if left_ok && right_ok {
            return true;
        }
        start = after;
    }
    false
}

fn contains_qualified_call(s: &str, prefix: &str, name: &str) -> bool {
    let pat = format!("{prefix}::{name}");
    let bytes = s.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = s[start..].find(&pat) {
        let pos = start + rel;
        let after = pos + pat.len();
        let right_ok = if after < bytes.len() && bytes[after] == b'(' {
            true
        } else {
            after + 1 < bytes.len() && bytes[after] == b' ' && bytes[after + 1] == b'('
        };
        if right_ok {
            return true;
        }
        start = after;
    }
    false
}

fn contains_token_bound(s: &str, tok: &str) -> bool {
    let bytes = s.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = s[start..].find(tok) {
        let pos = start + rel;
        let left_ok = pos == 0 || !is_ident_byte(bytes[pos - 1]);
        let after = pos + tok.len();
        let right_ok = after >= bytes.len() || !is_ident_byte(bytes[after]);
        if left_ok && right_ok {
            return true;
        }
        start = after;
    }
    false
}

fn contains_path_right_bound(s: &str, pat: &str) -> bool {
    let bytes = s.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = s[start..].find(pat) {
        let pos = start + rel;
        let after = pos + pat.len();
        if after >= bytes.len() || !is_ident_byte(bytes[after]) {
            return true;
        }
        start = after;
    }
    false
}

fn strip_fn_escape_decls(s: &str) -> String {
    let out = s.replace("kani::assume", "");
    out.replace("fn assume", "").replace("fn admit", "")
}

fn strip_pub_prefix(s: &str) -> (bool, &str) {
    let t = s.trim_start();
    if let Some(rest) = t.strip_prefix("pub") {
        let r = rest.trim_start();
        if let Some(after_paren) = r.strip_prefix('(') {
            if let Some(close) = after_paren.find(')') {
                let tail = after_paren[close + 1..].trim_start();
                return (true, tail);
            }
        } else if rest.starts_with(' ') {
            return (true, r);
        }
    }
    (false, t)
}

fn is_use_or_extern_crate(s: &str) -> bool {
    let (_, body) = strip_pub_prefix(s);
    body.starts_with("use ") || body.starts_with("use{") || body.starts_with("extern crate ")
}

#[derive(Default)]
struct FileAliases {
    crate_alias: BTreeMap<String, String>,
    item_alias: BTreeMap<String, String>,
}

impl FileAliases {
    fn is_empty(&self) -> bool {
        self.crate_alias.is_empty() && self.item_alias.is_empty()
    }

    fn unalias(&self, s: &str) -> String {
        if self.is_empty() {
            return s.to_string();
        }
        let mut out = s.to_string();
        for (from, to) in &self.crate_alias {
            out = repath(&out, from, to);
        }
        for (name, target) in &self.item_alias {
            out = replace_item_alias(&out, name, target);
        }
        out
    }

    fn record_use<F>(&mut self, stmt: &str, emit: &mut F)
    where
        F: FnMut(&str, &str),
    {
        let (is_pub, body) = strip_pub_prefix(stmt);
        if let Some(rest) = body.strip_prefix("extern crate ") {
            let clean = rest.trim_end_matches(';').trim();
            self.add_use(clean, is_pub, stmt, emit);
            return;
        }
        let Some(rest) = body.strip_prefix("use") else {
            return;
        };
        let clean = rest.trim().trim_end_matches(';').trim();
        let clean = clean.strip_prefix("::").unwrap_or(clean);
        self.expand_use("", clean, is_pub, stmt, emit);
    }

    fn expand_use<F>(&mut self, prefix: &str, body: &str, is_pub: bool, stmt: &str, emit: &mut F)
    where
        F: FnMut(&str, &str),
    {
        let Some(open) = body.find('{') else {
            let full = format!("{prefix}{body}");
            self.add_use(&full, is_pub, stmt, emit);
            return;
        };
        let head = &body[..open];
        let mut inner = body[open + 1..].trim();
        inner = inner.strip_suffix('}').unwrap_or(inner).trim();
        let bytes = inner.as_bytes();
        let mut depth = 0usize;
        let mut start = 0usize;
        for i in 0..=bytes.len() {
            let c = if i < bytes.len() { bytes[i] } else { b',' };
            if c == b'{' {
                depth += 1;
            } else if c == b'}' {
                depth = depth.saturating_sub(1);
            } else if c == b',' && depth == 0 {
                let seg = inner[start..i].trim();
                if !seg.is_empty() {
                    let next_prefix = format!("{prefix}{head}");
                    self.expand_use(&next_prefix, seg, is_pub, stmt, emit);
                }
                start = i + 1;
            }
        }
    }

    fn add_use<F>(&mut self, path: &str, is_pub: bool, stmt: &str, emit: &mut F)
    where
        F: FnMut(&str, &str),
    {
        let path = path.trim();
        let (raw_target, name) = if let Some(idx) = path.rfind(" as ") {
            let alias = path[idx + 4..].trim();
            if !alias.is_empty() && alias.bytes().all(is_ident_byte) {
                (path[..idx].trim(), alias)
            } else {
                let leaf = path.rsplit("::").next().unwrap_or(path);
                (path, leaf)
            }
        } else {
            let leaf = path.rsplit("::").next().unwrap_or(path);
            (path, leaf)
        };
        let mut target = raw_target
            .strip_prefix("::")
            .unwrap_or(raw_target)
            .strip_suffix("::self")
            .unwrap_or(raw_target.strip_prefix("::").unwrap_or(raw_target))
            .to_string();
        let first = target.split("::").next().unwrap_or("").to_string();
        if let Some(mapped) = self.crate_alias.get(&first) {
            target = format!("{mapped}{}", &target[first.len()..]);
        }
        let first = target.split("::").next().unwrap_or("").to_string();
        if !matches!(
            first.as_str(),
            "kani" | "vstd" | "builtin" | "verus_builtin"
        ) {
            return;
        }
        if target == first {
            if is_pub && first == "kani" {
                emit("kani::reexport", stmt);
            }
            if name != first {
                self.crate_alias.insert(name.to_string(), first);
            }
            return;
        }
        let leaf = target.rsplit("::").next().unwrap_or("");
        if leaf == "*" {
            if first == "kani" {
                if is_pub {
                    emit("kani::reexport", stmt);
                }
                for k in KANI_LEAVES {
                    self.item_alias
                        .insert((*k).to_string(), format!("kani::{k}"));
                }
            }
            return;
        }
        if first == "kani" && KANI_ESCAPES.contains(&leaf) {
            emit(&format!("kani::{leaf}"), stmt);
        } else if first != "kani" && is_verus_escape(leaf) {
            emit(&format!("verus::{leaf}"), stmt);
        }
        if KANI_LEAVES.contains(&leaf) || is_verus_leaf(leaf) {
            self.item_alias.insert(name.to_string(), target);
        }
    }
}

fn repath(s: &str, from: &str, to: &str) -> String {
    let pat = format!("{from}::");
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut start = 0usize;
    while let Some(rel) = s[start..].find(&pat) {
        let pos = start + rel;
        let left_ok = pos == 0 || (!is_ident_byte(bytes[pos - 1]) && bytes[pos - 1] != b':');
        if left_ok {
            out.push_str(&s[start..pos]);
            out.push_str(to);
            out.push_str("::");
        } else {
            out.push_str(&s[start..pos + pat.len()]);
        }
        start = pos + pat.len();
    }
    out.push_str(&s[start..]);
    out
}

fn replace_item_alias(s: &str, name: &str, target: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut start = 0usize;
    while let Some(rel) = s[start..].find(name) {
        let pos = start + rel;
        let after = pos + name.len();
        let left_ok = pos == 0 || !is_path_or_ident_byte(bytes[pos - 1]);
        let right_ok = if after < bytes.len() {
            matches!(bytes[after], b'(' | b']')
                || (bytes[after] == b' '
                    && after + 1 < bytes.len()
                    && matches!(bytes[after + 1], b'(' | b']'))
        } else {
            false
        };
        if left_ok && right_ok {
            out.push_str(&s[start..pos]);
            out.push_str(target);
            start = after;
        } else {
            out.push_str(&s[start..after]);
            start = after;
        }
    }
    out.push_str(&s[start..]);
    out
}

fn check_escapes<F>(s: &str, in_macro: bool, emit: &mut F)
where
    F: FnMut(&str, &str),
{
    if !s.contains("assume")
        && !s.contains("admit")
        && !s.contains("extern")
        && !s.contains("kani")
        && !s.contains("stub")
        && !s.contains("any_where")
    {
        return;
    }
    let v = strip_fn_escape_decls(s);
    if contains_call(&v, "assume")
        || contains_call(&v, "admit")
        || contains_qualified_call(&v, "builtin", "assume")
        || contains_qualified_call(&v, "builtin", "admit")
        || contains_qualified_call(&v, "vstd", "assume")
        || contains_qualified_call(&v, "vstd", "admit")
        || contains_qualified_call(&v, "prelude", "assume")
        || contains_qualified_call(&v, "prelude", "admit")
    {
        let kind = if contains_call(&v, "admit")
            || contains_qualified_call(&v, "builtin", "admit")
            || contains_qualified_call(&v, "vstd", "admit")
            || contains_qualified_call(&v, "prelude", "admit")
        {
            "verus::admit"
        } else {
            "verus::assume"
        };
        emit(kind, s);
    }
    if contains_path_right_bound(s, "verifier::external_body")
        || contains_path_right_bound(s, "verifier(external_body")
    {
        emit("verus::external_body", s);
    } else if contains_path_right_bound(s, "verifier::external")
        || contains_path_right_bound(s, "verifier(external")
    {
        emit("verus::external", s);
    }
    let spec_kw = verus_spec_kw();
    if contains_token_bound(s, &spec_kw) {
        emit(&format!("verus::{spec_kw}"), s);
    }
    if contains_path_right_bound(s, "kani::assume") {
        emit("kani::assume", s);
    }
    if s.contains("kani::stub_verified") {
        emit("kani::stub_verified", s);
    } else if contains_path_right_bound(s, "kani::stub") {
        emit("kani::stub", s);
    }
    if s.contains("kani::any_where") {
        emit("kani::any_where", s);
    }
    check_macro_escapes(s, in_macro, emit);
}

fn has_macro_meta_prefix(s: &str, kw: &str) -> bool {
    let pat = format!("::{kw}");
    let bytes = s.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = s[start..].find(&pat) {
        let pos = start + rel;
        let after = pos + pat.len();
        if after < bytes.len() && is_ident_byte(bytes[after]) {
            start = after;
            continue;
        }
        // Check if preceded by a `$meta` or `$(...)` segment in this path.
        let prefix = &s[..pos];
        if prefix.contains('$') {
            let tail = prefix
                .rsplit(|c: char| {
                    !is_ident_byte(c as u8)
                        && c != ':'
                        && c != '$'
                        && c != '('
                        && c != ')'
                        && c != '+'
                        && c != '*'
                        && c != '?'
                })
                .next()
                .unwrap_or("");
            if tail.contains('$') {
                return true;
            }
        }
        start = after;
    }
    false
}

fn check_macro_escapes<F>(s: &str, in_macro: bool, emit: &mut F)
where
    F: FnMut(&str, &str),
{
    if !s.contains('$') || (!in_macro && !s.contains("macro_rules")) {
        return;
    }
    if has_macro_meta_prefix(s, "admit")
        && !contains_qualified_call(s, "builtin", "admit")
        && !contains_qualified_call(s, "vstd", "admit")
        && !contains_qualified_call(s, "prelude", "admit")
    {
        emit("verus::admit", s);
    }
    if has_macro_meta_prefix(s, "assume") && !contains_path_right_bound(s, "kani::assume") {
        emit("kani::assume", s);
    }
    if has_macro_meta_prefix(s, "stub_verified") && !s.contains("kani::stub_verified") {
        emit("kani::stub_verified", s);
    } else if has_macro_meta_prefix(s, "stub") && !contains_path_right_bound(s, "kani::stub") {
        emit("kani::stub", s);
    }
    if has_macro_meta_prefix(s, "any_where") && !s.contains("kani::any_where") {
        emit("kani::any_where", s);
    }
}

fn count_loom_calls(s: &str) -> u64 {
    let mut n = 0u64;
    let p1 = "loom::model(";
    let p2 = "loom::model::Builder::new(";
    n += s.matches(p1).count() as u64;
    n += s.matches(p2).count() as u64;
    n
}

fn is_attr_start(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b[0] != b'#' {
        return false;
    }
    let mut i = 1usize;
    while i < b.len() && (b[i] == b' ' || b[i] == b'\t') {
        i += 1;
    }
    if i < b.len() && b[i] == b'!' {
        i += 1;
        while i < b.len() && (b[i] == b' ' || b[i] == b'\t') {
            i += 1;
        }
    }
    i < b.len() && b[i] == b'['
}

fn find_matching_bracket(s: &str) -> Option<usize> {
    let mut depth = 0usize;
    let mut seen_open = false;
    for (i, ch) in s.char_indices() {
        if ch == '[' {
            depth += 1;
            seen_open = true;
        } else if ch == ']' && seen_open {
            depth -= 1;
            if depth == 0 {
                return Some(i + 1);
            }
        }
    }
    None
}

fn find_stmt_end(s: &str) -> Option<(usize, char)> {
    let mut paren_or_brack = 0isize;
    for (i, ch) in s.char_indices() {
        match ch {
            '(' | '[' => paren_or_brack += 1,
            ')' | ']' => paren_or_brack -= 1,
            ';' | '{' | '}' if paren_or_brack <= 0 => return Some((i + 1, ch)),
            _ => {}
        }
    }
    None
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CfgVal {
    False,
    True,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CfgBuild {
    Miri,
    Kani,
}

struct CfgParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    build: CfgBuild,
}

impl<'a> CfgParser<'a> {
    fn eval_expr(&mut self) -> CfgVal {
        let start = self.pos;
        if self.pos >= self.bytes.len()
            || !(self.bytes[self.pos].is_ascii_alphabetic() || self.bytes[self.pos] == b'_')
        {
            return CfgVal::Unknown;
        }
        while self.pos < self.bytes.len() && is_ident_byte(self.bytes[self.pos]) {
            self.pos += 1;
        }
        let id = std::str::from_utf8(&self.bytes[start..self.pos]).unwrap_or("");
        if self.bytes.get(self.pos) == Some(&b'=') {
            self.pos += 1;
            if self.bytes.get(self.pos) != Some(&b'"') {
                return CfgVal::Unknown;
            }
            self.pos += 1;
            let vs = self.pos;
            while self.pos < self.bytes.len() && self.bytes[self.pos] != b'"' {
                self.pos += 1;
            }
            if self.pos >= self.bytes.len() {
                return CfgVal::Unknown;
            }
            let val = std::str::from_utf8(&self.bytes[vs..self.pos]).unwrap_or("");
            self.pos += 1;
            return cfg_value(id, val);
        }
        if self.bytes.get(self.pos) != Some(&b'(') {
            return cfg_flag(id, self.build);
        }
        if !matches!(id, "all" | "any" | "not") {
            return CfgVal::Unknown;
        }
        self.pos += 1;
        let mut r = if id == "any" {
            CfgVal::False
        } else {
            CfgVal::True
        };
        while self.pos < self.bytes.len() && self.bytes[self.pos] != b')' {
            let x = self.eval_expr();
            r = match id {
                "not" => match x {
                    CfgVal::True => CfgVal::False,
                    CfgVal::False => CfgVal::True,
                    CfgVal::Unknown => CfgVal::Unknown,
                },
                "all" => match (r, x) {
                    (CfgVal::False, _) | (_, CfgVal::False) => CfgVal::False,
                    (CfgVal::Unknown, _) | (_, CfgVal::Unknown) => CfgVal::Unknown,
                    _ => CfgVal::True,
                },
                _ => match (r, x) {
                    (CfgVal::True, _) | (_, CfgVal::True) => CfgVal::True,
                    (CfgVal::Unknown, _) | (_, CfgVal::Unknown) => CfgVal::Unknown,
                    _ => CfgVal::False,
                },
            };
            if self.bytes.get(self.pos) == Some(&b',') {
                self.pos += 1;
            } else if self.bytes.get(self.pos) != Some(&b')') {
                return CfgVal::Unknown;
            }
        }
        if self.pos < self.bytes.len() {
            self.pos += 1;
        }
        r
    }
}

fn cfg_flag(id: &str, build: CfgBuild) -> CfgVal {
    match id {
        "true" | "unix" | "debug_assertions" => CfgVal::True,
        "false" | "loom" | "doc" | "doctest" | "windows" => CfgVal::False,
        "miri" | "test" => {
            if build == CfgBuild::Miri {
                CfgVal::True
            } else {
                CfgVal::False
            }
        }
        "kani" => {
            if build == CfgBuild::Kani {
                CfgVal::True
            } else {
                CfgVal::False
            }
        }
        _ => CfgVal::Unknown,
    }
}

fn cfg_value(id: &str, val: &str) -> CfgVal {
    if val.is_empty() {
        return CfgVal::Unknown;
    }
    let matched = match id {
        "target_os" => val == "linux",
        "target_arch" => val == "x86_64",
        "target_pointer_width" => val == "64",
        "target_endian" => val == "little",
        _ => return CfgVal::Unknown,
    };
    if matched { CfgVal::True } else { CfgVal::False }
}

fn cfg_eval(pred: &str, build: CfgBuild) -> CfgVal {
    let compact: String = pred.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let mut p = CfgParser {
        bytes: compact.as_bytes(),
        pos: 0,
        build,
    };
    p.eval_expr()
}

fn split_cfg_attr(attr: &str) -> Option<(String, String)> {
    let inner = attr
        .strip_prefix("#[cfg_attr(")
        .or_else(|| attr.strip_prefix("#![cfg_attr("))?
        .strip_suffix(")]")?;
    let mut depth = 0usize;
    let mut split_at = None;
    for (i, ch) in inner.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                split_at = Some(i);
                break;
            }
            _ => {}
        }
    }
    let idx = split_at?;
    let pred = inner[..idx].to_string();
    let rest = format!(",{},", &inner[idx + 1..]);
    Some((pred, rest))
}

fn modpath_of(rel_path: &str) -> (String, bool) {
    if rel_path.contains("/tests/") || rel_path.starts_with("tests/") {
        return (String::new(), true);
    }
    let Some(idx) = rel_path.find("/src/") else {
        if let Some(rest) = rel_path.strip_prefix("src/") {
            return (strip_mod_suffix(rest), false);
        }
        return (String::new(), false);
    };
    (strip_mod_suffix(&rel_path[idx + 5..]), false)
}

fn strip_mod_suffix(sub: &str) -> String {
    let mut s = sub.strip_suffix(".rs").unwrap_or(sub).to_string();
    if let Some(stem) = s.strip_suffix("/mod") {
        s = stem.to_string();
    } else if let Some(stem) = s.strip_suffix("/lib") {
        s = stem.to_string();
    } else if let Some(stem) = s.strip_suffix("/main") {
        s = stem.to_string();
    } else if matches!(s.as_str(), "mod" | "lib" | "main") {
        s.clear();
    }
    s.replace('/', "::")
}

fn join_mod(base: &str, name: &str) -> String {
    if base.is_empty() {
        name.to_string()
    } else {
        format!("{base}::{name}")
    }
}

fn ident_after(s: &str, kw: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let kwb = kw.as_bytes();
    let mut i = 0usize;
    while i + kwb.len() < bytes.len() {
        if &bytes[i..i + kwb.len()] == kwb {
            let left_ok = i == 0 || !is_ident_byte(bytes[i - 1]);
            let after = i + kwb.len();
            if left_ok && bytes.get(after) == Some(&b' ') {
                let start = after + 1;
                let mut end = start;
                while end < bytes.len() && is_ident_byte(bytes[end]) {
                    end += 1;
                }
                if end > start {
                    return Some(s[start..end].to_string());
                }
            }
        }
        i += 1;
    }
    None
}

fn is_mod_decl_stmt(s: &str) -> Option<String> {
    let (_, body) = strip_pub_prefix(s);
    let rest = body.strip_prefix("mod ")?;
    let name_part = rest.strip_suffix(';')?.trim();
    if !name_part.is_empty() && name_part.bytes().all(is_ident_byte) {
        Some(name_part.to_string())
    } else {
        None
    }
}

fn is_mod_open_stmt(s: &str) -> Option<String> {
    let (_, body) = strip_pub_prefix(s);
    let rest = body.strip_prefix("mod ")?;
    let name_part = rest.strip_suffix('{')?.trim();
    if !name_part.is_empty() && name_part.bytes().all(is_ident_byte) {
        Some(name_part.to_string())
    } else {
        None
    }
}

fn is_macro_open_stmt(s: &str) -> Option<String> {
    let body = s.strip_prefix("#[macro_export] ").unwrap_or(s);
    let rest = body.strip_prefix("macro_rules")?;
    let rest = rest.trim_start().strip_prefix('!')?;
    let name_part = rest.trim_start().strip_suffix('{')?.trim();
    if !name_part.is_empty() && name_part.bytes().all(is_ident_byte) {
        Some(name_part.to_string())
    } else {
        None
    }
}

fn extract_macro_calls(s: &str, macro_names: &BTreeSet<String>) -> Vec<String> {
    if macro_names.is_empty() || !s.contains('!') {
        return Vec::new();
    }
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'!' {
            let mut j = i + 1;
            if bytes.get(j) == Some(&b' ') {
                j += 1;
            }
            if matches!(bytes.get(j), Some(b'(' | b'{' | b'[')) {
                let mut start = i;
                while start > 0 && is_ident_byte(bytes[start - 1]) {
                    start -= 1;
                }
                if start < i {
                    let name = &s[start..i];
                    if macro_names.contains(name) {
                        out.push(name.to_string());
                    }
                }
            }
        }
        i += 1;
    }
    out
}

fn is_runnable_doctest_fence(line: &str) -> Option<bool> {
    let t = line.trim_start();
    let after_doc = t
        .strip_prefix("///")
        .or_else(|| t.strip_prefix("//!"))?
        .strip_prefix(' ')
        .unwrap_or_else(|| {
            t.strip_prefix("///")
                .or_else(|| t.strip_prefix("//!"))
                .unwrap_or("")
        });
    if !after_doc.starts_with("```") {
        return None;
    }
    let rest = after_doc.trim_start_matches('`');
    let info: String = rest.chars().filter(|c| *c != ' ' && *c != '\t').collect();
    let mut runs = true;
    for tag in info.split(',') {
        let is_edition = tag
            .strip_prefix("edition")
            .is_some_and(|y| !y.is_empty() && y.bytes().all(|b| b.is_ascii_digit()));
        if !tag.is_empty() && tag != "rust" && tag != "should_panic" && !is_edition {
            runs = false;
            break;
        }
    }
    Some(runs)
}

#[derive(Clone, Debug)]
struct TestItem {
    file: String,
    line: usize,
    path: String,
    integration: bool,
    miri: bool,
}

#[derive(Clone, Debug)]
struct MacroTestItem {
    macro_name: String,
    fn_name: String,
    miri: bool,
}

#[derive(Clone, Debug)]
struct MacroCallItem {
    file: String,
    line: usize,
    macro_name: String,
    path: String,
    integration: bool,
    miri: bool,
}

#[derive(Clone, Debug)]
struct DoctestItem {
    file: String,
    line: usize,
    path: String,
    miri: bool,
}

#[derive(Clone, Debug)]
struct KaniHarnessItem {
    file: String,
    path: String,
}

#[derive(Clone, Debug)]
struct DisabledModItem {
    file: String,
    mod_path: String,
}

#[derive(Default)]
struct ExtraScanData {
    tests: Vec<TestItem>,
    macro_tests: Vec<MacroTestItem>,
    macro_calls: Vec<MacroCallItem>,
    doctests: Vec<DoctestItem>,
    kani_harnesses: Vec<KaniHarnessItem>,
    nomiri_mods: Vec<DisabledModItem>,
    nokani_mods: Vec<DisabledModItem>,
}

fn mod_under(path: &str, mods: &[&str]) -> bool {
    mods.iter().any(|m| {
        path == *m
            || path
                .strip_prefix(m)
                .is_some_and(|rest| rest.starts_with("::"))
    })
}

fn collect_macro_names(files: &[PathBuf]) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for fp in files {
        let Ok(raw) = fs::read_to_string(fp) else {
            continue;
        };
        let mut cursor = raw.as_str();
        while let Some(pos) = cursor.find("macro_rules!") {
            let after = cursor[pos + "macro_rules!".len()..].trim_start();
            let len = after.bytes().take_while(|b| is_ident_byte(*b)).count();
            if len > 0 {
                names.insert(after[..len].to_string());
            }
            cursor = &cursor[pos + "macro_rules!".len()..];
        }
    }
    names
}

fn scan_file_full(
    rel_path: &str,
    raw: &str,
    macro_names: &BTreeSet<String>,
    report: &mut ScanReport,
    extra: &mut ExtraScanData,
) {
    let mut cleaner = LineCleaner::new();
    let mut aliases = FileAliases::default();
    let mut buf = String::new();
    let mut stmt_line = 1usize;
    let mut depth = 0usize;
    let mut in_macro = false;
    let mut macro_name = String::new();
    let mut macro_level = 0usize;
    let mut off_m = false;
    let mut off_m_level = -1isize;
    let mut off_k = false;
    let mut off_k_level = -1isize;
    let mut mod_stack: Vec<(String, usize)> = Vec::new();
    let (file_mod, integration) = modpath_of(rel_path);
    let mut pend_harness = false;
    let mut pend_test = false;
    let mut pend_ignore = false;
    let mut pend_nomiri = false;
    let mut pend_nokani = false;
    let mut in_fence = false;

    let cur_mod = |stack: &[(String, usize)]| -> String {
        let mut p = file_mod.clone();
        for (seg, _) in stack {
            p = join_mod(&p, seg);
        }
        p
    };

    for (idx, line) in raw.lines().enumerate() {
        let lineno = idx + 1;
        if cleaner.in_block == 0
            && !cleaner.in_str
            && cleaner.raw_hashes.is_none()
            && let Some(runs) = is_runnable_doctest_fence(line)
        {
            if in_fence {
                in_fence = false;
            } else {
                in_fence = true;
                if runs {
                    extra.doctests.push(DoctestItem {
                        file: rel_path.to_string(),
                        line: lineno,
                        path: cur_mod(&mod_stack),
                        miri: !off_m,
                    });
                }
            }
        }
        let cleaned = cleaner.clean_line(line);
        if buf.trim().is_empty() {
            stmt_line = lineno;
        }
        buf.push(' ');
        buf.push_str(&cleaned);
        if !cleaned.contains(';')
            && !cleaned.contains('{')
            && !cleaned.contains('}')
            && !cleaned.contains(']')
        {
            continue;
        }
        loop {
            let trimmed_start = buf.trim_start();
            let lead = buf.len() - trimmed_start.len();
            if lead > 0 {
                buf.drain(..lead);
            }
            if buf.is_empty() {
                break;
            }
            if is_attr_start(&buf) {
                let Some(cut) = find_matching_bracket(&buf) else {
                    break;
                };
                let attr_raw = buf[..cut].to_string();
                buf.drain(..cut);
                let attr = normalize_attr(&aliases.unalias(&attr_raw));
                let mut emit = |kind: &str, code: &str| {
                    let key = EscapeKey {
                        kind: kind.to_string(),
                        file: rel_path.to_string(),
                        code: code.to_string(),
                    };
                    let site = report.escapes.entry(key).or_default();
                    site.count += 1;
                    site.lines.push(stmt_line);
                };
                check_escapes(&attr, in_macro, &mut emit);
                if attr.starts_with("#![") {
                    if depth == 0
                        && let Some(inner) = attr
                            .strip_prefix("#![cfg(")
                            .and_then(|s| s.strip_suffix(")]"))
                    {
                        if cfg_eval(inner, CfgBuild::Miri) == CfgVal::False {
                            off_m = true;
                            off_m_level = -1;
                        }
                        if cfg_eval(inner, CfgBuild::Kani) == CfgVal::False {
                            off_k = true;
                            off_k_level = -1;
                        }
                    }
                    stmt_line = lineno;
                    continue;
                }
                if attr.starts_with("#[kani::proof]")
                    || attr.starts_with("#[kani::proof(")
                    || attr.starts_with("#[kani::proof_for_contract]")
                    || attr.starts_with("#[kani::proof_for_contract(")
                {
                    pend_harness = true;
                }
                if attr.starts_with("#[test]")
                    || attr.starts_with("#[test(")
                    || attr.starts_with("#[tokio::test]")
                    || attr.starts_with("#[tokio::test(")
                {
                    pend_test = true;
                }
                if attr.starts_with("#[ignore]")
                    || attr.starts_with("#[ignore(")
                    || attr.starts_with("#[ignore=")
                {
                    pend_ignore = true;
                }
                if let Some(inner) = attr
                    .strip_prefix("#[cfg(")
                    .and_then(|s| s.strip_suffix(")]"))
                {
                    if cfg_eval(inner, CfgBuild::Miri) == CfgVal::False {
                        pend_nomiri = true;
                    }
                    if cfg_eval(inner, CfgBuild::Kani) == CfgVal::False {
                        pend_nokani = true;
                    }
                } else if let Some((pred, ca_rest)) = split_cfg_attr(&attr) {
                    let rest_nospace: String = ca_rest
                        .chars()
                        .filter(|c| !c.is_ascii_whitespace())
                        .collect();
                    if (rest_nospace.contains(",kani::proof,")
                        || rest_nospace.contains(",kani::proof(")
                        || rest_nospace.contains(",kani::proof_for_contract,")
                        || rest_nospace.contains(",kani::proof_for_contract("))
                        && cfg_eval(&pred, CfgBuild::Kani) != CfgVal::False
                    {
                        pend_harness = true;
                    }
                    if (rest_nospace.contains(",ignore,")
                        || rest_nospace.contains(",ignore=")
                        || rest_nospace.contains(",ignore("))
                        && cfg_eval(&pred, CfgBuild::Miri) != CfgVal::False
                    {
                        pend_ignore = true;
                    }
                    if (rest_nospace.contains(",test,")
                        || rest_nospace.contains(",test(")
                        || rest_nospace.contains(",tokio::test,")
                        || rest_nospace.contains(",tokio::test("))
                        && cfg_eval(&pred, CfgBuild::Miri) != CfgVal::False
                    {
                        pend_test = true;
                    }
                }
                stmt_line = lineno;
                continue;
            }
            if is_use_or_extern_crate(&buf) {
                let Some(pos) = buf.find(';') else {
                    break;
                };
                let stmt_raw = buf[..=pos].to_string();
                buf.drain(..=pos);
                let stmt = aliases.unalias(&collapse_ws_and_colons(&stmt_raw));
                let mut emit = |kind: &str, code: &str| {
                    let key = EscapeKey {
                        kind: kind.to_string(),
                        file: rel_path.to_string(),
                        code: code.to_string(),
                    };
                    let site = report.escapes.entry(key).or_default();
                    site.count += 1;
                    site.lines.push(stmt_line);
                };
                aliases.record_use(&stmt, &mut emit);
                check_macro_escapes(&stmt, in_macro, &mut emit);
                pend_harness = false;
                pend_test = false;
                pend_ignore = false;
                pend_nomiri = false;
                pend_nokani = false;
                stmt_line = lineno;
                continue;
            }
            let Some((cut, term)) = find_stmt_end(&buf) else {
                break;
            };
            let stmt_raw = buf[..cut].to_string();
            buf.drain(..cut);
            let stmt = aliases.unalias(&collapse_ws_and_colons(&stmt_raw));
            let mut emit = |kind: &str, code: &str| {
                let key = EscapeKey {
                    kind: kind.to_string(),
                    file: rel_path.to_string(),
                    code: code.to_string(),
                };
                let site = report.escapes.entry(key).or_default();
                site.count += 1;
                site.lines.push(stmt_line);
            };
            check_escapes(&stmt, in_macro, &mut emit);
            if stmt.contains("proof fn ") && contains_token_bound(&stmt, "proof") {
                report.counts.verus_proof_fns += 1;
            }
            report.counts.loom_tests += count_loom_calls(&stmt);

            let depth_before = depth;
            if term != '}' {
                if !in_macro
                    && term == '{'
                    && let Some(mname) = is_macro_open_stmt(&stmt)
                {
                    in_macro = true;
                    macro_name = mname;
                    macro_level = depth_before;
                } else if !in_macro && !macro_names.is_empty() {
                    let cm = cur_mod(&mod_stack);
                    for m in extract_macro_calls(&stmt, macro_names) {
                        extra.macro_calls.push(MacroCallItem {
                            file: rel_path.to_string(),
                            line: stmt_line,
                            macro_name: m,
                            path: cm.clone(),
                            integration,
                            miri: !(off_m || pend_nomiri),
                        });
                    }
                }
                if pend_nomiri {
                    if let Some(mname) = is_mod_decl_stmt(&stmt) {
                        extra.nomiri_mods.push(DisabledModItem {
                            file: rel_path.to_string(),
                            mod_path: join_mod(&cur_mod(&mod_stack), &mname),
                        });
                    } else if !off_m && term == '{' {
                        off_m = true;
                        off_m_level = depth_before as isize;
                    }
                }
                if pend_nokani {
                    if let Some(mname) = is_mod_decl_stmt(&stmt) {
                        extra.nokani_mods.push(DisabledModItem {
                            file: rel_path.to_string(),
                            mod_path: join_mod(&cur_mod(&mod_stack), &mname),
                        });
                    } else if !off_k && term == '{' {
                        off_k = true;
                        off_k_level = depth_before as isize;
                    }
                }
                if term == '{'
                    && let Some(mname) = is_mod_open_stmt(&stmt)
                {
                    mod_stack.push((mname, depth_before));
                }
                if pend_test && let Some(fname) = ident_after(&stmt, "fn") {
                    if in_macro {
                        extra.macro_tests.push(MacroTestItem {
                            macro_name: macro_name.clone(),
                            fn_name: fname,
                            miri: !pend_ignore,
                        });
                    } else {
                        extra.tests.push(TestItem {
                            file: rel_path.to_string(),
                            line: stmt_line,
                            path: join_mod(&cur_mod(&mod_stack), &fname),
                            integration,
                            miri: !(off_m || pend_ignore),
                        });
                    }
                }
                if pend_harness && !off_k && !pend_nokani {
                    extra.kani_harnesses.push(KaniHarnessItem {
                        file: rel_path.to_string(),
                        path: cur_mod(&mod_stack),
                    });
                }
            }
            pend_harness = false;
            pend_test = false;
            pend_ignore = false;
            pend_nomiri = false;
            pend_nokani = false;
            if term == '{' {
                depth += 1;
            } else if term == '}' {
                depth = depth.saturating_sub(1);
                if off_m && (depth as isize) <= off_m_level {
                    off_m = false;
                }
                if off_k && (depth as isize) <= off_k_level {
                    off_k = false;
                }
                if in_macro && depth <= macro_level {
                    in_macro = false;
                }
                while mod_stack.last().is_some_and(|(_, lvl)| depth <= *lvl) {
                    mod_stack.pop();
                }
            }
            stmt_line = lineno;
        }
    }
}

/// Scans a single Rust source file into `report` (public helper for unit tests).
pub fn scan_file_into(rel_path: &str, raw: &str, report: &mut ScanReport) {
    let empty = BTreeSet::new();
    let mut extra = ExtraScanData::default();
    scan_file_full(rel_path, raw, &empty, report, &mut extra);
    report.counts.kani_harnesses += extra.kani_harnesses.len() as u64;
}

struct MiriInvocation {
    lib_only: bool,
    pkgs: Vec<String>,
    skips: Vec<String>,
}

fn parse_miri_plan(repo_root: &Path) -> Vec<MiriInvocation> {
    let wf_dir = repo_root.join(".github").join("workflows");
    let Ok(rd) = fs::read_dir(&wf_dir) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = rd
        .filter_map(|e| e.ok().map(|x| x.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("yml"))
        .collect();
    files.sort();
    let mut plan = Vec::new();
    for wf in files {
        let Ok(text) = fs::read_to_string(&wf) else {
            continue;
        };
        let mut wd = String::new();
        for line in text.lines() {
            let trimmed = line.trim_start();
            if trimmed.starts_with("- name:") || trimmed.starts_with("- uses:") {
                wd.clear();
            }
            if let Some(rest) = trimmed.strip_prefix("working-directory:") {
                wd = rest.trim().to_string();
            }
            if let Some(c_idx) = line.find("cargo")
                && let Some(m_rel) = line[c_idx..].find("miri")
            {
                let after_miri = line[c_idx + m_rel + 4..].trim_start();
                let Some(tail) = after_miri.strip_prefix("test") else {
                    continue;
                };
                if !tail.is_empty() && !tail.starts_with(|c: char| c.is_ascii_whitespace()) {
                    continue;
                }
                let toks: Vec<&str> = tail.split_whitespace().collect();
                let mut pkgs = Vec::new();
                let mut skips = Vec::new();
                let mut lib_only = false;
                let mut after_dd = false;
                let mut i = 0usize;
                while i < toks.len() {
                    if toks[i] == "--" {
                        after_dd = true;
                        i += 1;
                        continue;
                    }
                    if !after_dd && toks[i] == "-p" {
                        if let Some(p) = toks.get(i + 1) {
                            pkgs.push((*p).to_string());
                        }
                        i += 2;
                        continue;
                    }
                    if !after_dd && toks[i] == "--lib" {
                        lib_only = true;
                        i += 1;
                        continue;
                    }
                    if after_dd && toks[i] == "--skip" {
                        if let Some(s) = toks.get(i + 1) {
                            skips.push((*s).to_string());
                        }
                        i += 2;
                        continue;
                    }
                    i += 1;
                }
                if pkgs.is_empty()
                    && !wd.is_empty()
                    && let Some(base) = wd.rsplit('/').next()
                {
                    pkgs.push(base.to_string());
                }
                plan.push(MiriInvocation {
                    lib_only,
                    pkgs,
                    skips,
                });
            }
        }
    }
    plan
}

fn read_crate_pkg_name(crate_dir: &Path) -> Option<String> {
    let text = fs::read_to_string(crate_dir.join("Cargo.toml")).ok()?;
    for line in text.lines() {
        let t = line.trim_start();
        if let Some(rest) = t.strip_prefix("name")
            && let Some(after_eq) = rest.trim_start().strip_prefix('=')
            && let Some(quoted) = after_eq.trim_start().strip_prefix('"')
            && let Some((name, _)) = quoted.split_once('"')
        {
            return Some(name.to_string());
        }
    }
    crate_dir
        .file_name()
        .and_then(|s| s.to_str())
        .map(str::to_string)
}

fn crate_of_file(rel: &str, crate_set: &BTreeSet<String>) -> Option<String> {
    if rel.starts_with("crates/core/elysia-lib/") {
        return Some("crates/core/elysia-lib".to_string());
    }
    if !rel.starts_with("crates/") {
        return None;
    }
    let parts: Vec<&str> = rel.split('/').collect();
    if parts.len() >= 3 {
        let p2 = format!("{}/{}", parts[0], parts[1]);
        if crate_set.contains(&p2) {
            return Some(p2);
        }
    }
    if parts.len() >= 4 {
        let p3 = format!("{}/{}/{}", parts[0], parts[1], parts[2]);
        if crate_set.contains(&p3) {
            return Some(p3);
        }
    }
    None
}

/// Scans all `.rs` files under `repo_root` and computes counts and escape sites.
pub fn scan_repo(repo_root: &Path) -> Result<ScanReport, String> {
    let mut files = Vec::new();
    collect_rs(repo_root, &mut files)?;
    let macro_names = collect_macro_names(&files);
    let mut report = ScanReport::default();
    let mut extra = ExtraScanData::default();
    for fp in files {
        let Ok(raw) = fs::read_to_string(&fp) else {
            continue;
        };
        let rel = fp
            .strip_prefix(repo_root)
            .map_err(|e| e.to_string())?
            .to_string_lossy()
            .replace('\\', "/");
        scan_file_full(&rel, &raw, &macro_names, &mut report, &mut extra);
    }

    let crates = discover_tcb_crates(repo_root);
    let crate_set: BTreeSet<String> = crates.iter().cloned().collect();
    let mut pkg_to_dir: BTreeMap<String, String> = BTreeMap::new();
    let mut has_lib: BTreeSet<String> = BTreeSet::new();
    for c in &crates {
        let dir = repo_root.join(c);
        if let Some(pkg) = read_crate_pkg_name(&dir) {
            pkg_to_dir.insert(pkg, c.clone());
        }
        if dir.join("src").join("lib.rs").is_file() {
            has_lib.insert(c.clone());
        }
    }

    // Filter Kani harnesses by crate-level `#[cfg(not(kani))] mod ...;`.
    let mut nokani_by_crate: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    for m in &extra.nokani_mods {
        if let Some(c) = crate_of_file(&m.file, &crate_set) {
            nokani_by_crate
                .entry(c)
                .or_default()
                .push(m.mod_path.as_str());
        }
    }
    let mut kani_count = 0u64;
    for h in &extra.kani_harnesses {
        let off = crate_of_file(&h.file, &crate_set)
            .and_then(|c| nokani_by_crate.get(&c))
            .is_some_and(|mods| mod_under(&h.path, mods));
        if !off {
            kani_count += 1;
        }
    }
    report.counts.kani_harnesses = kani_count;

    // Expand macro-generated tests and aggregate workflow-covered Miri tests & doctests.
    let mut all_tests = extra.tests;
    for call in &extra.macro_calls {
        for mt in &extra.macro_tests {
            if mt.macro_name == call.macro_name {
                all_tests.push(TestItem {
                    file: call.file.clone(),
                    line: call.line,
                    path: join_mod(&call.path, &mt.fn_name),
                    integration: call.integration,
                    miri: call.miri && mt.miri,
                });
            }
        }
    }

    let plan = parse_miri_plan(repo_root);
    let mut miri_seen = BTreeSet::new();
    let mut doctest_seen = BTreeSet::new();
    for inv in &plan {
        for pkg in &inv.pkgs {
            let dir = pkg_to_dir.get(pkg).cloned().unwrap_or_else(|| {
                if pkg == "elysia-lib" {
                    "crates/core/elysia-lib".to_string()
                } else {
                    format!("crates/{pkg}")
                }
            });
            let prefix = format!("{dir}/");
            let src_prefix = format!("{dir}/src/");
            let tests_prefix = format!("{dir}/tests/");
            let off_mods: Vec<&str> = extra
                .nomiri_mods
                .iter()
                .filter(|m| m.file.starts_with(&prefix))
                .map(|m| m.mod_path.as_str())
                .collect();
            for t in &all_tests {
                if !t.miri {
                    continue;
                }
                let in_src = t.file.starts_with(&src_prefix);
                let in_tests = t.file.starts_with(&tests_prefix) && !inv.lib_only;
                if !in_src && !in_tests {
                    continue;
                }
                if !t.integration && mod_under(&t.path, &off_mods) {
                    continue;
                }
                if inv.skips.iter().any(|s| t.path.contains(s.as_str())) {
                    continue;
                }
                miri_seen.insert(format!("{}:{}:{}", t.file, t.line, t.path));
            }
            if !inv.lib_only && has_lib.contains(&dir) {
                for dt in &extra.doctests {
                    if dt.miri
                        && dt.file.starts_with(&src_prefix)
                        && !mod_under(&dt.path, &off_mods)
                    {
                        doctest_seen.insert(format!("{}:{}", dt.file, dt.line));
                    }
                }
            }
        }
    }
    report.counts.miri_tests = miri_seen.len() as u64;
    report.counts.miri_doctests = doctest_seen.len() as u64;
    Ok(report)
}

/// Scans all `.rs` files under `repo_root` and returns Verus/Kani/Loom counts.
pub fn scan_counts(repo_root: &Path) -> Result<ProofCounts, String> {
    Ok(scan_repo(repo_root)?.counts)
}

/// Validates measured counts and escape sites against `formal/proof-ratchet.json`.
pub fn check_report_against_baseline(
    report: &ScanReport,
    baseline_path: &Path,
) -> Result<(ProofCounts, Vec<String>), String> {
    let raw = fs::read_to_string(baseline_path)
        .map_err(|e| format!("read {}: {e}", baseline_path.display()))?;
    let val = parse_json(&raw)?;
    let root_obj = val
        .as_object()
        .ok_or_else(|| "invalid proof-ratchet.json root".to_string())?;
    let counts = root_obj
        .get("counts")
        .and_then(|c| c.as_object())
        .ok_or_else(|| "missing 'counts' object in proof-ratchet.json".to_string())?;
    let get =
        |k: &str| -> u64 { counts.get(k).and_then(|v| v.as_i64()).unwrap_or(0).max(0) as u64 };
    let cap = ProofCounts {
        verus_proof_fns: get("verus_proof_fns"),
        kani_harnesses: get("kani_harnesses"),
        loom_tests: get("loom_tests"),
        miri_tests: get("miri_tests"),
        miri_doctests: get("miri_doctests"),
    };
    let mut errs = Vec::new();
    let actual = report.counts;
    if actual.verus_proof_fns < cap.verus_proof_fns {
        errs.push(format!(
            "verus_proof_fns regressed: {} < {}",
            actual.verus_proof_fns, cap.verus_proof_fns
        ));
    }
    if actual.kani_harnesses < cap.kani_harnesses {
        errs.push(format!(
            "kani_harnesses regressed: {} < {}",
            actual.kani_harnesses, cap.kani_harnesses
        ));
    }
    if actual.loom_tests < cap.loom_tests {
        errs.push(format!(
            "loom_tests regressed: {} < {}",
            actual.loom_tests, cap.loom_tests
        ));
    }
    if actual.miri_tests < cap.miri_tests {
        errs.push(format!(
            "miri_tests regressed: {} < {}",
            actual.miri_tests, cap.miri_tests
        ));
    }
    if actual.miri_doctests < cap.miri_doctests {
        errs.push(format!(
            "miri_doctests regressed: {} < {}",
            actual.miri_doctests, cap.miri_doctests
        ));
    }

    // Validate every detected escape against `approved_escapes`.
    let mut approved: BTreeMap<EscapeKey, (u64, String)> = BTreeMap::new();
    if let Some(arr) = root_obj.get("approved_escapes").and_then(|v| v.as_array()) {
        for item in arr {
            let Some(obj) = item.as_object() else {
                continue;
            };
            let kind = obj.get("kind").and_then(|v| v.as_str()).unwrap_or("");
            let file = obj.get("file").and_then(|v| v.as_str()).unwrap_or("");
            let code = obj.get("code").and_then(|v| v.as_str()).unwrap_or("");
            let count = obj
                .get("count")
                .and_then(|v| v.as_i64())
                .unwrap_or(0)
                .max(0) as u64;
            let justification = obj
                .get("justification")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            approved.insert(
                EscapeKey {
                    kind: kind.to_string(),
                    file: file.to_string(),
                    code: code.to_string(),
                },
                (count, justification.to_string()),
            );
        }
    }

    let mut seen_approved = BTreeSet::new();
    for (key, site) in &report.escapes {
        let lines_str = site
            .lines
            .iter()
            .map(|l| l.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let Some((allowed_count, justification)) = approved.get(key) else {
            errs.push(format!(
                "unapproved {} in {}:{lines_str}: {}",
                key.kind, key.file, key.code
            ));
            continue;
        };
        seen_approved.insert(key.clone());
        if site.count > *allowed_count {
            errs.push(format!(
                "{} in {} appears {}x, approved {}x (lines {lines_str}): {}",
                key.kind, key.file, site.count, allowed_count, key.code
            ));
        }
        let j_trim = justification.trim();
        if j_trim.is_empty() || j_trim.starts_with("TODO") {
            errs.push(format!(
                "approved {} in {} has no justification: {}",
                key.kind, key.file, key.code
            ));
        }
    }

    let mut notes = Vec::new();
    for (key, (allowed_count, _)) in &approved {
        let present = report
            .escapes
            .get(key)
            .is_some_and(|s| s.count >= *allowed_count);
        if !present && !seen_approved.contains(key) {
            notes.push(format!(
                "approved {} in {} is gone or rarer; drop it from allow-list: {}",
                key.kind, key.file, key.code
            ));
        }
    }

    if !errs.is_empty() {
        for e in &errs {
            eprintln!("FAIL  {e}");
        }
        return Err(format!("proof-ratchet: FAILED ({} error(s))", errs.len()));
    }
    Ok((cap, notes))
}

/// Checks monotonic ratchet counts against `formal/proof-ratchet.json`.
pub fn check_against_baseline(
    actual: ProofCounts,
    baseline_path: &Path,
) -> Result<ProofCounts, String> {
    let report = ScanReport {
        counts: actual,
        escapes: BTreeMap::new(),
    };
    Ok(check_report_against_baseline(&report, baseline_path)?.0)
}

/// Measured `#![forbid(unsafe_code)]` TCB coverage matching `formal/tcb-ratchet.json`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TcbReport {
    /// Total crates under `crates/*`, `crates/*/*`, and `elysia-lib`.
    pub total_crates: usize,
    /// Repository-relative paths of crates with top-level `#![forbid(unsafe_code)]`.
    pub forbid_crates: BTreeSet<String>,
    /// Total source lines under `<crate>/src/` (excluding `fuzz`/`tests`/`benches`/`target`).
    pub total_loc: u64,
    /// Lines attributable to `#![forbid(unsafe_code)]` crates.
    pub forbid_loc: u64,
    /// Crate share in integer tenths of a percent (`945` == `94.5%`).
    pub crate_pct_tenths: u64,
    /// LOC share in integer tenths of a percent (`782` == `78.2%`).
    pub loc_pct_tenths: u64,
}

fn discover_tcb_crates(repo_root: &Path) -> Vec<String> {
    let mut found = BTreeSet::new();
    let crates_dir = repo_root.join("crates");
    if let Ok(rd) = fs::read_dir(&crates_dir) {
        let mut level1: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|x| x.path())).collect();
        level1.sort();
        for dir in level1 {
            if !dir.is_dir() {
                continue;
            }
            if dir.join("Cargo.toml").is_file() && dir.join("src").is_dir() {
                if let Ok(rel) = dir.strip_prefix(repo_root) {
                    found.insert(rel.to_string_lossy().replace('\\', "/"));
                }
            } else if !dir.join("Cargo.toml").is_file()
                && let Ok(sub_rd) = fs::read_dir(&dir)
            {
                let mut level2: Vec<PathBuf> =
                    sub_rd.filter_map(|e| e.ok().map(|x| x.path())).collect();
                level2.sort();
                for sub in level2 {
                    if sub.is_dir()
                        && sub.join("Cargo.toml").is_file()
                        && sub.join("src").is_dir()
                        && let Ok(rel) = sub.strip_prefix(repo_root)
                    {
                        found.insert(rel.to_string_lossy().replace('\\', "/"));
                    }
                }
            }
        }
    }
    let root_lib = repo_root.join("elysia-lib");
    if root_lib.join("Cargo.toml").is_file() && root_lib.join("src").is_dir() {
        found.insert("elysia-lib".to_string());
    }
    found.into_iter().collect()
}

fn lib_rs_forbids_code(raw: &str) -> bool {
    let mut cleaner = LineCleaner::new();
    let needle = ["un", "safe_code"].concat();
    let mut depth = 0usize;
    let mut buf = String::new();
    for line in raw.lines() {
        let cleaned = cleaner.clean_line(line);
        for ch in cleaned.chars() {
            if depth == 0 {
                buf.push(ch);
            }
            if ch == '{' {
                depth += 1;
            } else if ch == '}' {
                depth = depth.saturating_sub(1);
            }
        }
        buf.push(' ');
    }
    let compact: String = buf.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let mut rest = compact.as_str();
    while let Some(pos) = rest.find("#![forbid(") {
        let after = &rest[pos + "#![forbid(".len()..];
        let Some(end) = after.find(')') else {
            break;
        };
        let inner = &after[..end];
        if inner.split(',').any(|tok| tok == needle) {
            return true;
        }
        rest = &after[end + 1..];
    }
    false
}

fn count_src_lines(dir: &Path, root: &Path, out: &mut Vec<(String, u64)>) -> Result<(), String> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| e.to_string())?
        .filter_map(|e| e.ok().map(|x| x.path()))
        .collect();
    entries.sort();
    for p in entries {
        let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if p.is_dir() {
            if matches!(name, "target" | "fuzz" | "tests" | "benches") || name.starts_with('.') {
                continue;
            }
            count_src_lines(&p, root, out)?;
        } else if p.is_file() && name.ends_with(".rs") {
            let Ok(text) = fs::read_to_string(&p) else {
                continue;
            };
            let rel = p
                .strip_prefix(root)
                .map_err(|e| e.to_string())?
                .to_string_lossy()
                .replace('\\', "/");
            if rel.contains("/fuzz/")
                || rel.contains("/tests/")
                || rel.contains("/benches/")
                || rel.contains("/target/")
            {
                continue;
            }
            out.push((rel, text.lines().count() as u64));
        }
    }
    Ok(())
}

/// Measures `#![forbid(unsafe_code)]` crate and LOC coverage under `repo_root`.
pub fn measure_tcb(repo_root: &Path) -> Result<TcbReport, String> {
    let crates = discover_tcb_crates(repo_root);
    let mut forbid_crates = BTreeSet::new();
    let mut total_loc = 0u64;
    let mut forbid_loc = 0u64;

    for rel_crate in &crates {
        let cdir = repo_root.join(rel_crate);
        let lib_rs = cdir.join("src").join("lib.rs");
        let is_forbid = lib_rs.is_file()
            && fs::read_to_string(&lib_rs).is_ok_and(|raw| lib_rs_forbids_code(&raw));
        if is_forbid {
            forbid_crates.insert(rel_crate.clone());
        }
        let mut files = Vec::new();
        count_src_lines(&cdir.join("src"), repo_root, &mut files)?;
        for (rel_file, lines) in files {
            total_loc += lines;
            if is_forbid && (rel_crate != "crates/kernel" || rel_file == "crates/kernel/src/lib.rs")
            {
                forbid_loc += lines;
            }
        }
    }
    let total_crates = crates.len();
    let crate_pct_tenths = if total_crates == 0 {
        0
    } else {
        (forbid_crates.len() as u64 * 1000) / (total_crates as u64)
    };
    let loc_pct_tenths = if total_loc == 0 {
        0
    } else {
        (forbid_loc * 1000) / total_loc
    };
    Ok(TcbReport {
        total_crates,
        forbid_crates,
        total_loc,
        forbid_loc,
        crate_pct_tenths,
        loc_pct_tenths,
    })
}

fn section_pct_decimal(
    root: &BTreeMap<String, JsonValue>,
    section_key: &str,
) -> Result<(u128, u32), String> {
    let val = root
        .get(section_key)
        .and_then(|v| v.as_object())
        .and_then(|o| o.get("pct"))
        .ok_or_else(|| format!("missing '{section_key}.pct' in tcb-ratchet.json"))?;
    val.as_nonneg_decimal()
        .ok_or_else(|| format!("invalid decimal '{section_key}.pct' in tcb-ratchet.json"))
}

fn format_decimal(d: (u128, u32)) -> String {
    let (m, s) = d;
    if s == 0 {
        return m.to_string();
    }
    let pow = 10u128.pow(s);
    let whole = m / pow;
    let frac = m % pow;
    format!("{whole}.{frac:0>width$}", width = s as usize)
}

fn decimal_to_tenths_ceil(d: (u128, u32)) -> u64 {
    let (m, s) = d;
    if s == 0 {
        return (m.saturating_mul(10)).min(u64::MAX as u128) as u64;
    }
    if s == 1 {
        return m.min(u64::MAX as u128) as u64;
    }
    let pow = 10u128.saturating_pow(s - 1);
    m.div_ceil(pow).min(u64::MAX as u128) as u64
}

/// Validates measured TCB coverage against `formal/tcb-ratchet.json` using exact
/// decimal comparisons parsed via [`crate::json::parse_json`].
pub fn check_tcb_against_baseline_exact(
    tcb: &TcbReport,
    tcb_baseline_path: &Path,
) -> Result<((u128, u32), (u128, u32)), String> {
    let raw = fs::read_to_string(tcb_baseline_path)
        .map_err(|e| format!("read {}: {e}", tcb_baseline_path.display()))?;
    let val = parse_json(&raw)?;
    let root = val
        .as_object()
        .ok_or_else(|| "invalid tcb-ratchet.json root".to_string())?;
    let crate_cap = section_pct_decimal(root, "crate_share")?;
    let loc_cap = section_pct_decimal(root, "loc_share")?;
    let crate_actual = (tcb.crate_pct_tenths as u128, 1);
    let loc_actual = (tcb.loc_pct_tenths as u128, 1);
    let mut errs = Vec::new();
    let kw = ["un", "safe_code"].concat();
    if let Some(arr) = root
        .get("crate_share")
        .and_then(|v| v.as_object())
        .and_then(|o| o.get("forbid_crates"))
        .and_then(|v| v.as_array())
    {
        for item in arr {
            if let Some(c) = item.as_str()
                && !tcb.forbid_crates.contains(c)
            {
                errs.push(format!("{c} lost #![forbid({kw})]"));
            }
        }
    }
    if compare_nonneg_decimals(crate_actual, crate_cap) != Some(std::cmp::Ordering::Greater)
        && compare_nonneg_decimals(crate_actual, crate_cap) != Some(std::cmp::Ordering::Equal)
    {
        errs.push(format!(
            "forbid({kw}) crate share fell: {}% -> {}%",
            format_decimal(crate_cap),
            format_decimal(crate_actual)
        ));
    }
    if compare_nonneg_decimals(loc_actual, loc_cap) != Some(std::cmp::Ordering::Greater)
        && compare_nonneg_decimals(loc_actual, loc_cap) != Some(std::cmp::Ordering::Equal)
    {
        errs.push(format!(
            "forbid({kw}) LOC share fell: {}% -> {}%",
            format_decimal(loc_cap),
            format_decimal(loc_actual)
        ));
    }
    if !errs.is_empty() {
        for e in &errs {
            eprintln!("FAIL  {e}");
        }
        return Err(format!("tcb-ratchet: FAILED ({} error(s))", errs.len()));
    }
    Ok((crate_cap, loc_cap))
}

/// Validates measured TCB coverage against `formal/tcb-ratchet.json`.
pub fn check_tcb_against_baseline(
    tcb: &TcbReport,
    tcb_baseline_path: &Path,
) -> Result<(u64, u64), String> {
    let (crate_cap, loc_cap) = check_tcb_against_baseline_exact(tcb, tcb_baseline_path)?;
    Ok((
        decimal_to_tenths_ceil(crate_cap),
        decimal_to_tenths_ceil(loc_cap),
    ))
}

/// Executes the `proof-ratchet` subcommand (zero `jq`/`awk`/`python`).
///
/// Checks `formal/proof-ratchet.json` (`verus_proof_fns`, `kani_harnesses`,
/// `loom_tests`, `miri_tests`, `miri_doctests`, and `approved_escapes`) and
/// `formal/tcb-ratchet.json` (`forbid_crates`, `crate_share.pct`, and
/// `loc_share.pct`).
pub fn run(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let mut json_out = false;
    let mut tcb_baseline = repo_root.join("formal").join("tcb-ratchet.json");
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_out = true,
            "--tcb-baseline" => {
                i += 1;
                tcb_baseline =
                    PathBuf::from(args.get(i).ok_or("missing path after --tcb-baseline")?);
            }
            other => return Err(format!("unknown arg: {other}")),
        }
        i += 1;
    }
    let baseline = repo_root.join("formal").join("proof-ratchet.json");
    let report = scan_repo(repo_root)?;
    let (cap, _notes) = check_report_against_baseline(&report, &baseline)?;
    let tcb = measure_tcb(repo_root)?;
    let (crate_cap, loc_cap) = check_tcb_against_baseline_exact(&tcb, &tcb_baseline)?;
    let actual = report.counts;
    let total_escapes: u64 = report.escapes.values().map(|s| s.count).sum();
    if json_out {
        let mut obj = BTreeMap::new();
        obj.insert("status".to_string(), JsonValue::Str("ok".to_string()));
        obj.insert(
            "verus_proof_fns".to_string(),
            JsonValue::Int(actual.verus_proof_fns as i64),
        );
        obj.insert(
            "kani_harnesses".to_string(),
            JsonValue::Int(actual.kani_harnesses as i64),
        );
        obj.insert(
            "loom_tests".to_string(),
            JsonValue::Int(actual.loom_tests as i64),
        );
        obj.insert(
            "miri_tests".to_string(),
            JsonValue::Int(actual.miri_tests as i64),
        );
        obj.insert(
            "miri_doctests".to_string(),
            JsonValue::Int(actual.miri_doctests as i64),
        );
        obj.insert("escapes".to_string(), JsonValue::Int(total_escapes as i64));
        obj.insert(
            "forbid_crates".to_string(),
            JsonValue::Int(tcb.forbid_crates.len() as i64),
        );
        obj.insert(
            "total_crates".to_string(),
            JsonValue::Int(tcb.total_crates as i64),
        );
        obj.insert(
            "forbid_crate_pct".to_string(),
            JsonValue::Str(format!(
                "{}.{}",
                tcb.crate_pct_tenths / 10,
                tcb.crate_pct_tenths % 10
            )),
        );
        obj.insert(
            "forbid_loc_pct".to_string(),
            JsonValue::Str(format!(
                "{}.{}",
                tcb.loc_pct_tenths / 10,
                tcb.loc_pct_tenths % 10
            )),
        );
        println!("{}", JsonValue::Object(obj).to_pretty_string());
    } else {
        println!(
            "proof-ratchet: OK (verus_proof_fns={}/{}, kani_harnesses={}/{}, loom_tests={}/{}, miri_tests={}/{}, miri_doctests={}/{}, escapes={total_escapes} in {} entries, forbid_crates={}/{} [{}.{}%/{}%], forbid_loc={}/{} [{}.{}%/{}%])",
            actual.verus_proof_fns,
            cap.verus_proof_fns,
            actual.kani_harnesses,
            cap.kani_harnesses,
            actual.loom_tests,
            cap.loom_tests,
            actual.miri_tests,
            cap.miri_tests,
            actual.miri_doctests,
            cap.miri_doctests,
            report.escapes.len(),
            tcb.forbid_crates.len(),
            tcb.total_crates,
            tcb.crate_pct_tenths / 10,
            tcb.crate_pct_tenths % 10,
            format_decimal(crate_cap),
            tcb.forbid_loc,
            tcb.total_loc,
            tcb.loc_pct_tenths / 10,
            tcb.loc_pct_tenths % 10,
            format_decimal(loc_cap)
        );
    }
    Ok(())
}

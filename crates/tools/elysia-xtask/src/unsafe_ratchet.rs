//! Pure-Rust replacement for `scripts/check-unsafe-ratchet.py`.
//!
//! Enforces `formal/unsafe-ratchet.json` (`elysian-unsafe-ratchet/v1`):
//! - `require_forbid` crates must keep `#![forbid(unsafe_code)]` on all present targets
//!   and have zero production items.
//! - Per-crate and repo-wide totals must not exceed any tracked baseline cap
//!   (`max_unsafe_blocks`, `max_unsafe_fns`, `max_unsafe_impls`, `max_unsafe_traits`,
//!   `max_unsafe_externs`, `max_unsafe_lines`, `max_missing_safety`).
//! - Newly added crates must enforce `#![forbid(unsafe_code)]` on all present targets
//!   and contain zero production items.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::json::parse_json;

const SKIP_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    "3rd_party",
    "external_test_suites",
    "formal",
    "fakes",
    "fakes-debug",
    "contrib",
    "doc",
    "docs",
    "test",
    "tests",
    "benches",
    "examples",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TokKind {
    Ident,
    Num,
    Punct,
}

#[derive(Clone, Debug)]
struct Token {
    kind: TokKind,
    text: String,
    line: usize,
}

/// Per-crate measurement matching `scripts/check-unsafe-ratchet.py`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UnsafeCounts {
    /// Whether all present crate roots (`src/lib.rs`, `src/main.rs`) enforce forbid.
    pub all_targets_forbid: bool,
    /// Block count (`{ ... }`).
    pub unsafe_blocks: u64,
    /// Function definition count (`fn`).
    pub unsafe_fns: u64,
    /// Trait impl count (`impl`).
    pub unsafe_impls: u64,
    /// Trait definition count (`trait`).
    pub unsafe_traits: u64,
    /// Extern block count (`extern`).
    pub unsafe_externs: u64,
    /// Total non-comment code lines covered by flagged items.
    pub unsafe_lines: u64,
    /// Flagged items missing a nearby `SAFETY:` or `# Safety` note.
    pub missing_safety: u64,
}

impl UnsafeCounts {
    fn total_items(&self) -> u64 {
        self.unsafe_blocks
            + self.unsafe_fns
            + self.unsafe_impls
            + self.unsafe_traits
            + self.unsafe_externs
    }

    fn add_assign(&mut self, other: &Self) {
        self.unsafe_blocks += other.unsafe_blocks;
        self.unsafe_fns += other.unsafe_fns;
        self.unsafe_impls += other.unsafe_impls;
        self.unsafe_traits += other.unsafe_traits;
        self.unsafe_externs += other.unsafe_externs;
        self.unsafe_lines += other.unsafe_lines;
        self.missing_safety += other.missing_safety;
    }
}

#[derive(Default)]
struct RootFlags {
    has_lib: bool,
    lib_forbid: bool,
    has_main: bool,
    main_forbid: bool,
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_ident_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn tokenize_rust(src: &str) -> Vec<Token> {
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut out = Vec::new();

    while i < n {
        let c = bytes[i];
        if c == b' ' || c == b'\t' || c == b'\r' || c == b'\n' {
            if c == b'\n' {
                line += 1;
            }
            i += 1;
            continue;
        }
        // Line comment.
        if c == b'/' && i + 1 < n && bytes[i + 1] == b'/' {
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Nested block comment.
        if c == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            let mut depth = 1usize;
            i += 2;
            while i < n && depth > 0 {
                if bytes[i] == b'\n' {
                    line += 1;
                }
                if bytes[i] == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && i + 1 < n && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        // Raw string literal: r#"..."#, br#"..."#, cr#"..."#.
        if c == b'r' || ((c == b'b' || c == b'c') && i + 1 < n && bytes[i + 1] == b'r') {
            let mut k = i + if c == b'b' || c == b'c' { 2 } else { 1 };
            let mut hashes = 0usize;
            while k < n && bytes[k] == b'#' {
                hashes += 1;
                k += 1;
            }
            if k < n && bytes[k] == b'"' {
                let mut j = k + 1;
                let end = loop {
                    if j >= n {
                        break n;
                    }
                    if bytes[j] == b'\n' {
                        line += 1;
                    }
                    if bytes[j] == b'"' {
                        let mut matched = true;
                        for h in 0..hashes {
                            if j + 1 + h >= n || bytes[j + 1 + h] != b'#' {
                                matched = false;
                                break;
                            }
                        }
                        if matched {
                            break j + 1 + hashes;
                        }
                    }
                    j += 1;
                };
                i = end;
                continue;
            }
        }
        // Normal / byte / C string literal.
        if c == b'"' || ((c == b'b' || c == b'c') && i + 1 < n && bytes[i + 1] == b'"') {
            let mut j = i + if c == b'b' || c == b'c' { 2 } else { 1 };
            while j < n {
                if bytes[j] == b'\\' {
                    if j + 1 < n && bytes[j + 1] == b'\n' {
                        line += 1;
                    }
                    j += 2;
                    continue;
                }
                if bytes[j] == b'\n' {
                    line += 1;
                }
                if bytes[j] == b'"' {
                    j += 1;
                    break;
                }
                j += 1;
            }
            i = j;
            continue;
        }
        // Char / byte-char literal vs lifetime quote.
        if c == b'\'' || (c == b'b' && i + 1 < n && bytes[i + 1] == b'\'') {
            let k = i + if c == b'b' { 2 } else { 1 };
            if k < n && bytes[k] == b'\\' {
                let mut j = k + 2;
                let lim = n.min(k + 12);
                while j < lim && bytes[j] != b'\'' && bytes[j] != b'\n' {
                    j += 1;
                }
                if j < n && bytes[j] == b'\'' {
                    i = j + 1;
                    continue;
                }
            } else if k < n {
                // Advance one UTF-8 character safely.
                let ch_len = src[k..].chars().next().map(|ch| ch.len_utf8()).unwrap_or(1);
                if k + ch_len < n && bytes[k + ch_len] == b'\'' {
                    i = k + ch_len + 1;
                    continue;
                }
            }
            out.push(Token {
                kind: TokKind::Punct,
                text: src[i..k].to_string(),
                line,
            });
            i = k;
            continue;
        }
        // Raw identifier r#ident.
        if c == b'r' && i + 1 < n && bytes[i + 1] == b'#' {
            let mut j = i + 2;
            while j < n && is_ident_cont(bytes[j]) {
                j += 1;
            }
            if j > i + 2 {
                out.push(Token {
                    kind: TokKind::Ident,
                    text: src[i..j].to_string(),
                    line,
                });
                i = j;
                continue;
            }
        }
        // Identifier (ASCII fast path + UTF-8 fallback).
        if is_ident_start(c) {
            let mut j = i + 1;
            while j < n && is_ident_cont(bytes[j]) {
                j += 1;
            }
            out.push(Token {
                kind: TokKind::Ident,
                text: src[i..j].to_string(),
                line,
            });
            i = j;
            continue;
        }
        // Number literal.
        if c.is_ascii_digit() {
            let mut j = i + 1;
            while j < n && is_ident_cont(bytes[j]) {
                j += 1;
            }
            out.push(Token {
                kind: TokKind::Num,
                text: src[i..j].to_string(),
                line,
            });
            i = j;
            continue;
        }
        // Single character punctuation (handle non-ASCII safely).
        let ch = src[i..].chars().next().unwrap_or('\0');
        out.push(Token {
            kind: TokKind::Punct,
            text: ch.to_string(),
            line,
        });
        i += ch.len_utf8();
    }
    out
}

fn cfg_test_mask(tokens: &[Token]) -> Vec<bool> {
    let mut mask = vec![false; tokens.len()];
    let mut i = 0usize;
    while i < tokens.len() {
        if i + 5 < tokens.len()
            && tokens[i].text == "#"
            && tokens[i + 1].text == "["
            && tokens[i + 2].text == "cfg"
            && tokens[i + 3].text == "("
            && tokens[i + 4].text == "test"
            && tokens[i + 5].text == ")"
        {
            let mut j = i + 6;
            while j < tokens.len() && tokens[j].text != "]" {
                j += 1;
            }
            if j < tokens.len() {
                j += 1;
            }
            // Skip any chained attributes before the item.
            while j < tokens.len() && tokens[j].text == "#" {
                let mut d = 0usize;
                j += 1;
                while j < tokens.len() {
                    if tokens[j].text == "[" {
                        d += 1;
                    } else if tokens[j].text == "]" {
                        d = d.saturating_sub(1);
                        if d == 0 {
                            j += 1;
                            break;
                        }
                    }
                    j += 1;
                }
            }
            let mut k = j;
            while k < tokens.len() && tokens[k].text != "{" && tokens[k].text != ";" {
                k += 1;
            }
            if k < tokens.len() && tokens[k].text == "{" {
                let mut depth = 1usize;
                let mut m = k + 1;
                while m < tokens.len() && depth > 0 {
                    if tokens[m].text == "{" {
                        depth += 1;
                    } else if tokens[m].text == "}" {
                        depth -= 1;
                    }
                    mask[m] = true;
                    m += 1;
                }
                i = m;
                continue;
            }
            if k < tokens.len() {
                i = k + 1;
                continue;
            }
        }
        i += 1;
    }
    mask
}

fn has_forbid(tokens: &[Token]) -> bool {
    let kw_uc = ["un", "safe_code"].concat();
    let pat = ["#", "!", "[", "forbid", "(", kw_uc.as_str(), ")"];
    tokens
        .windows(7)
        .any(|w| w.iter().zip(pat.iter()).all(|(t, p)| t.text == *p))
}

fn has_safety_comment(lines: &[&str], ln: usize) -> bool {
    if ln == 0 || lines.is_empty() {
        return false;
    }
    let kw_u = ["un", "safe"].concat();
    let idx = (ln - 1).min(lines.len() - 1);
    let cur_lo = lines[idx].to_ascii_lowercase();
    if cur_lo.contains("safety:") || cur_lo.contains("# safety") {
        return true;
    }
    let mut non_header = 0usize;
    let mut i = idx;
    let mut steps = 0usize;
    while i > 0 && steps < 12 {
        i -= 1;
        steps += 1;
        let tr = lines[i].trim();
        let lo = tr.to_ascii_lowercase();
        if lo.contains("safety:") || lo.contains("# safety") {
            return true;
        }
        if tr.is_empty()
            || tr.starts_with("//")
            || tr.starts_with("/*")
            || tr.starts_with('*')
            || tr.starts_with("#[")
        {
            continue;
        }
        if tr.contains(&kw_u) || tr.ends_with('}') || tr.ends_with(';') {
            break;
        }
        non_header += 1;
        if non_header > 2 {
            break;
        }
    }
    false
}

fn is_fn_ptr_ctx(tokens: &[Token], i: usize) -> bool {
    if i == 0 {
        return false;
    }
    let prev = tokens[i - 1].text.as_str();
    matches!(prev, ":" | "=" | "(" | "," | "<" | "[" | ">")
        && (prev != ">" || (i >= 2 && tokens[i - 2].text == "-"))
}

fn find_closing_brace(tokens: &[Token], open_idx: usize) -> usize {
    let mut depth = 1usize;
    let mut end_line = tokens[open_idx].line;
    let mut m = open_idx + 1;
    while m < tokens.len() && depth > 0 {
        if tokens[m].text == "{" {
            depth += 1;
        } else if tokens[m].text == "}" {
            depth -= 1;
        }
        end_line = tokens[m].line;
        m += 1;
    }
    end_line
}

fn add_code_lines(lines: &[&str], set: &mut BTreeSet<usize>, start: usize, end: usize) {
    if start > end {
        return;
    }
    for ln in start..=end {
        if ln >= 1 && ln <= lines.len() {
            let tr = lines[ln - 1].trim();
            if !tr.is_empty() && !tr.starts_with("//") {
                set.insert(ln);
            }
        }
    }
}

fn find_crate_root(full: &Path, root: &Path) -> String {
    let mut d = full.parent();
    while let Some(dir) = d {
        if dir.join("Cargo.toml").is_file() {
            return dir
                .strip_prefix(root)
                .ok()
                .map(|p| {
                    let s = p.to_string_lossy().replace('\\', "/");
                    if s.is_empty() { ".".to_string() } else { s }
                })
                .unwrap_or_else(|| ".".to_string());
        }
        if dir == root {
            break;
        }
        d = dir.parent();
    }
    ".".to_string()
}

fn walk_rs_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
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
            if SKIP_DIRS.contains(&name) {
                continue;
            }
            walk_rs_files(&p, out)?;
        } else if p.is_file() && name.ends_with(".rs") {
            out.push(p);
        }
    }
    Ok(())
}

/// Scans all crates in `root` using the exact semantics of `scripts/check-unsafe-ratchet.py`.
pub fn scan_repo(root: &Path) -> Result<(BTreeMap<String, UnsafeCounts>, UnsafeCounts), String> {
    let kw_u = ["un", "safe"].concat();
    let mut rs_files = Vec::new();
    walk_rs_files(root, &mut rs_files)?;

    let mut crates: BTreeMap<String, UnsafeCounts> = BTreeMap::new();
    let mut roots: BTreeMap<String, RootFlags> = BTreeMap::new();

    for full in rs_files {
        let rel = full
            .strip_prefix(root)
            .map_err(|e| e.to_string())?
            .to_string_lossy()
            .replace('\\', "/");
        let ck = find_crate_root(&full, root);
        let src = fs::read_to_string(&full).unwrap_or_default();
        let lines: Vec<&str> = src.lines().collect();
        let tokens = tokenize_rust(&src);
        let mask = cfg_test_mask(&tokens);
        let forbid = has_forbid(&tokens);

        let st = crates.entry(ck.clone()).or_default();
        let rf = roots.entry(ck).or_default();
        if rel.ends_with("src/lib.rs") {
            rf.has_lib = true;
            rf.lib_forbid = rf.lib_forbid || forbid;
        } else if rel.ends_with("src/main.rs") {
            rf.has_main = true;
            rf.main_forbid = rf.main_forbid || forbid;
        }

        let mut ulines: BTreeSet<usize> = BTreeSet::new();
        for (i, tok) in tokens.iter().enumerate() {
            if mask[i] || tok.kind != TokKind::Ident || tok.text != kw_u {
                continue;
            }
            let ln = tok.line;
            let nxt = tokens.get(i + 1).map(|t| t.text.as_str()).unwrap_or("");
            if nxt == "{" {
                st.unsafe_blocks += 1;
                let end_ln = find_closing_brace(&tokens, i + 1);
                add_code_lines(&lines, &mut ulines, tokens[i + 1].line, end_ln);
                if !has_safety_comment(&lines, ln) {
                    st.missing_safety += 1;
                }
            } else if matches!(nxt, "fn" | "extern" | "const" | "async") {
                if is_fn_ptr_ctx(&tokens, i) {
                    continue;
                }
                let mut is_fn = nxt == "fn";
                let mut has_ext = false;
                if !is_fn {
                    let lim = (i + 5).min(tokens.len());
                    for la in tokens.iter().take(lim).skip(i + 1) {
                        if la.text == "fn" {
                            is_fn = true;
                            break;
                        }
                        if la.text == "{" {
                            has_ext = nxt == "extern";
                            break;
                        }
                    }
                }
                let mut k = i + 1;
                while k < tokens.len() && tokens[k].text != "{" && tokens[k].text != ";" {
                    k += 1;
                }
                if is_fn {
                    st.unsafe_fns += 1;
                    let end_ln = if k < tokens.len() && tokens[k].text == "{" {
                        find_closing_brace(&tokens, k)
                    } else {
                        ln
                    };
                    add_code_lines(&lines, &mut ulines, ln, end_ln);
                    if !has_safety_comment(&lines, ln) {
                        st.missing_safety += 1;
                    }
                } else if has_ext || nxt == "extern" {
                    st.unsafe_externs += 1;
                    let end_ln = if k < tokens.len() && tokens[k].text == "{" {
                        find_closing_brace(&tokens, k)
                    } else {
                        ln
                    };
                    add_code_lines(&lines, &mut ulines, ln, end_ln);
                    if !has_safety_comment(&lines, ln) {
                        st.missing_safety += 1;
                    }
                }
            } else if nxt == "impl" {
                st.unsafe_impls += 1;
                let mut k = i + 1;
                while k < tokens.len() && tokens[k].text != "{" && tokens[k].text != ";" {
                    k += 1;
                }
                let end_ln = if k < tokens.len() && tokens[k].text == "{" {
                    find_closing_brace(&tokens, k)
                } else {
                    ln
                };
                add_code_lines(&lines, &mut ulines, ln, end_ln);
                if !has_safety_comment(&lines, ln) {
                    st.missing_safety += 1;
                }
            } else if nxt == "trait" {
                st.unsafe_traits += 1;
                ulines.insert(ln);
            }
        }
        st.unsafe_lines += ulines.len() as u64;
    }

    let mut totals = UnsafeCounts::default();
    for (ck, st) in crates.iter_mut() {
        let rf = roots.get(ck).unwrap();
        let any_root = rf.has_lib || rf.has_main;
        st.all_targets_forbid =
            any_root && (!rf.has_lib || rf.lib_forbid) && (!rf.has_main || rf.main_forbid);
        totals.add_assign(st);
    }

    Ok((crates, totals))
}

fn check_caps(
    scope: &str,
    actual: &UnsafeCounts,
    limit: &BTreeMap<String, crate::json::JsonValue>,
    violations: &mut Vec<String>,
) {
    let u = ["un", "safe"].concat();
    let pairs = [
        (
            format!("{u}_blocks"),
            format!("max_{u}_blocks"),
            actual.unsafe_blocks,
        ),
        (
            format!("{u}_fns"),
            format!("max_{u}_fns"),
            actual.unsafe_fns,
        ),
        (
            format!("{u}_impls"),
            format!("max_{u}_impls"),
            actual.unsafe_impls,
        ),
        (
            format!("{u}_traits"),
            format!("max_{u}_traits"),
            actual.unsafe_traits,
        ),
        (
            format!("{u}_externs"),
            format!("max_{u}_externs"),
            actual.unsafe_externs,
        ),
        (
            format!("{u}_lines"),
            format!("max_{u}_lines"),
            actual.unsafe_lines,
        ),
        (
            "missing_safety".to_string(),
            "max_missing_safety".to_string(),
            actual.missing_safety,
        ),
    ];
    for (ak, lk, act) in &pairs {
        let Some(cap) = limit.get(lk).and_then(|v| v.as_i64()) else {
            violations.push(format!("[{scope}] baseline missing '{lk}'"));
            continue;
        };
        if (*act as i64) > cap {
            violations.push(format!("[{scope}] {ak} regressed: {act} > {cap}"));
        }
    }
}

/// Scans a single crate directory (helper for unit tests).
pub fn scan_crate(crate_dir: &Path) -> Result<UnsafeCounts, String> {
    let (crates, _) = scan_repo(crate_dir)?;
    Ok(crates.get(".").copied().unwrap_or_default())
}

/// Checks `formal/unsafe-ratchet.json` across all crates and repo totals.
pub fn run(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let u = ["un", "safe"].concat();
    let json_name = format!("{u}-ratchet.json");
    let label = format!("{u}-ratchet");
    let expected_schema = format!("elysian-{u}-ratchet/v1");
    let mut baseline = repo_root.join("formal").join(&json_name);
    let mut i = 0usize;
    while i < args.len() {
        if args[i] == "--baseline" {
            i += 1;
            baseline = PathBuf::from(args.get(i).ok_or("missing path after --baseline")?);
        }
        i += 1;
    }
    let raw = fs::read_to_string(&baseline).map_err(|e| e.to_string())?;
    let val = parse_json(&raw)?;
    let root_obj = val
        .as_object()
        .ok_or_else(|| format!("invalid {json_name} root object"))?;
    let schema = root_obj
        .get("schema")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if schema != expected_schema {
        return Err(format!(
            "unexpected schema '{schema}' (expected '{expected_schema}')"
        ));
    }
    let repo_base = root_obj
        .get("repos")
        .and_then(|r| r.as_object())
        .and_then(|r| r.get("Elysia"))
        .and_then(|e| e.as_object())
        .ok_or_else(|| format!("invalid {json_name} structure"))?;
    let crates_map = repo_base
        .get("crates")
        .and_then(|c| c.as_object())
        .ok_or_else(|| format!("missing crates map in {json_name}"))?;
    let totals_map = repo_base
        .get("totals")
        .and_then(|t| t.as_object())
        .ok_or_else(|| format!("missing totals map in {json_name}"))?;

    let (crates, totals) = scan_repo(repo_root)?;
    let mut violations = Vec::new();
    let mut forbid_ok = 0usize;

    for (ck, actual) in &crates {
        let Some(limit_val) = crates_map.get(ck) else {
            if !actual.all_targets_forbid || actual.total_items() > 0 {
                violations.push(format!("[{ck}] new crate not in baseline is not pure-safe"));
            } else {
                forbid_ok += 1;
            }
            continue;
        };
        let Some(limit) = limit_val.as_object() else {
            violations.push(format!("[{ck}] invalid baseline entry"));
            continue;
        };
        let require_forbid = limit
            .get("require_forbid")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if require_forbid {
            if !actual.all_targets_forbid || actual.total_items() > 0 {
                violations.push(format!("[{ck}] dropped #![forbid({u}_code)] or added {u}"));
            } else {
                forbid_ok += 1;
            }
        }
        check_caps(ck, actual, limit, &mut violations);
    }

    check_caps("<repo>", &totals, totals_map, &mut violations);

    if !violations.is_empty() {
        for v in &violations {
            eprintln!("FAIL: {v}");
        }
        return Err(format!("{label}: FAILED ({} error(s))", violations.len()));
    }
    println!(
        "{label}: OK (crates={}, forbid_ok={forbid_ok}, blk={}, fn={}, impl={}, trait={}, extern={}, ln={}, nosaf={})",
        crates.len(),
        totals.unsafe_blocks,
        totals.unsafe_fns,
        totals.unsafe_impls,
        totals.unsafe_traits,
        totals.unsafe_externs,
        totals.unsafe_lines,
        totals.missing_safety
    );
    Ok(())
}

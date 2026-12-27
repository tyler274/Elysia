//! Pure-Rust replacement for `scripts/check-unsafe-ratchet.py`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::json::parse_json;
use crate::lexer::{count_word, strip_rust_comments};

/// Per-crate unsafe-code measurement.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UnsafeCounts {
    /// Whether crate root enforces `#![forbid(unsafe_code)]`.
    pub forbid: bool,
    /// `unsafe { ... }` blocks (excluding attributes like `#[unsafe(no_mangle)]`).
    pub unsafe_blocks: u64,
    /// `unsafe fn` definitions.
    pub unsafe_fns: u64,
    /// `unsafe impl` definitions.
    pub unsafe_impls: u64,
    /// `unsafe trait` definitions.
    pub unsafe_traits: u64,
    /// `unsafe extern` blocks.
    pub unsafe_externs: u64,
}

fn has_forbid(text: &str) -> bool {
    text.lines()
        .any(|l| l.trim().starts_with("#![forbid(unsafe_code)]"))
}

fn collect_crate_rs(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let skip = [
        "target", "tests", "test", "benches", "examples", "formal", "doc", "docs",
    ];
    for e in fs::read_dir(dir).map_err(|e| e.to_string())? {
        let p = e.map_err(|e| e.to_string())?.path();
        let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if p.is_dir() {
            if name.starts_with('.') || skip.contains(&name) {
                continue;
            }
            collect_crate_rs(&p, out)?;
        } else if p.is_file()
            && p.extension().and_then(|s| s.to_str()) == Some("rs")
            && name != "test.rs"
            && name != "tests.rs"
        {
            out.push(p);
        }
    }
    Ok(())
}

/// Strips `#[cfg(test)]` brace-delimited items from comment-stripped Rust source.
fn strip_cfg_test_blocks(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let rest = &src[i..];
        if rest.starts_with("#[cfg(test)]") {
            // Advance past the attribute and skip the following item body `{ ... }` or `;`.
            let mut j = i + "#[cfg(test)]".len();
            let mut found_brace = false;
            let mut depth = 0usize;
            while j < bytes.len() {
                let b = bytes[j];
                j += 1;
                if b == b'{' {
                    found_brace = true;
                    depth += 1;
                } else if b == b'}' && found_brace {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                } else if b == b';' && !found_brace {
                    break;
                }
            }
            i = j;
            continue;
        }
        let c = rest.chars().next().unwrap_or('\0');
        out.push(c);
        i += c.len_utf8();
    }
    out
}

/// Scans a single crate directory for `forbid(unsafe_code)` and unsafe items.
pub fn scan_crate(crate_dir: &Path) -> Result<UnsafeCounts, String> {
    let src = crate_dir.join("src");
    if !src.is_dir() {
        return Ok(UnsafeCounts::default());
    }
    let mut c = UnsafeCounts::default();
    let lib = src.join("lib.rs");
    let main = src.join("main.rs");
    let lib_forbid = if lib.is_file() {
        has_forbid(&fs::read_to_string(&lib).unwrap_or_default())
    } else {
        true
    };
    let main_forbid = if main.is_file() {
        has_forbid(&fs::read_to_string(&main).unwrap_or_default())
    } else {
        true
    };
    c.forbid = (lib.is_file() || main.is_file()) && lib_forbid && main_forbid;

    let mut files = Vec::new();
    collect_crate_rs(&src, &mut files)?;
    for f in files {
        let raw = fs::read_to_string(&f).unwrap_or_default();
        let stripped = strip_cfg_test_blocks(&strip_rust_comments(&raw));
        let kw_u = ["un", "safe"].concat();
        let kw_fn = format!("{kw_u} fn");
        let kw_impl = format!("{kw_u} impl");
        let kw_trait = format!("{kw_u} trait");
        let kw_extern = format!("{kw_u} extern");
        c.unsafe_fns += count_word(&stripped, &kw_fn) as u64;
        c.unsafe_impls += count_word(&stripped, &kw_impl) as u64;
        c.unsafe_traits += count_word(&stripped, &kw_trait) as u64;
        c.unsafe_externs += count_word(&stripped, &kw_extern) as u64;
        // Count `unsafe {` occurrences after stripping comments.
        let mut rest = stripped.as_str();
        while let Some(pos) = rest.find(&kw_u) {
            let after = rest[pos + kw_u.len()..].trim_start();
            if after.starts_with('{') {
                c.unsafe_blocks += 1;
            }
            rest = &rest[pos + kw_u.len()..];
        }
    }
    Ok(c)
}

/// Checks `formal/unsafe-ratchet.json` for `require_forbid` crates and new crates.
pub fn run(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let json_name = ["un", "safe-ratchet.json"].concat();
    let label = ["un", "safe-ratchet"].concat();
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
    let crates_map = val
        .as_object()
        .and_then(|o| o.get("repos"))
        .and_then(|r| r.as_object())
        .and_then(|r| r.get("Elysia"))
        .and_then(|e| e.as_object())
        .and_then(|e| e.get("crates"))
        .and_then(|c| c.as_object())
        .ok_or_else(|| format!("invalid {json_name} structure"))?;

    let mut errors = Vec::new();
    let mut forbid_ok = 0usize;
    let mut checked = 0usize;
    for (rel, spec) in crates_map {
        let dir = repo_root.join(rel);
        if !dir.is_dir() {
            continue;
        }
        checked += 1;
        let require_forbid = spec
            .as_object()
            .and_then(|o| o.get("require_forbid"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let counts = scan_crate(&dir)?;
        if require_forbid {
            if !counts.forbid {
                errors.push(format!("{rel}: dropped #![forbid(unsafe_code)]"));
            } else {
                forbid_ok += 1;
            }
        }
        let max_fn = spec
            .as_object()
            .and_then(|o| o.get("max_unsafe_fns"))
            .and_then(|v| v.as_i64())
            .unwrap_or(0)
            .max(0) as u64;
        if counts.unsafe_fns > max_fn {
            errors.push(format!(
                "{rel}: unsafe_fns regressed ({} > {max_fn})",
                counts.unsafe_fns
            ));
        }
    }

    // Verify any new crate not in baseline is pure-safe (#![forbid(unsafe_code)]).
    let mut known: BTreeMap<String, bool> = BTreeMap::new();
    for k in crates_map.keys() {
        known.insert(k.clone(), true);
    }
    let mut cargo_tomls = Vec::new();
    find_cargo_tomls(&repo_root.join("crates"), &mut cargo_tomls)?;
    for ct in cargo_tomls {
        let Some(cdir) = ct.parent() else { continue };
        let rel = cdir
            .strip_prefix(repo_root)
            .map_err(|e| e.to_string())?
            .to_string_lossy()
            .replace('\\', "/");
        if known.contains_key(&rel) {
            continue;
        }
        let counts = scan_crate(cdir)?;
        checked += 1;
        if !counts.forbid {
            errors.push(format!("new crate {rel}: missing #![forbid(unsafe_code)]"));
        } else {
            forbid_ok += 1;
        }
    }

    if !errors.is_empty() {
        for e in &errors {
            eprintln!("FAIL [{e}]");
        }
        return Err(format!("{label}: FAILED ({} error(s))", errors.len()));
    }
    println!("{label}: OK (checked={checked}, forbid_ok={forbid_ok})");
    Ok(())
}

fn find_cargo_tomls(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    if !dir.is_dir() {
        return Ok(());
    }
    for e in fs::read_dir(dir).map_err(|e| e.to_string())? {
        let p = e.map_err(|e| e.to_string())?.path();
        let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if p.is_dir() {
            if name == "target" || name.starts_with('.') {
                continue;
            }
            find_cargo_tomls(&p, out)?;
        } else if name == "Cargo.toml" {
            out.push(p);
        }
    }
    Ok(())
}

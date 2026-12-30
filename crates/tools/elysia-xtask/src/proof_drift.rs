//! Pure-Rust replacement for `scripts/check-proof-drift.py`.
//!
//! Discovers top-level `formal/{verus/*.rs,lean/**/*.lean,proof-manifest.d/*.toml}`,
//! colocated `crates/**/formal/{verus/*.rs,lean/**/*.lean,proof-manifest.toml}`,
//! and unified `crates/**/proofs/{verus/*.rs,lean/**/*.lean,manifest.toml}`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::lexer::{eval_int_expr, is_ident_byte, strip_lean_comments, strip_rust_comments};

const VALID_BINDINGS: &[&str] = &["direct", "extracted", "model-bound"];

/// Parsed manifest entry binding a proof file to target Rust source files.
#[derive(Clone, Debug, Default)]
pub struct ManifestEntry {
    /// Relative path to proof file.
    pub proof: String,
    /// Relative paths to target Rust source files.
    pub targets: Vec<String>,
    /// Rust symbol names expected in at least one target file.
    pub symbols: Vec<String>,
    /// Mirrored integer constants `(NAME, VALUE)`.
    pub constants: BTreeMap<String, i128>,
    /// Binding mode (`direct`, `extracted`, or `model-bound`).
    pub binding: String,
}

/// Summary statistics returned by [`check_drift_with_manifest`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DriftStats {
    /// Total Verus and Lean proof files discovered on disk.
    pub proofs_on_disk: usize,
    /// Total `[[entry]]` records parsed across root and colocated manifests.
    pub manifest_entries: usize,
    /// Total declared Rust item symbols verified.
    pub symbols_checked: usize,
    /// Total mirrored integer constants verified in both proof and target files.
    pub constants_checked: usize,
    /// Entries with empty `targets` (must use `binding = "model-bound"`).
    pub unbound_proofs: usize,
    /// Crate directories under `crates/` missing from root `Cargo.toml` workspace.
    pub orphan_crates: usize,
}

/// Parsed proof manifest aggregate.
#[derive(Clone, Debug, Default)]
pub struct Manifest {
    /// Shrink-only cap on unbound proofs.
    pub max_unbound_proofs: Option<usize>,
    /// Shrink-only cap on orphan crates.
    pub max_orphan_crates: Option<usize>,
    /// All registered proof entries.
    pub entries: Vec<ManifestEntry>,
}

fn strip_toml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_str = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_str = false;
            }
        } else if b == b'"' {
            in_str = true;
        } else if b == b'#' {
            return &line[..i];
        }
        i += 1;
    }
    line
}

fn parse_toml_string_array(raw: &str) -> Result<Vec<String>, String> {
    let s = raw.trim();
    let inner = s
        .strip_prefix('[')
        .and_then(|x| x.strip_suffix(']'))
        .ok_or_else(|| format!("expected TOML array: {s}"))?;
    let mut out = Vec::new();
    let bytes = inner.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] != b'"' {
            return Err(format!("expected quoted string in array: {inner}"));
        }
        i += 1;
        let start = i;
        while i < bytes.len() && bytes[i] != b'"' {
            if bytes[i] == b'\\' {
                i += 2;
            } else {
                i += 1;
            }
        }
        out.push(inner[start..i].to_string());
        if i < bytes.len() {
            i += 1;
        }
    }
    Ok(out)
}

fn parse_toml_inline_ints(raw: &str) -> Result<BTreeMap<String, i128>, String> {
    let s = raw.trim();
    let inner = s
        .strip_prefix('{')
        .and_then(|x| x.strip_suffix('}'))
        .ok_or_else(|| format!("expected TOML inline table: {s}"))?;
    let mut out = BTreeMap::new();
    for part in inner.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        let Some((k, v)) = p.split_once('=') else {
            return Err(format!("invalid inline table pair: {p}"));
        };
        let key = k.trim().trim_matches('"').to_string();
        let val = eval_int_expr(v.trim())
            .ok_or_else(|| format!("invalid integer constant '{key} = {}'", v.trim()))?;
        out.insert(key, val);
    }
    Ok(out)
}

/// Parses a single proof-manifest TOML file or fragment.
///
/// When `allow_ratchet` is `false`, any `[ratchet]` table is rejected so drop-in
/// and colocated fragments cannot weaken `max_unbound_proofs` or `max_orphan_crates`.
pub fn parse_manifest_fragment_with_mode(
    text: &str,
    out: &mut Manifest,
    allow_ratchet: bool,
) -> Result<(), String> {
    enum Sec {
        None,
        Ratchet,
        Entry(ManifestEntry),
        EntryConstants(ManifestEntry),
    }
    let mut sec = Sec::None;
    let flush =
        |sec: &mut Sec, entries: &mut Vec<ManifestEntry>| match std::mem::replace(sec, Sec::None) {
            Sec::Entry(e) | Sec::EntryConstants(e) => entries.push(e),
            Sec::None | Sec::Ratchet => {}
        };

    let raw_lines: Vec<&str> = text.lines().collect();
    let mut idx = 0usize;
    while idx < raw_lines.len() {
        let line = strip_toml_comment(raw_lines[idx]).trim();
        idx += 1;
        if line.is_empty() {
            continue;
        }
        if line == "[ratchet]" {
            if !allow_ratchet {
                return Err("drop-in manifest must not define [ratchet]".to_string());
            }
            flush(&mut sec, &mut out.entries);
            sec = Sec::Ratchet;
            continue;
        }
        if line == "[[entry]]" {
            flush(&mut sec, &mut out.entries);
            sec = Sec::Entry(ManifestEntry::default());
            continue;
        }
        if line == "[entry.constants]" {
            sec = match std::mem::replace(&mut sec, Sec::None) {
                Sec::Entry(e) | Sec::EntryConstants(e) => Sec::EntryConstants(e),
                other => other,
            };
            if !matches!(sec, Sec::EntryConstants(_)) {
                return Err("[entry.constants] appears outside [[entry]]".to_string());
            }
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            flush(&mut sec, &mut out.entries);
            continue;
        }
        let Some((k, v_first)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let mut val = v_first.trim().to_string();
        // Handle multi-line arrays `[ ... ]` or inline tables `{ ... }`.
        if val.starts_with('[') && !val.contains(']') {
            while idx < raw_lines.len() {
                let cont = strip_toml_comment(raw_lines[idx]).trim();
                idx += 1;
                val.push(' ');
                val.push_str(cont);
                if cont.contains(']') {
                    break;
                }
            }
        } else if val.starts_with('{') && !val.contains('}') {
            while idx < raw_lines.len() {
                let cont = strip_toml_comment(raw_lines[idx]).trim();
                idx += 1;
                val.push(' ');
                val.push_str(cont);
                if cont.contains('}') {
                    break;
                }
            }
        }
        match &mut sec {
            Sec::Ratchet => {
                if key == "max_unbound_proofs" {
                    out.max_unbound_proofs = val.trim().parse().ok();
                } else if key == "max_orphan_crates" {
                    out.max_orphan_crates = val.trim().parse().ok();
                }
            }
            Sec::Entry(entry) => match key {
                "proof" => entry.proof = val.trim().trim_matches('"').to_string(),
                "binding" => entry.binding = val.trim().trim_matches('"').to_string(),
                "targets" => entry.targets = parse_toml_string_array(&val)?,
                "symbols" => entry.symbols = parse_toml_string_array(&val)?,
                "constants" => entry.constants = parse_toml_inline_ints(&val)?,
                _ => {}
            },
            Sec::EntryConstants(entry) => {
                let ck = key.trim_matches('"').to_string();
                let cv = eval_int_expr(val.trim())
                    .ok_or_else(|| format!("invalid integer constant '{ck} = {}'", val.trim()))?;
                entry.constants.insert(ck, cv);
            }
            Sec::None => {}
        }
    }
    flush(&mut sec, &mut out.entries);
    Ok(())
}

/// Parses a root proof-manifest TOML file (allows `[ratchet]`).
pub fn parse_manifest_fragment(text: &str, out: &mut Manifest) -> Result<(), String> {
    parse_manifest_fragment_with_mode(text, out, true)
}

/// Discovers all Verus and Lean proof files across top-level `formal/` and colocated `crates/`.
pub fn discover_proofs(repo_root: &Path) -> Result<BTreeSet<String>, String> {
    let mut proofs = BTreeSet::new();
    let top_verus = repo_root.join("formal").join("verus");
    if top_verus.is_dir() {
        for e in fs::read_dir(&top_verus).map_err(|e| e.to_string())? {
            let p = e.map_err(|e| e.to_string())?.path();
            if p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("rs") {
                let rel = p
                    .strip_prefix(repo_root)
                    .map_err(|e| e.to_string())?
                    .to_string_lossy()
                    .replace('\\', "/");
                proofs.insert(rel);
            }
        }
    }
    let top_lean = repo_root.join("formal").join("lean");
    if top_lean.is_dir() {
        walk_ext(repo_root, &top_lean, "lean", &mut proofs)?;
    }
    let crates_dir = repo_root.join("crates");
    if crates_dir.is_dir() {
        walk_colocated_proofs(repo_root, &crates_dir, &mut proofs)?;
    }
    Ok(proofs)
}

fn walk_ext(root: &Path, dir: &Path, ext: &str, out: &mut BTreeSet<String>) -> Result<(), String> {
    for e in fs::read_dir(dir).map_err(|e| e.to_string())? {
        let p = e.map_err(|e| e.to_string())?.path();
        if p.is_dir() {
            walk_ext(root, &p, ext, out)?;
        } else if p.is_file() && p.extension().and_then(|s| s.to_str()) == Some(ext) {
            let rel = p
                .strip_prefix(root)
                .map_err(|e| e.to_string())?
                .to_string_lossy()
                .replace('\\', "/");
            out.insert(rel);
        }
    }
    Ok(())
}

fn walk_colocated_proofs(
    root: &Path,
    dir: &Path,
    out: &mut BTreeSet<String>,
) -> Result<(), String> {
    for e in fs::read_dir(dir).map_err(|e| e.to_string())? {
        let p = e.map_err(|e| e.to_string())?.path();
        let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if p.is_dir() {
            if name == "target" || name.starts_with('.') {
                continue;
            }
            if name == "formal" || name == "proofs" {
                let v = p.join("verus");
                if v.is_dir() {
                    walk_ext(root, &v, "rs", out)?;
                }
                let l = p.join("lean");
                if l.is_dir() {
                    walk_ext(root, &l, "lean", out)?;
                }
                continue;
            }
            if name == "verus"
                && !matches!(
                    p.parent()
                        .and_then(|x| x.file_name())
                        .and_then(|s| s.to_str()),
                    Some("formal" | "proofs")
                )
            {
                // Legacy crates/*/verus/*.rs pattern.
                walk_ext(root, &p, "rs", out)?;
                continue;
            }
            walk_colocated_proofs(root, &p, out)?;
        }
    }
    Ok(())
}

fn walk_colocated_manifests(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    for e in fs::read_dir(dir).map_err(|e| e.to_string())? {
        let p = e.map_err(|e| e.to_string())?.path();
        let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if p.is_dir() {
            if name == "target" || name.starts_with('.') {
                continue;
            }
            if name == "formal" {
                let m = p.join("proof-manifest.toml");
                if m.is_file() {
                    out.push(m);
                }
                continue;
            }
            if name == "proofs" {
                let m = p.join("manifest.toml");
                if m.is_file() {
                    out.push(m);
                }
                continue;
            }
            walk_colocated_manifests(&p, out)?;
        }
    }
    Ok(())
}

fn rust_defines_symbol(stripped: &str, sym: &str) -> bool {
    let kws = [
        "fn",
        "struct",
        "enum",
        "trait",
        "type",
        "const",
        "static",
        "mod",
        "macro_rules!",
    ];
    for line in stripped.lines() {
        let toks: Vec<&str> = line.split_whitespace().collect();
        for w in toks.windows(2) {
            let kw_ok = kws.contains(&w[0]);
            if !kw_ok {
                continue;
            }
            let cand = w[1]
                .split(|c: char| !is_ident_byte(c as u8))
                .next()
                .unwrap_or("");
            if cand == sym {
                return true;
            }
        }
    }
    false
}

fn extract_rust_consts(stripped: &str) -> BTreeMap<String, Vec<i128>> {
    let mut map: BTreeMap<String, Vec<i128>> = BTreeMap::new();
    for stmt in stripped.split(';') {
        let mut cursor = stmt;
        while let Some(pos) = cursor.find("const ") {
            let left_ok = pos == 0 || !is_ident_byte(cursor.as_bytes()[pos - 1]);
            let rest = &cursor[pos + 6..];
            cursor = rest;
            if !left_ok {
                continue;
            }
            let Some((name_ty, rhs)) = rest.split_once('=') else {
                continue;
            };
            let Some((name_raw, _ty)) = name_ty.split_once(':') else {
                continue;
            };
            let name = name_raw.trim().to_string();
            if name.is_empty()
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
            {
                continue;
            }
            if let Some(val) = eval_int_expr(rhs_clean(rhs)) {
                map.entry(name).or_default().push(val);
            }
        }
    }
    map
}

fn extract_lean_consts(stripped: &str) -> BTreeMap<String, Vec<i128>> {
    let mut map: BTreeMap<String, Vec<i128>> = BTreeMap::new();
    for line in stripped.lines() {
        let l = line.trim();
        let Some(pos) = l.find("def ") else {
            continue;
        };
        let rest = &l[pos + 4..];
        let Some((head, rhs)) = rest.split_once(":=") else {
            continue;
        };
        let name = head.split(':').next().unwrap_or("").trim().to_string();
        if name.is_empty() {
            continue;
        }
        if let Some(val) = eval_int_expr(rhs.trim()) {
            map.entry(name).or_default().push(val);
        }
    }
    map
}

fn rhs_clean(rhs: &str) -> &str {
    let s = rhs.trim();
    s.split(" as ").next().unwrap_or(s).trim()
}

fn glob_match(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_p: Option<usize> = None;
    let mut star_t = 0usize;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_p = Some(pi);
            pi += 1;
            star_t = ti;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

fn parse_workspace_lists(root_cargo_text: &str) -> Result<(Vec<String>, Vec<String>), String> {
    let mut in_ws = false;
    let mut members = Vec::new();
    let mut excludes = Vec::new();
    let lines: Vec<&str> = root_cargo_text.lines().collect();
    let mut idx = 0usize;
    while idx < lines.len() {
        let line = strip_toml_comment(lines[idx]).trim();
        idx += 1;
        if line.is_empty() {
            continue;
        }
        if line == "[workspace]" {
            in_ws = true;
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_ws = false;
            continue;
        }
        if !in_ws {
            continue;
        }
        let Some((k, v_first)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        if key != "members" && key != "exclude" {
            continue;
        }
        let mut val = v_first.trim().to_string();
        if val.starts_with('[') && !val.contains(']') {
            while idx < lines.len() {
                let cont = strip_toml_comment(lines[idx]).trim();
                idx += 1;
                val.push(' ');
                val.push_str(cont);
                if cont.contains(']') {
                    break;
                }
            }
        }
        let parsed = parse_toml_string_array(&val)?;
        if key == "members" {
            members = parsed;
        } else {
            excludes = parsed;
        }
    }
    Ok((members, excludes))
}

fn walk_crate_dirs(root: &Path, dir: &Path, out: &mut Vec<String>) -> Result<(), String> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| e.to_string())?
        .filter_map(|e| e.ok().map(|x| x.path()))
        .collect();
    entries.sort();
    for p in entries {
        if !p.is_dir() {
            continue;
        }
        let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if name == "target" || name == ".git" {
            continue;
        }
        if p.join("Cargo.toml").is_file() {
            let rel = p
                .strip_prefix(root)
                .map_err(|e| e.to_string())?
                .to_string_lossy()
                .replace('\\', "/");
            out.push(rel);
        }
        walk_crate_dirs(root, &p, out)?;
    }
    Ok(())
}

/// Returns crate directories under `crates/` missing from root `Cargo.toml` workspace lists.
pub fn discover_orphan_crates(repo_root: &Path) -> Result<Vec<String>, String> {
    let root_cargo = repo_root.join("Cargo.toml");
    let crates_dir = repo_root.join("crates");
    if !root_cargo.is_file() || !crates_dir.is_dir() {
        return Ok(Vec::new());
    }
    let text = fs::read_to_string(&root_cargo)
        .map_err(|e| format!("read {}: {e}", root_cargo.display()))?;
    let (members, excludes) = parse_workspace_lists(&text)?;
    let mut all_crates = Vec::new();
    walk_crate_dirs(repo_root, &crates_dir, &mut all_crates)?;
    let mut orphans = Vec::new();
    for rel in all_crates {
        if members.iter().any(|pat| glob_match(pat, &rel)) {
            continue;
        }
        if excludes.iter().any(|pat| glob_match(pat, &rel)) {
            continue;
        }
        orphans.push(rel);
    }
    orphans.sort();
    Ok(orphans)
}

fn normalize_entry_rel(repo_root: &Path, base_dir: &Path, raw: &str) -> Result<String, String> {
    let raw_path = Path::new(raw);
    if raw_path.is_absolute() {
        return Err(format!("absolute path not allowed in manifest: '{raw}'"));
    }
    let mut parts: Vec<String> = Vec::new();
    let rel_base = base_dir
        .strip_prefix(repo_root)
        .map_err(|_| format!("manifest dir escapes repo root: {}", base_dir.display()))?;
    for comp in rel_base.components().chain(raw_path.components()) {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::Normal(s) => {
                parts.push(s.to_string_lossy().into_owned());
            }
            std::path::Component::ParentDir => {
                if parts.pop().is_none() {
                    return Err(format!("manifest path escapes repo root: '{raw}'"));
                }
            }
            _ => return Err(format!("invalid manifest path component in '{raw}'")),
        }
    }
    if parts.is_empty() {
        return Err(format!("empty normalized manifest path for '{raw}'"));
    }
    let joined = parts.join("/");
    // Reject symlinks (including dangling symlinks) that resolve outside `repo_root`.
    if let Ok(canon_root) = fs::canonicalize(repo_root) {
        let full = repo_root.join(&joined);
        if let Ok(canon_target) = fs::canonicalize(&full) {
            if !canon_target.starts_with(&canon_root) {
                return Err(format!("manifest path escapes repo root: '{raw}'"));
            }
        } else if let Ok(meta) = fs::symlink_metadata(&full)
            && meta.file_type().is_symlink()
        {
            return Err(format!("dangling symlink not allowed in manifest: '{raw}'"));
        }
    }
    Ok(joined)
}

/// Checks proof-to-code drift across `manifest_path` and colocated manifests/proofs.
pub fn check_drift_with_manifest(
    repo_root: &Path,
    manifest_path: &Path,
) -> Result<DriftStats, String> {
    let mut manifest = Manifest::default();
    parse_manifest_fragment(
        &fs::read_to_string(manifest_path)
            .map_err(|e| format!("read {}: {e}", manifest_path.display()))?,
        &mut manifest,
    )?;

    let mut errors = Vec::new();
    if manifest.max_unbound_proofs.is_none() {
        errors.push("ratchet.max_unbound_proofs must be a non-negative integer".to_string());
    }
    if manifest.max_orphan_crates.is_none() {
        errors.push("ratchet.max_orphan_crates must be a non-negative integer".to_string());
    }

    let frag_dir = manifest_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("proof-manifest.d");
    if frag_dir.is_dir() {
        let mut frags: Vec<PathBuf> = fs::read_dir(&frag_dir)
            .map_err(|e| e.to_string())?
            .filter_map(|e| e.ok().map(|x| x.path()))
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("toml"))
            .collect();
        frags.sort();
        for f in frags {
            let txt = fs::read_to_string(&f).map_err(|e| e.to_string())?;
            parse_manifest_fragment_with_mode(&txt, &mut manifest, false)
                .map_err(|e| format!("{}: {e}", f.display()))?;
        }
    }

    let crates_dir = repo_root.join("crates");
    let main_canon = fs::canonicalize(manifest_path).ok();
    if crates_dir.is_dir() {
        let mut coloc = Vec::new();
        walk_colocated_manifests(&crates_dir, &mut coloc)?;
        coloc.sort();
        for f in coloc {
            if main_canon.is_some() && fs::canonicalize(&f).ok() == main_canon {
                continue;
            }
            let txt = fs::read_to_string(&f).map_err(|e| e.to_string())?;
            let is_proofs_manifest = f.file_name().and_then(|s| s.to_str())
                == Some("manifest.toml")
                && f.parent()
                    .and_then(|p| p.file_name())
                    .and_then(|s| s.to_str())
                    == Some("proofs");
            let start_idx = manifest.entries.len();
            parse_manifest_fragment_with_mode(&txt, &mut manifest, false)
                .map_err(|e| format!("{}: {e}", f.display()))?;
            if is_proofs_manifest && let Some(base_dir) = f.parent() {
                for entry in &mut manifest.entries[start_idx..] {
                    if !entry.proof.is_empty() {
                        entry.proof = normalize_entry_rel(repo_root, base_dir, &entry.proof)
                            .map_err(|e| format!("{}: {e}", f.display()))?;
                    }
                    for t in &mut entry.targets {
                        *t = normalize_entry_rel(repo_root, base_dir, t)
                            .map_err(|e| format!("{}: {e}", f.display()))?;
                    }
                }
            }
        }
    }

    let discovered = discover_proofs(repo_root)?;
    let mut seen = BTreeSet::new();
    let mut sym_count = 0usize;
    let mut const_count = 0usize;
    let mut unbound = 0usize;

    for entry in &manifest.entries {
        if entry.proof.is_empty() {
            errors.push("entry missing 'proof'".to_string());
            continue;
        }
        if !seen.insert(entry.proof.clone()) {
            errors.push(format!("duplicate manifest entry for '{}'", entry.proof));
        }
        if !discovered.contains(&entry.proof) {
            errors.push(format!("stale manifest entry '{}'", entry.proof));
            continue;
        }
        if !VALID_BINDINGS.contains(&entry.binding.as_str()) {
            errors.push(format!(
                "{}: invalid binding '{}'",
                entry.proof, entry.binding
            ));
        }
        if entry.targets.is_empty() {
            unbound += 1;
            if entry.binding != "model-bound" {
                errors.push(format!(
                    "{}: unbound entry with empty targets must be model-bound",
                    entry.proof
                ));
            }
            continue;
        }
        let mut target_texts = Vec::new();
        let mut target_consts: BTreeMap<String, Vec<i128>> = BTreeMap::new();
        for t in &entry.targets {
            let tp = repo_root.join(t);
            if !tp.is_file() {
                errors.push(format!("{}: missing target '{}'", entry.proof, t));
                continue;
            }
            let raw = fs::read_to_string(&tp).map_err(|e| e.to_string())?;
            let stripped = strip_rust_comments(&raw);
            for (k, vs) in extract_rust_consts(&stripped) {
                target_consts.entry(k).or_default().extend(vs);
            }
            target_texts.push(stripped);
        }
        for sym in &entry.symbols {
            sym_count += 1;
            if !target_texts.iter().any(|txt| rust_defines_symbol(txt, sym)) {
                errors.push(format!(
                    "{}: symbol '{}' not found in targets {:?}",
                    entry.proof, sym, entry.targets
                ));
            }
        }
        if !entry.constants.is_empty() {
            let p_raw =
                fs::read_to_string(repo_root.join(&entry.proof)).map_err(|e| e.to_string())?;
            let p_consts = if entry.proof.ends_with(".lean") {
                extract_lean_consts(&strip_lean_comments(&p_raw))
            } else {
                extract_rust_consts(&strip_rust_comments(&p_raw))
            };
            for (k, expected) in &entry.constants {
                const_count += 1;
                if !p_consts.get(k).is_some_and(|vs| vs.contains(expected)) {
                    errors.push(format!(
                        "{}: constant '{}' = {} not found in proof",
                        entry.proof, k, expected
                    ));
                }
                if !target_consts.get(k).is_some_and(|vs| vs.contains(expected)) {
                    errors.push(format!(
                        "{}: constant '{}' = {} not found in targets {:?}",
                        entry.proof, k, expected, entry.targets
                    ));
                }
            }
        }
    }

    for p in &discovered {
        if !seen.contains(p) {
            errors.push(format!("unregistered proof file '{p}'"));
        }
    }
    if let Some(cap) = manifest.max_unbound_proofs
        && unbound > cap
    {
        errors.push(format!(
            "unbound proof count {unbound} exceeds ratchet.max_unbound_proofs ({cap})"
        ));
    }

    let orphans = discover_orphan_crates(repo_root)?;
    if let Some(cap) = manifest.max_orphan_crates
        && orphans.len() > cap
    {
        errors.push(format!(
            "orphan crate count {} exceeds ratchet.max_orphan_crates ({cap}): {orphans:?}",
            orphans.len()
        ));
    }

    if !errors.is_empty() {
        for e in errors.iter().take(40) {
            eprintln!("ERROR: {e}");
        }
        return Err(format!("proof-drift: FAILED ({} error(s))", errors.len()));
    }
    Ok(DriftStats {
        proofs_on_disk: discovered.len(),
        manifest_entries: manifest.entries.len(),
        symbols_checked: sym_count,
        constants_checked: const_count,
        unbound_proofs: unbound,
        orphan_crates: orphans.len(),
    })
}

/// Checks proof-to-code drift across top-level and colocated manifests/proofs.
pub fn check_drift(repo_root: &Path) -> Result<(usize, usize, usize, usize), String> {
    let stats = check_drift_with_manifest(
        repo_root,
        &repo_root.join("formal").join("proof-manifest.toml"),
    )?;
    Ok((
        stats.proofs_on_disk,
        stats.manifest_entries,
        stats.symbols_checked,
        stats.constants_checked,
    ))
}

fn run_self_test() -> Result<(), String> {
    let tmp = std::env::temp_dir().join(format!("elysia_xtask_pd_st_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(tmp.join("formal")).map_err(|e| e.to_string())?;
    fs::create_dir_all(tmp.join("crates/demo/src")).map_err(|e| e.to_string())?;
    fs::create_dir_all(tmp.join("crates/demo/proofs/verus")).map_err(|e| e.to_string())?;
    fs::write(
        tmp.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/demo\"]\n",
    )
    .map_err(|e| e.to_string())?;
    fs::write(
        tmp.join("crates/demo/Cargo.toml"),
        "[package]\nname = \"demo\"\n",
    )
    .map_err(|e| e.to_string())?;
    fs::write(
        tmp.join("formal/proof-manifest.toml"),
        "[ratchet]\nmax_unbound_proofs = 0\nmax_orphan_crates = 0\n",
    )
    .map_err(|e| e.to_string())?;
    fs::write(
        tmp.join("crates/demo/src/lib.rs"),
        "pub const DEMO_MAX: usize = 16 as usize;\npub fn demo_fn() {}\n",
    )
    .map_err(|e| e.to_string())?;
    fs::write(
        tmp.join("crates/demo/proofs/verus/d.rs"),
        "pub const DEMO_MAX: usize = 16;\n",
    )
    .map_err(|e| e.to_string())?;
    fs::write(
        tmp.join("crates/demo/proofs/manifest.toml"),
        "[[entry]]\nproof = \"verus/d.rs\"\ntargets = [\"../src/lib.rs\"]\nsymbols = [\"demo_fn\"]\nconstants = { DEMO_MAX = 16 }\nbinding = \"model-bound\"\n",
    )
    .map_err(|e| e.to_string())?;
    let stats = check_drift_with_manifest(&tmp, &tmp.join("formal/proof-manifest.toml"))?;
    if stats.proofs_on_disk != 1 || stats.orphan_crates != 0 || stats.constants_checked != 1 {
        let _ = fs::remove_dir_all(&tmp);
        return Err(format!("self-test FAIL (ok case): {stats:?}"));
    }

    fs::create_dir_all(tmp.join("crates/orphan")).map_err(|e| e.to_string())?;
    fs::write(
        tmp.join("crates/orphan/Cargo.toml"),
        "[package]\nname = \"orphan\"\n",
    )
    .map_err(|e| e.to_string())?;
    let err = check_drift_with_manifest(&tmp, &tmp.join("formal/proof-manifest.toml")).unwrap_err();
    let _ = fs::remove_dir_all(&tmp);
    if !err.contains("proof-drift: FAILED") {
        return Err(format!("self-test FAIL (orphan case): {err}"));
    }
    println!("proof-drift --self-test: PASS");
    Ok(())
}

/// Executes the `proof-drift [--repo-root PATH] [--manifest PATH] [--self-test]` subcommand.
pub fn run(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let mut root = PathBuf::from(repo_root);
    let mut manifest_opt: Option<PathBuf> = None;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--self-test" => return run_self_test(),
            "--repo-root" => {
                i += 1;
                root = PathBuf::from(args.get(i).ok_or("missing path after --repo-root")?);
            }
            "--manifest" => {
                i += 1;
                manifest_opt = Some(PathBuf::from(
                    args.get(i).ok_or("missing path after --manifest")?,
                ));
            }
            other => return Err(format!("unknown arg: {other}")),
        }
        i += 1;
    }
    let manifest_path =
        manifest_opt.unwrap_or_else(|| root.join("formal").join("proof-manifest.toml"));
    let stats = check_drift_with_manifest(&root, &manifest_path)?;
    println!(
        "proof-drift: OK (proofs={}, entries={}, symbols={}, constants={}, unbound={}, orphans={})",
        stats.proofs_on_disk,
        stats.manifest_entries,
        stats.symbols_checked,
        stats.constants_checked,
        stats.unbound_proofs,
        stats.orphan_crates
    );
    Ok(())
}

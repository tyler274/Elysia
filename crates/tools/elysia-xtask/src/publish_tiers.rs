//! Pure-Rust replacement for `scripts/check-publish-tiers.py`.
//!
//! Validates `docs/release/elysia-publish-tiers.toml` against the workspace
//! transitive internal path-dependency closure of `root_crate`:
//! 1. Every transitive internal path dependency is listed in the manifest.
//! 2. Zero cycles and every internal dependency sits in a strictly earlier tier.
//! 3. `crates_io_name` values are unique and prefixed with `elysia`.
//! 4. Declared `total_crates` / `total_tiers` match the manifest entries.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

/// One `[[crate]]` entry parsed from a publish-tier manifest.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ManifestEntry {
    name: String,
    crates_io_name: String,
    tier: Option<i64>,
    internal_deps: Vec<String>,
}

/// Parsed `elysia-publish-tiers/v1` manifest.
#[derive(Clone, Debug, Default)]
struct PublishTierManifest {
    schema: Option<String>,
    root_crate: String,
    total_crates: Option<i64>,
    total_tiers: Option<i64>,
    entries: Vec<ManifestEntry>,
}

/// Minimal metadata parsed from a crate `Cargo.toml`.
#[derive(Clone, Debug, Default)]
struct CrateMeta {
    name: Option<String>,
    deps: Vec<(String, DepSpec)>,
}

#[derive(Clone, Debug, Default)]
struct DepSpec {
    workspace: bool,
    path: Option<String>,
}

fn strip_toml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (i, &b) in bytes.iter().enumerate() {
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                in_single = false;
            }
        } else if b == b'"' {
            in_double = true;
        } else if b == b'\'' {
            in_single = true;
        } else if b == b'#' {
            return &line[..i];
        }
    }
    line
}

fn parse_toml_string(raw: &str) -> Option<String> {
    let s = raw.trim();
    if let Some(rest) = s.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = rest.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                let next = chars.next()?;
                match next {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    other => {
                        out.push('\\');
                        out.push(other);
                    }
                }
            } else if c == '"' {
                return Some(out);
            } else {
                out.push(c);
            }
        }
        None
    } else if let Some(rest) = s.strip_prefix('\'') {
        let (inner, _) = rest.split_once('\'')?;
        Some(inner.to_string())
    } else {
        None
    }
}

fn split_top_level(input: &str, sep: char) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    let mut bracket_depth = 0usize;
    let mut brace_depth = 0usize;
    let mut start = 0usize;

    for (i, c) in input.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if c == '\'' {
                in_single = false;
            }
            continue;
        }
        match c {
            '"' => in_double = true,
            '\'' => in_single = true,
            '[' => bracket_depth += 1,
            ']' => bracket_depth = bracket_depth.saturating_sub(1),
            '{' => brace_depth += 1,
            '}' => brace_depth = brace_depth.saturating_sub(1),
            ch if ch == sep && bracket_depth == 0 && brace_depth == 0 => {
                parts.push(&input[start..i]);
                start = i + c.len_utf8();
            }
            _ => {}
        }
    }
    parts.push(&input[start..]);
    parts
}

fn parse_toml_string_array(raw: &str) -> Result<Vec<String>, String> {
    let s = raw.trim();
    let inner = s
        .strip_prefix('[')
        .and_then(|x| x.strip_suffix(']'))
        .ok_or_else(|| format!("expected TOML string array: {s}"))?;
    let mut out = Vec::new();
    for item in split_top_level(inner, ',') {
        let t = item.trim();
        if t.is_empty() {
            continue;
        }
        let val =
            parse_toml_string(t).ok_or_else(|| format!("expected quoted string in array: {t}"))?;
        out.push(val);
    }
    Ok(out)
}

fn parse_dep_spec(raw: &str) -> DepSpec {
    let s = raw.trim();
    let Some(inner) = s.strip_prefix('{').and_then(|x| x.strip_suffix('}')) else {
        return DepSpec::default();
    };
    let mut spec = DepSpec::default();
    for pair in split_top_level(inner, ',') {
        let p = pair.trim();
        if p.is_empty() {
            continue;
        }
        let Some((k, v)) = p.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        match key {
            "workspace" if val == "true" => spec.workspace = true,
            "path" => spec.path = parse_toml_string(val),
            _ => {}
        }
    }
    spec
}

fn is_dep_section(header: &str) -> bool {
    if header == "[dependencies]" || header == "[build-dependencies]" {
        return true;
    }
    let Some(inner) = header
        .strip_prefix("[target.")
        .and_then(|s| s.strip_suffix(']'))
    else {
        return false;
    };
    inner.ends_with(".dependencies") || inner.ends_with(".build-dependencies")
}

fn parse_crate_meta(text: &str) -> CrateMeta {
    let mut meta = CrateMeta::default();
    let mut section = String::new();
    for raw_line in text.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line.to_string();
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if section == "[package]" && key == "name" {
            meta.name = parse_toml_string(val);
        } else if is_dep_section(&section) {
            let dep_key = parse_toml_string(key).unwrap_or_else(|| key.to_string());
            meta.deps.push((dep_key, parse_dep_spec(val)));
        }
    }
    meta
}

fn parse_workspace_toml(text: &str) -> Result<(Vec<String>, BTreeMap<String, DepSpec>), String> {
    let mut members = Vec::new();
    let mut ws_deps = BTreeMap::new();
    let mut section = String::new();
    let mut pending_members: Option<String> = None;

    for raw_line in text.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if let Some(mut buf) = pending_members.take() {
            if !line.is_empty() {
                buf.push(' ');
                buf.push_str(line);
            }
            if buf.contains(']') {
                members = parse_toml_string_array(&buf)?;
            } else {
                pending_members = Some(buf);
            }
            continue;
        }
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line.to_string();
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if section == "[workspace]" && key == "members" {
            if val.contains(']') {
                members = parse_toml_string_array(val)?;
            } else {
                pending_members = Some(val.to_string());
            }
        } else if section == "[workspace.dependencies]" {
            let dep_key = parse_toml_string(key).unwrap_or_else(|| key.to_string());
            ws_deps.insert(dep_key, parse_dep_spec(val));
        }
    }
    if pending_members.is_some() {
        return Err("unterminated [workspace].members array".to_string());
    }
    Ok((members, ws_deps))
}

fn parse_manifest(text: &str) -> Result<PublishTierManifest, String> {
    let mut manifest = PublishTierManifest {
        root_crate: "elysia".to_string(),
        ..PublishTierManifest::default()
    };
    let mut current: Option<ManifestEntry> = None;
    let mut pending_deps: Option<String> = None;

    for raw_line in text.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if let Some(mut buf) = pending_deps.take() {
            if !line.is_empty() {
                buf.push(' ');
                buf.push_str(line);
            }
            if buf.contains(']') {
                if let Some(entry) = current.as_mut() {
                    entry.internal_deps = parse_toml_string_array(&buf)?;
                }
            } else {
                pending_deps = Some(buf);
            }
            continue;
        }
        if line.is_empty() {
            continue;
        }
        if line == "[[crate]]" {
            if let Some(entry) = current.take() {
                manifest.entries.push(entry);
            }
            current = Some(ManifestEntry::default());
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            if let Some(entry) = current.take() {
                manifest.entries.push(entry);
            }
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if let Some(entry) = current.as_mut() {
            match key {
                "name" => entry.name = parse_toml_string(val).unwrap_or_default(),
                "crates_io_name" => {
                    entry.crates_io_name = parse_toml_string(val).unwrap_or_default();
                }
                "tier" => {
                    entry.tier = val.parse::<i64>().ok();
                }
                "internal_deps" => {
                    if val.contains(']') {
                        entry.internal_deps = parse_toml_string_array(val)?;
                    } else {
                        pending_deps = Some(val.to_string());
                    }
                }
                _ => {}
            }
        } else {
            match key {
                "schema" => manifest.schema = parse_toml_string(val),
                "root_crate" => {
                    if let Some(s) = parse_toml_string(val) {
                        manifest.root_crate = s;
                    }
                }
                "total_crates" => manifest.total_crates = val.parse::<i64>().ok(),
                "total_tiers" => manifest.total_tiers = val.parse::<i64>().ok(),
                _ => {}
            }
        }
    }
    if pending_deps.is_some() {
        return Err("unterminated internal_deps array".to_string());
    }
    if let Some(entry) = current.take() {
        manifest.entries.push(entry);
    }
    Ok(manifest)
}

fn expand_member_pattern(root: &Path, pattern: &str) -> Vec<PathBuf> {
    if !pattern.contains('*') {
        return vec![root.join(pattern)];
    }
    let Some((prefix, suffix)) = pattern.split_once('*') else {
        return vec![root.join(pattern)];
    };
    let base_rel = prefix.trim_end_matches('/');
    let base = if base_rel.is_empty() {
        root.to_path_buf()
    } else {
        root.join(base_rel)
    };
    let suffix_clean = suffix.trim_start_matches('/');
    let Ok(rd) = fs::read_dir(&base) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_dir() {
            let candidate = if suffix_clean.is_empty() {
                p
            } else {
                p.join(suffix_clean)
            };
            if candidate.is_dir() {
                out.push(candidate);
            }
        }
    }
    out.sort();
    out
}

fn rel_posix(root_canon: &Path, abs_canon: &Path) -> Option<String> {
    let rel = abs_canon.strip_prefix(root_canon).ok()?;
    Some(
        rel.components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/"),
    )
}

fn compute_closure(
    root: &Path,
    root_crate: &str,
) -> Result<(BTreeMap<String, Vec<String>>, Vec<String>), String> {
    let root_canon =
        fs::canonicalize(root).map_err(|e| format!("canonicalize {}: {e}", root.display()))?;
    let ws_path = root_canon.join("Cargo.toml");
    let ws_text =
        fs::read_to_string(&ws_path).map_err(|e| format!("read {}: {e}", ws_path.display()))?;
    let (ws_members, ws_deps) = parse_workspace_toml(&ws_text)?;

    let mut pkg_by_name: BTreeMap<String, (String, CrateMeta)> = BTreeMap::new();
    let mut pkg_by_dir: BTreeMap<String, String> = BTreeMap::new();

    for pat in &ws_members {
        for member_dir in expand_member_pattern(&root_canon, pat) {
            let ct = member_dir.join("Cargo.toml");
            if !ct.is_file() {
                continue;
            }
            let Ok(text) = fs::read_to_string(&ct) else {
                continue;
            };
            let meta = parse_crate_meta(&text);
            let Some(name) = meta.name.clone() else {
                continue;
            };
            let member_canon = fs::canonicalize(&member_dir).unwrap_or(member_dir);
            let Some(rel) = rel_posix(&root_canon, &member_canon) else {
                continue;
            };
            pkg_by_dir.insert(rel.clone(), name.clone());
            pkg_by_name.insert(name, (rel, meta));
        }
    }

    let mut errors = Vec::new();
    if !pkg_by_name.contains_key(root_crate) {
        errors.push(format!("root crate '{root_crate}' not found in workspace"));
        return Ok((BTreeMap::new(), errors));
    }

    let mut edges: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<String> = VecDeque::new();
    queue.push_back(root_crate.to_string());

    while let Some(cur) = queue.pop_front() {
        if !visited.insert(cur.clone()) {
            continue;
        }
        let Some((rel, meta)) = pkg_by_name.get(&cur).cloned() else {
            continue;
        };
        let crate_dir = root_canon.join(&rel);
        let mut deps: BTreeSet<String> = BTreeSet::new();
        for (dep_key, spec) in &meta.deps {
            let (base, path_opt) = if spec.workspace {
                let resolved = ws_deps.get(dep_key).and_then(|s| s.path.as_deref());
                (root_canon.as_path(), resolved)
            } else {
                (crate_dir.as_path(), spec.path.as_deref())
            };
            let Some(dep_rel_path) = path_opt else {
                continue;
            };
            let target_abs = base.join(dep_rel_path);
            let Ok(target_canon) = fs::canonicalize(&target_abs) else {
                errors.push(format!("{cur}: unresolved path dep {dep_key}"));
                continue;
            };
            let Some(target_rel) = rel_posix(&root_canon, &target_canon) else {
                errors.push(format!("{cur}: unresolved path dep {dep_key}"));
                continue;
            };
            let target_name = if let Some(existing) = pkg_by_dir.get(&target_rel) {
                Some(existing.clone())
            } else {
                let ct = target_canon.join("Cargo.toml");
                if !ct.is_file() {
                    None
                } else if let Ok(text) = fs::read_to_string(&ct) {
                    let target_meta = parse_crate_meta(&text);
                    target_meta.name.clone().map(|name| {
                        pkg_by_dir.insert(target_rel.clone(), name.clone());
                        pkg_by_name.insert(name.clone(), (target_rel.clone(), target_meta));
                        name
                    })
                } else {
                    None
                }
            };
            match target_name {
                Some(name) => {
                    deps.insert(name);
                }
                None => errors.push(format!("{cur}: unresolved path dep {dep_key}")),
            }
        }
        let sorted_deps: Vec<String> = deps.into_iter().collect();
        for d in &sorted_deps {
            if !visited.contains(d) {
                queue.push_back(d.clone());
            }
        }
        edges.insert(cur, sorted_deps);
    }

    Ok((edges, errors))
}

/// Validates a publish-tier manifest against the workspace dependency closure.
///
/// Returns the list of validation errors (empty on success) and `(total_crates, total_tiers)`.
pub fn verify_manifest(
    root: &Path,
    manifest_path: &Path,
) -> Result<(Vec<String>, i64, i64), String> {
    let text = fs::read_to_string(manifest_path)
        .map_err(|e| format!("read {}: {e}", manifest_path.display()))?;
    let manifest = parse_manifest(&text)?;
    let mut errors = Vec::new();

    if manifest.schema.as_deref() != Some("elysia-publish-tiers/v1") {
        errors.push(format!(
            "unexpected schema: {:?}",
            manifest.schema.as_deref()
        ));
    }
    if manifest.entries.is_empty() {
        return Ok((
            vec!["manifest contains no [[crate]] entries".to_string()],
            0,
            0,
        ));
    }

    let mut by_name: BTreeMap<&str, &ManifestEntry> = BTreeMap::new();
    let mut seen_io: BTreeSet<&str> = BTreeSet::new();
    let mut tiers_seen: BTreeSet<i64> = BTreeSet::new();

    for entry in &manifest.entries {
        if entry.name.is_empty() || by_name.contains_key(entry.name.as_str()) {
            errors.push(format!("duplicate or empty crate name: '{}'", entry.name));
            continue;
        }
        if entry.crates_io_name.is_empty() || !entry.crates_io_name.starts_with("elysia") {
            errors.push(format!(
                "{}: crates_io_name '{}' must start with 'elysia'",
                entry.name, entry.crates_io_name
            ));
        }
        if !seen_io.insert(entry.crates_io_name.as_str()) {
            errors.push(format!(
                "{}: duplicate crates_io_name '{}'",
                entry.name, entry.crates_io_name
            ));
        }
        match entry.tier {
            Some(t) if t >= 0 => {
                tiers_seen.insert(t);
            }
            other => {
                errors.push(format!("{}: invalid tier {:?}", entry.name, other));
            }
        }
        by_name.insert(entry.name.as_str(), entry);
    }

    let actual_crates = by_name.len() as i64;
    if manifest.total_crates != Some(actual_crates) {
        errors.push(format!(
            "total_crates={:?} != {actual_crates}",
            manifest.total_crates
        ));
    }
    if let Some(&max_tier) = tiers_seen.iter().next_back() {
        let want_tiers = max_tier + 1;
        if manifest.total_tiers != Some(want_tiers) {
            errors.push(format!(
                "total_tiers={:?} != {want_tiers}",
                manifest.total_tiers
            ));
        }
    }

    for (&name, &entry) in &by_name {
        let t = entry.tier.unwrap_or(-1);
        for dep in &entry.internal_deps {
            match by_name.get(dep.as_str()) {
                None => {
                    errors.push(format!(
                        "{name}: internal_dep '{dep}' missing from manifest"
                    ));
                }
                Some(dep_entry) => {
                    let dep_tier = dep_entry.tier.unwrap_or(-1);
                    if dep_tier >= t {
                        errors.push(format!(
                            "{name} (tier {t}): dep '{dep}' must be in an earlier tier (got {dep_tier})"
                        ));
                    }
                }
            }
        }
    }

    let (edges, closure_errors) = compute_closure(root, &manifest.root_crate)?;
    errors.extend(closure_errors);

    if !edges.is_empty() {
        let missing: Vec<&String> = edges
            .keys()
            .filter(|k| !by_name.contains_key(k.as_str()))
            .collect();
        let extra: Vec<&&str> = by_name
            .keys()
            .filter(|k| !edges.contains_key(**k))
            .collect();
        if !missing.is_empty() {
            errors.push(format!(
                "missing crates from transitive closure: {missing:?}"
            ));
        }
        if !extra.is_empty() {
            errors.push(format!("extra crates not in transitive closure: {extra:?}"));
        }
        for (name, want) in &edges {
            let Some(entry) = by_name.get(name.as_str()) else {
                continue;
            };
            let mut got = entry.internal_deps.clone();
            got.sort();
            if want != &got {
                errors.push(format!(
                    "{name}: internal_deps mismatch want={want:?} got={got:?}"
                ));
            }
        }
    }

    Ok((
        errors,
        manifest.total_crates.unwrap_or(0),
        manifest.total_tiers.unwrap_or(0),
    ))
}

/// Runs built-in parity self-tests matching `scripts/check-publish-tiers.py`.
pub fn self_test() -> Result<(), String> {
    let tmp = std::env::temp_dir().join(format!("elysia_xtask_pt_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let res = run_self_test_in(&tmp);
    let _ = fs::remove_dir_all(&tmp);
    res?;
    println!("check-publish-tiers --self-test: PASS");
    Ok(())
}

fn run_self_test_in(root: &Path) -> Result<(), String> {
    fs::create_dir_all(root.join("crates/leaf")).map_err(|e| e.to_string())?;
    fs::create_dir_all(root.join("crates/app")).map_err(|e| e.to_string())?;
    fs::write(
        root.join("Cargo.toml"),
        concat!(
            "[workspace]\n",
            "members = [\"crates/leaf\", \"crates/app\"]\n",
            "[workspace.dependencies]\n",
            "leaf = { path = \"crates/leaf\" }\n",
        ),
    )
    .map_err(|e| e.to_string())?;
    fs::write(
        root.join("crates/leaf/Cargo.toml"),
        "[package]\nname = \"leaf\"\nversion = \"0.1.0\"\n",
    )
    .map_err(|e| e.to_string())?;
    fs::write(
        root.join("crates/app/Cargo.toml"),
        "[package]\nname = \"elysia\"\nversion = \"0.1.0\"\n[dependencies]\nleaf = { workspace = true }\n",
    )
    .map_err(|e| e.to_string())?;

    let good = root.join("tiers.toml");
    fs::write(
        &good,
        concat!(
            "schema = \"elysia-publish-tiers/v1\"\n",
            "root_crate = \"elysia\"\n",
            "total_crates = 2\n",
            "total_tiers = 2\n",
            "[[crate]]\nname = \"leaf\"\ncrates_io_name = \"elysia-leaf\"\ntier = 0\ninternal_deps = []\n",
            "[[crate]]\nname = \"elysia\"\ncrates_io_name = \"elysia\"\ntier = 1\ninternal_deps = [\"leaf\"]\n",
        ),
    )
    .map_err(|e| e.to_string())?;
    let (good_errs, good_crates, good_tiers) = verify_manifest(root, &good)?;
    if !good_errs.is_empty() || good_crates != 2 || good_tiers != 2 {
        return Err(format!(
            "expected valid manifest to pass, got {good_errs:?}"
        ));
    }

    let bad = root.join("bad.toml");
    fs::write(
        &bad,
        concat!(
            "schema = \"elysia-publish-tiers/v1\"\n",
            "root_crate = \"elysia\"\n",
            "total_crates = 2\n",
            "total_tiers = 1\n",
            "[[crate]]\nname = \"leaf\"\ncrates_io_name = \"leaf\"\ntier = 0\ninternal_deps = []\n",
            "[[crate]]\nname = \"elysia\"\ncrates_io_name = \"elysia\"\ntier = 0\ninternal_deps = [\"leaf\"]\n",
        ),
    )
    .map_err(|e| e.to_string())?;
    let (bad_errs, _, _) = verify_manifest(root, &bad)?;
    if !bad_errs
        .iter()
        .any(|e| e.contains("must start with 'elysia'"))
    {
        return Err(format!("expected prefix error, got {bad_errs:?}"));
    }
    if !bad_errs.iter().any(|e| e.contains("earlier tier")) {
        return Err(format!("expected tier-order error, got {bad_errs:?}"));
    }

    let mismatch = root.join("mismatch.toml");
    fs::write(
        &mismatch,
        concat!(
            "schema = \"elysia-publish-tiers/v1\"\n",
            "root_crate = \"elysia\"\n",
            "total_crates = 2\n",
            "total_tiers = 2\n",
            "[[crate]]\nname = \"leaf\"\ncrates_io_name = \"elysia-leaf\"\ntier = 0\ninternal_deps = []\n",
            "[[crate]]\nname = \"elysia\"\ncrates_io_name = \"elysia\"\ntier = 1\ninternal_deps = []\n",
        ),
    )
    .map_err(|e| e.to_string())?;
    let (mm_errs, _, _) = verify_manifest(root, &mismatch)?;
    if !mm_errs.iter().any(|e| e.contains("internal_deps mismatch")) {
        return Err(format!("expected internal_deps mismatch, got {mm_errs:?}"));
    }
    Ok(())
}

/// Executes `check-publish-tiers` CLI modes:
/// `[--root PATH] [--manifest PATH] [--self-test]`
pub fn run(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let mut root = repo_root.to_path_buf();
    let mut manifest = PathBuf::from("docs/release/elysia-publish-tiers.toml");
    let mut do_self_test = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--self-test" => do_self_test = true,
            "--root" => {
                i += 1;
                let val = args.get(i).ok_or("missing path after --root")?;
                root = PathBuf::from(val);
            }
            "--manifest" => {
                i += 1;
                let val = args.get(i).ok_or("missing path after --manifest")?;
                manifest = PathBuf::from(val);
            }
            other => return Err(format!("unknown check-publish-tiers flag '{other}'")),
        }
        i += 1;
    }

    if do_self_test {
        return self_test();
    }

    let resolved_root =
        fs::canonicalize(&root).map_err(|e| format!("canonicalize {}: {e}", root.display()))?;
    let resolved_manifest = if manifest.is_absolute() {
        manifest
    } else {
        resolved_root.join(manifest)
    };
    let (errors, total_crates, total_tiers) = verify_manifest(&resolved_root, &resolved_manifest)?;
    if !errors.is_empty() {
        for err in &errors {
            eprintln!("ERROR: {err}");
        }
        return Err(format!(
            "check-publish-tiers: FAIL ({} error(s))",
            errors.len()
        ));
    }
    println!("check-publish-tiers: OK (crates={total_crates}, tiers={total_tiers}, cycles=0)");
    Ok(())
}

//! Pure-Rust SemVer 2.0.0 monotonic release bumper and publish-tier validator.
//!
//! Replaces ad-hoc scripts for inspecting and validating
//! `docs/release/elysia-publish-tiers.toml` during OIDC Trusted Publishing.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

/// Parsed SemVer 2.0.0 version supporting optional `-alpha.N` prerelease.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SemVer {
    /// Major version component.
    pub major: u64,
    /// Minor version component.
    pub minor: u64,
    /// Patch version component.
    pub patch: u64,
    /// Optional numeric prerelease identifier (`-alpha.N`).
    pub alpha: Option<u64>,
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.alpha {
            Some(n) => write!(f, "{}.{}.{}-alpha.{n}", self.major, self.minor, self.patch),
            None => write!(f, "{}.{}.{}", self.major, self.minor, self.patch),
        }
    }
}

impl SemVer {
    /// Parses `MAJOR.MINOR.PATCH` or `MAJOR.MINOR.PATCH-alpha.N`.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let s = raw.trim().strip_prefix('v').unwrap_or(raw.trim());
        let (core, alpha) = match s.split_once("-alpha.") {
            Some((c, a)) => {
                let n = a
                    .parse::<u64>()
                    .map_err(|_| format!("invalid alpha prerelease in '{raw}'"))?;
                (c, Some(n))
            }
            None => {
                if s.contains('-') || s.contains('+') {
                    return Err(format!("unsupported prerelease/build syntax in '{raw}'"));
                }
                (s, None)
            }
        };
        let mut parts = core.split('.');
        let major = parts
            .next()
            .ok_or_else(|| format!("missing major in '{raw}'"))?
            .parse::<u64>()
            .map_err(|_| format!("invalid major in '{raw}'"))?;
        let minor = parts
            .next()
            .ok_or_else(|| format!("missing minor in '{raw}'"))?
            .parse::<u64>()
            .map_err(|_| format!("invalid minor in '{raw}'"))?;
        let patch = parts
            .next()
            .ok_or_else(|| format!("missing patch in '{raw}'"))?
            .parse::<u64>()
            .map_err(|_| format!("invalid patch in '{raw}'"))?;
        if parts.next().is_some() {
            return Err(format!("too many version segments in '{raw}'"));
        }
        Ok(Self {
            major,
            minor,
            patch,
            alpha,
        })
    }

    /// Returns `true` iff `self` is strictly greater than `other` under SemVer 2.0.0.
    #[must_use]
    pub const fn is_strictly_greater(&self, other: &Self) -> bool {
        if self.major != other.major {
            return self.major > other.major;
        }
        if self.minor != other.minor {
            return self.minor > other.minor;
        }
        if self.patch != other.patch {
            return self.patch > other.patch;
        }
        match (self.alpha, other.alpha) {
            (None, Some(_)) => true,
            (Some(_), None) => false,
            (Some(a), Some(b)) => a > b,
            (None, None) => false,
        }
    }

    /// Computes a strict monotonic bump (`patch`, `minor`, `major`, or `alpha`).
    pub const fn bump(&self, kind: BumpKind) -> Option<Self> {
        match kind {
            BumpKind::Patch => {
                if self.alpha.is_some() {
                    Some(Self {
                        major: self.major,
                        minor: self.minor,
                        patch: self.patch,
                        alpha: None,
                    })
                } else {
                    match self.patch.checked_add(1) {
                        Some(p) => Some(Self {
                            major: self.major,
                            minor: self.minor,
                            patch: p,
                            alpha: None,
                        }),
                        None => None,
                    }
                }
            }
            BumpKind::Minor => match self.minor.checked_add(1) {
                Some(m) => Some(Self {
                    major: self.major,
                    minor: m,
                    patch: 0,
                    alpha: None,
                }),
                None => None,
            },
            BumpKind::Major => match self.major.checked_add(1) {
                Some(m) => Some(Self {
                    major: m,
                    minor: 0,
                    patch: 0,
                    alpha: None,
                }),
                None => None,
            },
            BumpKind::Alpha => match self.alpha {
                Some(n) => match n.checked_add(1) {
                    Some(next) => Some(Self {
                        major: self.major,
                        minor: self.minor,
                        patch: self.patch,
                        alpha: Some(next),
                    }),
                    None => None,
                },
                None => match self.patch.checked_add(1) {
                    Some(p) => Some(Self {
                        major: self.major,
                        minor: self.minor,
                        patch: p,
                        alpha: Some(1),
                    }),
                    None => None,
                },
            },
        }
    }
}

/// Supported monotonic SemVer bump increments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BumpKind {
    /// Increment patch (or promote `-alpha.N` to release).
    Patch,
    /// Increment minor and reset patch.
    Minor,
    /// Increment major and reset minor/patch.
    Major,
    /// Increment `-alpha.N` (or start next patch `-alpha.1`).
    Alpha,
}

impl BumpKind {
    /// Parses a bump kind from CLI text.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "patch" => Ok(Self::Patch),
            "minor" => Ok(Self::Minor),
            "major" => Ok(Self::Major),
            "alpha" => Ok(Self::Alpha),
            other => Err(format!(
                "invalid bump kind '{other}' (expected patch|minor|major|alpha)"
            )),
        }
    }
}

/// One `[[crate]]` entry parsed from `docs/release/elysia-publish-tiers.toml`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TierEntry {
    /// Cargo package name.
    pub name: String,
    /// Target `crates.io` package name.
    pub crates_io_name: String,
    /// Publication tier (`0` = leaves).
    pub tier: usize,
    /// Version recorded in the tier manifest.
    pub version: String,
    /// Repository-relative crate directory path.
    pub path: String,
    /// Direct internal dependencies expected in strictly lower tiers.
    pub internal_deps: Vec<String>,
}

/// Parsed publish-tier manifest.
#[derive(Clone, Debug, Default)]
pub struct TierManifest {
    /// Schema string (`elysia-publish-tiers/v1`).
    pub schema: String,
    /// Declared total crate count.
    pub total_crates: usize,
    /// Declared total tier count.
    pub total_tiers: usize,
    /// All parsed crate entries.
    pub crates: Vec<TierEntry>,
}

fn parse_string_list(raw: &str) -> Result<Vec<String>, String> {
    let s = raw.trim();
    let inner = s
        .strip_prefix('[')
        .and_then(|x| x.strip_suffix(']'))
        .ok_or_else(|| format!("expected TOML string array: {s}"))?;
    let mut out = Vec::new();
    for part in inner.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        let val = p
            .strip_prefix('"')
            .and_then(|x| x.strip_suffix('"'))
            .ok_or_else(|| format!("expected quoted string in array: {p}"))?;
        out.push(val.to_string());
    }
    Ok(out)
}

/// Parses a `elysia-publish-tiers/v1` TOML manifest without external crates.
pub fn parse_tier_manifest(text: &str) -> Result<TierManifest, String> {
    let mut manifest = TierManifest::default();
    let mut cur: Option<TierEntry> = None;

    for raw_line in text.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line == "[[crate]]" {
            if let Some(e) = cur.take() {
                manifest.crates.push(e);
            }
            cur = Some(TierEntry::default());
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            if let Some(e) = cur.take() {
                manifest.crates.push(e);
            }
            continue;
        }
        let Some((k, v_raw)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v_raw.trim();
        if let Some(entry) = cur.as_mut() {
            match key {
                "name" => entry.name = val.trim_matches('"').to_string(),
                "crates_io_name" => entry.crates_io_name = val.trim_matches('"').to_string(),
                "tier" => {
                    entry.tier = val
                        .parse::<usize>()
                        .map_err(|_| format!("invalid tier '{val}'"))?;
                }
                "version" => entry.version = val.trim_matches('"').to_string(),
                "path" => entry.path = val.trim_matches('"').to_string(),
                "internal_deps" => entry.internal_deps = parse_string_list(val)?,
                _ => {}
            }
        } else {
            match key {
                "schema" => manifest.schema = val.trim_matches('"').to_string(),
                "total_crates" => {
                    manifest.total_crates = val
                        .parse::<usize>()
                        .map_err(|_| format!("invalid total_crates '{val}'"))?;
                }
                "total_tiers" => {
                    manifest.total_tiers = val
                        .parse::<usize>()
                        .map_err(|_| format!("invalid total_tiers '{val}'"))?;
                }
                _ => {}
            }
        }
    }
    if let Some(e) = cur.take() {
        manifest.crates.push(e);
    }
    Ok(manifest)
}

/// Reads `package.version` from a crate's `Cargo.toml`.
pub fn read_package_version(cargo_toml: &Path) -> Result<String, String> {
    let raw = fs::read_to_string(cargo_toml)
        .map_err(|e| format!("read {}: {e}", cargo_toml.display()))?;
    let mut in_pkg = false;
    for line in raw.lines() {
        let t = line.trim();
        if t.starts_with('[') && t.ends_with(']') {
            in_pkg = t == "[package]";
            continue;
        }
        if in_pkg
            && let Some((k, v)) = t.split_once('=')
            && k.trim() == "version"
        {
            return Ok(v.trim().trim_matches('"').to_string());
        }
    }
    Err(format!(
        "missing package.version in {}",
        cargo_toml.display()
    ))
}

fn replace_package_version(cargo_toml: &Path, new_ver: &str) -> Result<(), String> {
    let raw = fs::read_to_string(cargo_toml)
        .map_err(|e| format!("read {}: {e}", cargo_toml.display()))?;
    let mut in_pkg = false;
    let mut replaced = false;
    let mut out = Vec::new();
    for line in raw.lines() {
        let t = line.trim();
        if t.starts_with('[') && t.ends_with(']') {
            in_pkg = t == "[package]";
            out.push(line.to_string());
            continue;
        }
        if in_pkg
            && !replaced
            && let Some((k, _)) = t.split_once('=')
            && k.trim() == "version"
        {
            out.push(format!("version = \"{new_ver}\""));
            replaced = true;
            continue;
        }
        out.push(line.to_string());
    }
    if !replaced {
        return Err(format!(
            "missing package.version in {}",
            cargo_toml.display()
        ));
    }
    let mut joined = out.join("\n");
    if raw.ends_with('\n') {
        joined.push('\n');
    }
    fs::write(cargo_toml, joined).map_err(|e| format!("write {}: {e}", cargo_toml.display()))
}

fn replace_manifest_version(
    manifest_path: &Path,
    crate_name: &str,
    new_ver: &str,
) -> Result<(), String> {
    let raw = fs::read_to_string(manifest_path)
        .map_err(|e| format!("read {}: {e}", manifest_path.display()))?;
    let mut in_target = false;
    let mut replaced = false;
    let mut out = Vec::new();
    for line in raw.lines() {
        let t = line.trim();
        if t == "[[crate]]" {
            in_target = false;
            out.push(line.to_string());
            continue;
        }
        if let Some((k, v)) = t.split_once('=') {
            let key = k.trim();
            let val = v.trim().trim_matches('"');
            if key == "name" {
                in_target = val == crate_name;
            } else if in_target && !replaced && key == "version" {
                out.push(format!("version = \"{new_ver}\""));
                replaced = true;
                continue;
            }
        }
        out.push(line.to_string());
    }
    if !replaced {
        return Err(format!(
            "version entry for '{crate_name}' not found in {}",
            manifest_path.display()
        ));
    }
    let mut joined = out.join("\n");
    if raw.ends_with('\n') {
        joined.push('\n');
    }
    fs::write(manifest_path, joined).map_err(|e| format!("write {}: {e}", manifest_path.display()))
}

/// Validates schema, uniqueness, strict DAG tier ordering, totals, and `Cargo.toml` versions.
pub fn validate_manifest(repo_root: &Path, manifest: &TierManifest) -> Result<(), String> {
    let mut errs = Vec::new();
    if manifest.schema != "elysia-publish-tiers/v1" {
        errs.push(format!("unexpected schema '{}'", manifest.schema));
    }
    let mut by_name: BTreeMap<&str, &TierEntry> = BTreeMap::new();
    let mut seen_io: BTreeSet<&str> = BTreeSet::new();
    let mut max_tier = 0usize;

    for e in &manifest.crates {
        if e.name.is_empty() || by_name.insert(e.name.as_str(), e).is_some() {
            errs.push(format!("empty or duplicate crate name '{}'", e.name));
        }
        if !e.crates_io_name.starts_with("elysia") {
            errs.push(format!(
                "{}: crates_io_name '{}' must start with 'elysia'",
                e.name, e.crates_io_name
            ));
        }
        if !seen_io.insert(e.crates_io_name.as_str()) {
            errs.push(format!("duplicate crates_io_name '{}'", e.crates_io_name));
        }
        if e.tier > max_tier {
            max_tier = e.tier;
        }
        if SemVer::parse(&e.version).is_err() {
            errs.push(format!("{}: invalid SemVer '{}'", e.name, e.version));
        }
    }

    if manifest.total_crates != manifest.crates.len() {
        errs.push(format!(
            "total_crates={} != actual {}",
            manifest.total_crates,
            manifest.crates.len()
        ));
    }
    let want_tiers = if manifest.crates.is_empty() {
        0
    } else {
        max_tier + 1
    };
    if manifest.total_tiers != want_tiers {
        errs.push(format!(
            "total_tiers={} != actual {want_tiers}",
            manifest.total_tiers
        ));
    }

    for e in &manifest.crates {
        for dep in &e.internal_deps {
            match by_name.get(dep.as_str()) {
                None => errs.push(format!("{}: internal dep '{dep}' missing", e.name)),
                Some(d) if d.tier >= e.tier => errs.push(format!(
                    "{} (tier {}): dep '{dep}' must be in strictly earlier tier (got {})",
                    e.name, e.tier, d.tier
                )),
                Some(_) => {}
            }
        }
        let ct = repo_root.join(&e.path).join("Cargo.toml");
        if !ct.is_file() {
            errs.push(format!("{}: missing {}", e.name, ct.display()));
            continue;
        }
        match read_package_version(&ct) {
            Ok(v) if v != e.version => {
                errs.push(format!(
                    "{}: Cargo.toml version '{v}' != manifest '{}'",
                    e.name, e.version
                ));
            }
            Err(err) => errs.push(err),
            Ok(_) => {}
        }
    }

    if !errs.is_empty() {
        for e in errs.iter().take(40) {
            eprintln!("ERROR: {e}");
        }
        return Err(format!("release-bump: FAILED ({} error(s))", errs.len()));
    }
    Ok(())
}

/// Replaces inline `version = "..."` on a dependency line referencing a bumped crate via `path =`.
pub fn sync_dep_line_version(line: &str, bumped: &BTreeMap<String, String>) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.starts_with('#') || !trimmed.contains("path =") || !trimmed.contains("version =") {
        return None;
    }
    let (lhs, rhs) = trimmed.split_once('=')?;
    let key = lhs.trim();
    let rhs = rhs.trim();
    if !rhs.starts_with('{') {
        return None;
    }
    let pkg_name = if let Some(pos) = rhs.find("package = \"") {
        let rest = &rhs[pos + "package = \"".len()..];
        rest.split('"').next().unwrap_or(key)
    } else {
        key
    };
    let new_ver = bumped.get(pkg_name)?;
    let v_tag = "version = \"";
    let v_pos = line.find(v_tag)?;
    let after_open = v_pos + v_tag.len();
    let close_rel = line[after_open..].find('"')?;
    let old_ver = &line[after_open..after_open + close_rel];
    if old_ver == new_ver {
        return None;
    }
    let mut out = String::with_capacity(line.len() + 8);
    out.push_str(&line[..after_open]);
    out.push_str(new_ver);
    out.push_str(&line[after_open + close_rel..]);
    Some(out)
}

fn collect_cargo_tomls(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let Ok(rd) = fs::read_dir(dir) else {
        return Ok(());
    };
    for e in rd {
        let p = e.map_err(|err| err.to_string())?.path();
        let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if p.is_dir() {
            if name == "target" || name.starts_with('.') {
                continue;
            }
            collect_cargo_tomls(&p, out)?;
        } else if name == "Cargo.toml" {
            out.push(p);
        }
    }
    Ok(())
}

/// Syncs inline internal `path =` dependency version requirements in root `Cargo.toml`
/// and every `crates/**/Cargo.toml`.
pub fn sync_internal_dep_versions(
    repo_root: &Path,
    bumped: &BTreeMap<String, String>,
) -> Result<usize, String> {
    let mut files = vec![repo_root.join("Cargo.toml")];
    collect_cargo_tomls(&repo_root.join("crates"), &mut files)?;
    files.sort();
    let mut changed = 0usize;
    for fp in files {
        let Ok(raw) = fs::read_to_string(&fp) else {
            continue;
        };
        let mut modified = false;
        let mut out = Vec::new();
        for line in raw.lines() {
            if let Some(updated) = sync_dep_line_version(line, bumped) {
                out.push(updated);
                modified = true;
                changed += 1;
            } else {
                out.push(line.to_string());
            }
        }
        if modified {
            let mut joined = out.join("\n");
            if raw.ends_with('\n') {
                joined.push('\n');
            }
            fs::write(&fp, joined).map_err(|e| format!("write {}: {e}", fp.display()))?;
        }
    }
    Ok(changed)
}

/// Executes `release-bump` subcommand modes:
/// - `--check [--manifest PATH]`
/// - `--list-tier N [--manifest PATH]`
/// - `--bump <patch|minor|major|alpha> (--crate NAME | --all) [--exclude-crate NAME]... [--manifest PATH] [--dry-run]`
///
/// When bumping, updates `[package].version`, the matching entry in the
/// publish-tiers manifest, and every internal `path =` dependency `version =`
/// requirement in root `Cargo.toml` and `crates/**/Cargo.toml`.
pub fn run(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let mut manifest_path = repo_root.join("docs/release/elysia-publish-tiers.toml");
    let mut check = false;
    let mut list_tier: Option<usize> = None;
    let mut bump: Option<BumpKind> = None;
    let mut target_crate: Option<String> = None;
    let mut excluded_crates: BTreeSet<String> = BTreeSet::new();
    let mut bump_all = false;
    let mut dry_run = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--check" => check = true,
            "--all" => bump_all = true,
            "--dry-run" => dry_run = true,
            "--manifest" => {
                i += 1;
                manifest_path = PathBuf::from(args.get(i).ok_or("missing path after --manifest")?);
            }
            "--list-tier" => {
                i += 1;
                let v = args.get(i).ok_or("missing tier after --list-tier")?;
                list_tier = Some(
                    v.parse::<usize>()
                        .map_err(|_| format!("invalid tier '{v}'"))?,
                );
            }
            "--bump" => {
                i += 1;
                let v = args.get(i).ok_or("missing kind after --bump")?;
                bump = Some(BumpKind::parse(v)?);
            }
            "--crate" => {
                i += 1;
                target_crate = Some(
                    args.get(i)
                        .ok_or("missing crate name after --crate")?
                        .clone(),
                );
            }
            "--exclude-crate" => {
                i += 1;
                excluded_crates.insert(
                    args.get(i)
                        .ok_or("missing crate name after --exclude-crate")?
                        .clone(),
                );
            }
            other => return Err(format!("unknown release-bump flag '{other}'")),
        }
        i += 1;
    }

    let text = fs::read_to_string(&manifest_path)
        .map_err(|e| format!("read {}: {e}", manifest_path.display()))?;
    let manifest = parse_tier_manifest(&text)?;
    validate_manifest(repo_root, &manifest)?;

    if let Some(t) = list_tier {
        let mut items: Vec<&TierEntry> = manifest.crates.iter().filter(|e| e.tier == t).collect();
        items.sort_by(|a, b| a.crates_io_name.cmp(&b.crates_io_name));
        for e in items {
            println!("{} {} {}", e.crates_io_name, e.version, e.path);
        }
        return Ok(());
    }

    if let Some(kind) = bump {
        if target_crate.is_none() && !bump_all {
            return Err("specify --crate <name> or --all with --bump".to_string());
        }
        let mut updated = 0usize;
        let mut bumped: BTreeMap<String, String> = BTreeMap::new();
        for e in &manifest.crates {
            if excluded_crates.contains(&e.name) {
                continue;
            }
            if !bump_all && target_crate.as_deref() != Some(e.name.as_str()) {
                continue;
            }
            let cur = SemVer::parse(&e.version)?;
            let next = cur
                .bump(kind)
                .ok_or_else(|| format!("version overflow bumping {}", e.name))?;
            if !next.is_strictly_greater(&cur) {
                return Err(format!(
                    "non-monotonic bump for {}: {cur} -> {next}",
                    e.name
                ));
            }
            let next_str = next.to_string();
            if dry_run {
                println!("DRY-RUN {}: {cur} -> {next_str}", e.name);
            } else {
                let ct = repo_root.join(&e.path).join("Cargo.toml");
                replace_package_version(&ct, &next_str)?;
                replace_manifest_version(&manifest_path, &e.name, &next_str)?;
                println!("BUMPED {}: {cur} -> {next_str}", e.name);
            }
            bumped.insert(e.name.clone(), next_str);
            updated += 1;
        }
        if updated == 0 {
            return Err("no matching crates found in manifest".to_string());
        }
        if !dry_run && !bumped.is_empty() {
            let synced = sync_internal_dep_versions(repo_root, &bumped)?;
            println!("SYNCED internal path-dep version specs: {synced}");
        }
        return Ok(());
    }

    if check || args.is_empty() {
        println!(
            "release-bump: OK (crates={}, tiers={}, cycles=0)",
            manifest.total_crates, manifest.total_tiers
        );
        return Ok(());
    }
    Err("specify --check, --list-tier N, or --bump <kind>".to_string())
}

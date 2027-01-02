//! Pure-Rust replacement for `scripts/check-semver.py`.
//!
//! Validates SemVer 2.0.0 format (`MAJOR.MINOR.PATCH[-PRERELEASE][+BUILD]`),
//! checks strict monotonicity against the highest valid `v*` git tag (or
//! `--prev-version`), verifies optional release `--tag` parity, and emits
//! Conventional Commit bump guidance.

use std::cmp::Ordering;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Parsed SemVer 2.0.0 version supporting full prerelease and build metadata.
///
/// Numeric components are stored as validated ASCII digit strings (no leading
/// zeros) so parsing and comparison never overflow regardless of magnitude.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SemVer2 {
    /// Major version component.
    pub major: String,
    /// Minor version component.
    pub minor: String,
    /// Patch version component.
    pub patch: String,
    /// Dot-separated prerelease identifiers (empty for stable releases).
    pub prerelease: Vec<String>,
    /// Optional `+buildmetadata` suffix (ignored for precedence per §11.3).
    pub build: Option<String>,
}

fn is_valid_num(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && (s == "0" || !s.starts_with('0'))
}

fn is_valid_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-'
}

fn is_valid_prerelease_id(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    if s.bytes().all(|b| b.is_ascii_digit()) {
        return is_valid_num(s);
    }
    s.bytes().all(is_valid_ident_char)
}

fn is_valid_build_id(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(is_valid_ident_char)
}

fn cmp_num_str(a: &str, b: &str) -> Ordering {
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

impl fmt::Display for SemVer2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if !self.prerelease.is_empty() {
            write!(f, "-{}", self.prerelease.join("."))?;
        }
        if let Some(build) = &self.build {
            write!(f, "+{build}")?;
        }
        Ok(())
    }
}

impl SemVer2 {
    /// Parses a strict SemVer 2.0.0 string without a leading `v`.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let text = raw.trim();
        let (before_build, build) = match text.split_once('+') {
            Some((lhs, rhs)) => {
                if rhs.is_empty() || !rhs.split('.').all(is_valid_build_id) {
                    return Err(format!("invalid SemVer 2.0.0 version: '{raw}'"));
                }
                (lhs, Some(rhs.to_string()))
            }
            None => (text, None),
        };
        let (core, prerelease) = match before_build.split_once('-') {
            Some((lhs, rhs)) => {
                if rhs.is_empty() {
                    return Err(format!("invalid SemVer 2.0.0 version: '{raw}'"));
                }
                let mut parts = Vec::new();
                for seg in rhs.split('.') {
                    if !is_valid_prerelease_id(seg) {
                        return Err(format!("invalid SemVer 2.0.0 version: '{raw}'"));
                    }
                    parts.push(seg.to_string());
                }
                (lhs, parts)
            }
            None => (before_build, Vec::new()),
        };
        let mut core_parts = core.split('.');
        let Some(major) = core_parts.next() else {
            return Err(format!("invalid SemVer 2.0.0 version: '{raw}'"));
        };
        let Some(minor) = core_parts.next() else {
            return Err(format!("invalid SemVer 2.0.0 version: '{raw}'"));
        };
        let Some(patch) = core_parts.next() else {
            return Err(format!("invalid SemVer 2.0.0 version: '{raw}'"));
        };
        if core_parts.next().is_some()
            || !is_valid_num(major)
            || !is_valid_num(minor)
            || !is_valid_num(patch)
        {
            return Err(format!("invalid SemVer 2.0.0 version: '{raw}'"));
        }
        Ok(Self {
            major: major.to_string(),
            minor: minor.to_string(),
            patch: patch.to_string(),
            prerelease,
            build,
        })
    }

    /// Compares precedence against `other` per SemVer 2.0.0 §11.
    #[must_use]
    pub fn cmp_precedence(&self, other: &Self) -> Ordering {
        cmp_num_str(&self.major, &other.major)
            .then_with(|| cmp_num_str(&self.minor, &other.minor))
            .then_with(|| cmp_num_str(&self.patch, &other.patch))
            .then_with(|| self.cmp_prerelease(other))
    }

    fn cmp_prerelease(&self, other: &Self) -> Ordering {
        match (self.prerelease.is_empty(), other.prerelease.is_empty()) {
            (true, true) => Ordering::Equal,
            (true, false) => Ordering::Greater,
            (false, true) => Ordering::Less,
            (false, false) => {
                for (a, b) in self.prerelease.iter().zip(other.prerelease.iter()) {
                    if a == b {
                        continue;
                    }
                    let a_num = a.bytes().all(|c| c.is_ascii_digit());
                    let b_num = b.bytes().all(|c| c.is_ascii_digit());
                    return match (a_num, b_num) {
                        (true, true) => cmp_num_str(a, b),
                        (true, false) => Ordering::Less,
                        (false, true) => Ordering::Greater,
                        (false, false) => a.cmp(b),
                    };
                }
                self.prerelease.len().cmp(&other.prerelease.len())
            }
        }
    }
}

/// Reads `[package].version` from a `Cargo.toml` file.
pub fn read_cargo_version(manifest: &Path) -> Result<String, String> {
    let raw =
        fs::read_to_string(manifest).map_err(|e| format!("read {}: {e}", manifest.display()))?;
    let mut in_pkg = false;
    for line in raw.lines() {
        let t = line.trim();
        if t.starts_with('[') && t.ends_with(']') {
            in_pkg = t == "[package]";
            continue;
        }
        if !in_pkg || t.starts_with('#') {
            continue;
        }
        let Some((k, v)) = t.split_once('=') else {
            continue;
        };
        if k.trim() != "version" {
            continue;
        }
        let val = v.trim();
        let extracted = if let Some(rest) = val.strip_prefix('"') {
            rest.split_once('"')
                .map(|(inner, _)| inner)
                .ok_or_else(|| format!("unterminated string in {}", manifest.display()))?
        } else if let Some(rest) = val.strip_prefix('\'') {
            rest.split_once('\'')
                .map(|(inner, _)| inner)
                .ok_or_else(|| format!("unterminated string in {}", manifest.display()))?
        } else {
            return Err(format!(
                "missing quoted [package].version in {}",
                manifest.display()
            ));
        };
        let trimmed = extracted.trim();
        if trimmed.is_empty() {
            return Err(format!("empty [package].version in {}", manifest.display()));
        }
        return Ok(trimmed.to_string());
    }
    Err(format!(
        "missing [package].version in {}",
        manifest.display()
    ))
}

fn find_latest_tag(repo: &Path, exclude_tag: Option<&str>) -> Option<(String, SemVer2)> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["tag", "--list", "v*"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut best: Option<(String, SemVer2)> = None;
    for raw_line in stdout.lines() {
        let tag = raw_line.trim();
        if tag.is_empty() || exclude_tag == Some(tag) {
            continue;
        }
        let Some(ver_str) = tag.strip_prefix('v') else {
            continue;
        };
        let Ok(ver) = SemVer2::parse(ver_str) else {
            continue;
        };
        let replace = match &best {
            None => true,
            Some((_, cur)) => ver.cmp_precedence(cur) == Ordering::Greater,
        };
        if replace {
            best = Some((tag.to_string(), ver));
        }
    }
    best
}

fn commits_since(repo: &Path, ref_name: Option<&str>) -> Vec<String> {
    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(repo).args(["log", "--format=%s"]);
    if let Some(r) = ref_name {
        cmd.arg(format!("{r}..HEAD"));
    } else {
        cmd.args(["-n", "20"]);
    }
    let Ok(out) = cmd.output() else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|ln| !ln.trim().is_empty())
        .map(str::to_string)
        .collect()
}

fn parse_cc_prefix(s: &str) -> Option<(&str, bool)> {
    let type_end = s
        .bytes()
        .position(|b| !b.is_ascii_lowercase())
        .unwrap_or(s.len());
    if type_end == 0 {
        return None;
    }
    let kind = &s[..type_end];
    let mut rest = &s[type_end..];
    if let Some(after_open) = rest.strip_prefix('(') {
        let close = after_open.find(')')?;
        rest = &after_open[close + 1..];
    }
    let has_bang = if let Some(after_bang) = rest.strip_prefix('!') {
        rest = after_bang;
        true
    } else {
        false
    };
    rest.starts_with(':').then_some((kind, has_bang))
}

/// Suggests the next SemVer bump (`major`, `minor`, `patch`, or `none`) from
/// Conventional Commit subject lines.
#[must_use]
pub fn suggest_bump_from_commits(subjects: &[&str]) -> &'static str {
    let mut best_rank = 0u8;
    let mut best = "none";
    for subj in subjects {
        let s = subj.trim();
        let (rank, label) =
            if s.contains("BREAKING CHANGE") || matches!(parse_cc_prefix(s), Some((_, true))) {
                (3, "major")
            } else if matches!(parse_cc_prefix(s), Some(("feat", false))) {
                (2, "minor")
            } else if matches!(
                parse_cc_prefix(s),
                Some(("fix" | "perf" | "refactor", false))
            ) {
                (1, "patch")
            } else {
                (0, "none")
            };
        if rank > best_rank {
            best_rank = rank;
            best = label;
        }
    }
    best
}

/// Runs built-in SemVer 2.0.0 parsing, ordering, and bump-guidance assertions.
pub fn self_test() -> Result<(), String> {
    let lt_cases = [
        ("0.1.0-alpha.1", "0.1.0-alpha.2"),
        ("0.1.0-alpha.2", "0.1.0-alpha.10"),
        ("0.1.0-alpha.2", "0.1.0"),
        ("1.2.3", "1.10.0"),
        ("1.0.0-alpha", "1.0.0-alpha.1"),
        ("1.0.0-1", "1.0.0-alpha"),
    ];
    for (a, b) in lt_cases {
        let va = SemVer2::parse(a)?;
        let vb = SemVer2::parse(b)?;
        if va.cmp_precedence(&vb) != Ordering::Less {
            return Err(format!("expected {a} < {b}"));
        }
    }
    let eq_a = SemVer2::parse("1.0.0+build.1")?;
    let eq_b = SemVer2::parse("1.0.0+build.2")?;
    if eq_a.cmp_precedence(&eq_b) != Ordering::Equal {
        return Err("expected build metadata to be ignored for precedence".to_string());
    }
    for bad in [
        "",
        "01.0.0",
        "1.0",
        "v1.0.0",
        "1.0.0-alpha..1",
        "1.0.0-01",
        "1.0.0-",
        "1.0.0+",
        "1.0.0+a+b",
    ] {
        if SemVer2::parse(bad).is_ok() {
            return Err(format!("expected rejection for invalid SemVer '{bad}'"));
        }
    }
    let bump_cases: &[(&[&str], &str)] = &[
        (&["docs: tweak readme"], "none"),
        (&["fix(sched): handle empty mask"], "patch"),
        (&["fix: a", "feat(atg): add bound"], "minor"),
        (&["feat!: drop legacy alias"], "major"),
        (&["chore: api change\nBREAKING CHANGE: abi"], "major"),
    ];
    for (subjects, want) in bump_cases {
        let got = suggest_bump_from_commits(subjects);
        if got != *want {
            return Err(format!(
                "bump mismatch for {subjects:?}: got {got}, want {want}"
            ));
        }
    }
    println!("check-semver self-test: ok (all assertions passed)");
    Ok(())
}

/// Executes `check-semver` CLI modes:
/// `[--manifest PATH] [--repo PATH] [--tag TAG] [--prev-version VER] [--allow-equal] [--self-test]`
pub fn run(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let mut manifest = repo_root.join("crates/kernel/Cargo.toml");
    let mut repo = repo_root.to_path_buf();
    let mut tag: Option<String> = None;
    let mut prev_version: Option<String> = None;
    let mut allow_equal = false;
    let mut do_self_test = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--self-test" => do_self_test = true,
            "--allow-equal" => allow_equal = true,
            "--manifest" => {
                i += 1;
                let val = args.get(i).ok_or("missing path after --manifest")?;
                let p = PathBuf::from(val);
                manifest = if p.is_absolute() {
                    p
                } else {
                    repo_root.join(p)
                };
            }
            "--repo" => {
                i += 1;
                let val = args.get(i).ok_or("missing path after --repo")?;
                let p = PathBuf::from(val);
                repo = if p.is_absolute() {
                    p
                } else {
                    repo_root.join(p)
                };
            }
            "--tag" => {
                i += 1;
                tag = Some(args.get(i).ok_or("missing value after --tag")?.clone());
            }
            "--prev-version" => {
                i += 1;
                prev_version = Some(
                    args.get(i)
                        .ok_or("missing value after --prev-version")?
                        .clone(),
                );
            }
            other => return Err(format!("unknown check-semver flag '{other}'")),
        }
        i += 1;
    }

    if do_self_test {
        return self_test();
    }

    let raw_ver = read_cargo_version(&manifest)?;
    let current = SemVer2::parse(&raw_ver)?;

    if let Some(ref tag_val) = tag {
        let expected_tag = format!("v{current}");
        if tag_val != &expected_tag {
            return Err(format!(
                "release tag '{tag_val}' does not match Cargo.toml version ('{expected_tag}')"
            ));
        }
    }

    let baseline = if let Some(ref pv) = prev_version {
        let parsed = SemVer2::parse(pv)?;
        Some((format!("v{parsed}"), parsed))
    } else {
        find_latest_tag(&repo, tag.as_deref())
    };

    if let Some((ref prev_tag, ref prev)) = baseline {
        match current.cmp_precedence(prev) {
            Ordering::Less => {
                return Err(format!(
                    "Cargo.toml version {current} regresses below previous tag {prev_tag} ({prev})"
                ));
            }
            Ordering::Equal if !allow_equal => {
                return Err(format!(
                    "Cargo.toml version {current} matches previous tag {prev_tag}; bump version before release"
                ));
            }
            _ => {}
        }
    }

    let subjects_owned = commits_since(&repo, baseline.as_ref().map(|(t, _)| t.as_str()));
    let subject_refs: Vec<&str> = subjects_owned.iter().map(String::as_str).collect();
    let suggested = suggest_bump_from_commits(&subject_refs);
    let baseline_note = match &baseline {
        Some((prev_tag, _)) => format!(" (previous tag: {prev_tag})"),
        None => " (no prior SemVer v* tag)".to_string(),
    };
    println!("check-semver: ok -- version={current}{baseline_note}, suggested_bump={suggested}");
    Ok(())
}

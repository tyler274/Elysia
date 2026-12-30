//! Pure-Rust replacement for `scripts/check-no-stale-brand-refs.sh`.

use std::fs;
use std::path::Path;
use std::process::Command;

use crate::lexer::is_ident_byte;

/// Maximum allowlist entries permitted in `scripts/stale-brand-allowlist.txt`.
pub const MAX_ALLOWLIST_ENTRIES: usize = 3;

const ALLOWED_REASONS: &[&str] = &[
    "upstream attribution",
    "deprecated compat alias",
    "historical changelog entry",
    "historical rename-plan doc",
];

/// Returns `true` if `line` matches any legacy brand identifier.
pub fn line_matches_stale_brand(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    let w_m = ["mo", "ss"].concat();
    let w_c = ["cu", "rie"].concat();
    let w_s = ["spr", "out"].concat();
    for word in [w_m.as_str(), w_c.as_str(), w_s.as_str()] {
        let hb = lower.as_bytes();
        let nb = word.as_bytes();
        let mut i = 0usize;
        while i + nb.len() <= hb.len() {
            if &hb[i..i + nb.len()] == nb {
                let left_ok = i == 0 || !is_ident_byte(hb[i - 1]);
                let right_ok = i + nb.len() == hb.len() || !is_ident_byte(hb[i + nb.len()]);
                if left_ok && right_ok {
                    return true;
                }
            }
            i += 1;
        }
    }
    let p_c = ["cu", "rie_"].concat();
    let p_s = ["spr", "out_"].concat();
    let p_m = ["mo", "ss_"].concat();
    for prefix in [p_c.as_str(), p_s.as_str(), p_m.as_str()] {
        if lower.contains(prefix) {
            return true;
        }
    }
    false
}

struct AllowRule {
    path: String,
    needle: Option<String>,
}

fn load_allowlist(path: &Path, max_entries: usize) -> Result<Vec<AllowRule>, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let mut rules = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((spec, reason)) = line.split_once('#') else {
            return Err(format!("allowlist error: missing '# <reason>' in: {line}"));
        };
        let spec = spec.trim();
        let reason_l = reason.trim().to_ascii_lowercase();
        if !ALLOWED_REASONS.iter().any(|r| reason_l.contains(r)) {
            return Err(format!(
                "allowlist error: disallowed reason '{}' for '{spec}'",
                reason.trim()
            ));
        }
        if let Some((p, pat)) = spec.split_once(':') {
            rules.push(AllowRule {
                path: p.to_string(),
                needle: Some(pat.to_string()),
            });
        } else {
            rules.push(AllowRule {
                path: spec.to_string(),
                needle: None,
            });
        }
    }
    if rules.len() > max_entries {
        return Err(format!(
            "allowlist error: {} entries exceed MAX_ALLOWLIST_ENTRIES={max_entries}",
            rules.len()
        ));
    }
    Ok(rules)
}

fn rule_allows_line(rule: &AllowRule, rel: &str, line: &str) -> bool {
    if rule.path != rel {
        return false;
    }
    let Some(pat) = &rule.needle else {
        return true;
    };
    // Exact substring match handles plain tokens; also match `.*` wildcards simply.
    if pat.contains(".*") {
        let parts: Vec<&str> = pat.split(".*").collect();
        let mut rest = line;
        for part in parts {
            let Some(pos) = rest.find(part) else {
                return false;
            };
            rest = &rest[pos + part.len()..];
        }
        true
    } else {
        line.contains(pat.as_str())
    }
}

/// Scans tracked files under `repo_root` against `allow_path`.
pub fn scan_repo(repo_root: &Path, allow_path: &Path, max_entries: usize) -> Result<usize, String> {
    let rules = load_allowlist(allow_path, max_entries)?;
    let out = Command::new("git")
        .args(["-C", &repo_root.to_string_lossy(), "ls-files", "-z"])
        .output()
        .map_err(|e| format!("git ls-files failed: {e}"))?;
    if !out.status.success() {
        return Err("git ls-files returned non-zero status".to_string());
    }
    let allow_canon = fs::canonicalize(allow_path).ok();
    let self_script_canon = fs::canonicalize(
        repo_root
            .join("scripts")
            .join("check-no-stale-brand-refs.sh"),
    )
    .ok();
    let mut bad = Vec::new();
    for raw in out.stdout.split(|b| *b == 0) {
        if raw.is_empty() {
            continue;
        }
        let rel = String::from_utf8_lossy(raw);
        let fp = repo_root.join(rel.as_ref());
        if !fp.is_file() {
            continue;
        }
        if let Ok(canon) = fs::canonicalize(&fp)
            && (Some(&canon) == allow_canon.as_ref() || Some(&canon) == self_script_canon.as_ref())
        {
            continue;
        }
        // Skip this module itself so the pattern constants never self-trigger.
        if rel == "crates/tools/elysia-xtask/src/stale_brand.rs"
            || rel == "crates/tools/elysia-xtask/tests/xtask_parity_tests.rs"
        {
            continue;
        }
        let Ok(content) = fs::read_to_string(&fp) else {
            continue;
        };
        for (idx, line) in content.lines().enumerate() {
            if !line_matches_stale_brand(line) {
                continue;
            }
            if !rules.iter().any(|r| rule_allows_line(r, &rel, line)) {
                let snippet: String = line.trim().chars().take(140).collect();
                bad.push(format!("{rel}:{}: {snippet}", idx + 1));
            }
        }
    }
    if !bad.is_empty() {
        for item in bad.iter().take(50) {
            eprintln!("{item}");
        }
        return Err(format!(
            "check-no-stale-brand-refs: FAIL ({} unallowlisted hit(s))",
            bad.len()
        ));
    }
    Ok(rules.len())
}

fn run_self_test() -> Result<(), String> {
    let legacy = ["CU", "RIE", "_FC_EXIT=0"].concat();
    if !line_matches_stale_brand(&legacy) {
        return Err("self-test FAIL: expected prefixed token hit".to_string());
    }
    if line_matches_stale_brand("clean elysia file") {
        return Err("self-test FAIL: unexpected hit on clean line".to_string());
    }
    let tmp = std::env::temp_dir().join(format!("elysia_xtask_sb_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).map_err(|e| e.to_string())?;
    let init = Command::new("git")
        .args(["-C", &tmp.to_string_lossy(), "init", "-q"])
        .status()
        .map_err(|e| format!("git init failed: {e}"))?;
    if !init.success() {
        let _ = fs::remove_dir_all(&tmp);
        return Err("self-test FAIL: git init failed".to_string());
    }
    fs::write(tmp.join("ok.txt"), "clean file\n").map_err(|e| e.to_string())?;
    let add_ok = Command::new("git")
        .args(["-C", &tmp.to_string_lossy(), "add", "ok.txt"])
        .status()
        .map_err(|e| e.to_string())?;
    if !add_ok.success() {
        let _ = fs::remove_dir_all(&tmp);
        return Err("self-test FAIL: git add ok.txt failed".to_string());
    }
    let allow = tmp.join("allow.txt");
    fs::write(&allow, "# empty\n").map_err(|e| e.to_string())?;
    scan_repo(&tmp, &allow, 0)?;

    fs::write(tmp.join("bad.txt"), format!("legacy {legacy}\n")).map_err(|e| e.to_string())?;
    let add_bad = Command::new("git")
        .args(["-C", &tmp.to_string_lossy(), "add", "bad.txt"])
        .status()
        .map_err(|e| e.to_string())?;
    if !add_bad.success() {
        let _ = fs::remove_dir_all(&tmp);
        return Err("self-test FAIL: git add bad.txt failed".to_string());
    }
    if scan_repo(&tmp, &allow, 0).is_ok() {
        let _ = fs::remove_dir_all(&tmp);
        return Err("self-test FAIL: expected bad.txt to fail".to_string());
    }
    fs::write(&allow, "bad.txt # upstream attribution\n").map_err(|e| e.to_string())?;
    scan_repo(&tmp, &allow, 1)?;
    let ceiling_ok = scan_repo(&tmp, &allow, 0).is_ok();
    let _ = fs::remove_dir_all(&tmp);
    if ceiling_ok {
        return Err("self-test FAIL: expected ceiling overflow to fail".to_string());
    }
    println!("stale-brand --self-test: PASS");
    Ok(())
}

/// Executes the `stale-brand` subcommand.
pub fn run(repo_root: &Path, args: &[String]) -> Result<(), String> {
    if args.iter().any(|a| a == "--self-test") {
        return run_self_test();
    }
    let allow = repo_root.join("scripts").join("stale-brand-allowlist.txt");
    let count = scan_repo(repo_root, &allow, MAX_ALLOWLIST_ENTRIES)?;
    println!(
        "check-no-stale-brand-refs: PASS (0 unallowlisted hits, allowlist={count}/{MAX_ALLOWLIST_ENTRIES})"
    );
    Ok(())
}

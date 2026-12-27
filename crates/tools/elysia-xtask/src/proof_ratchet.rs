//! Pure-Rust replacement for `scripts/proof-ratchet.sh` + `proof-ratchet-scan.awk`
//! (zero `jq`, `awk`, or Python dependencies).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use crate::json::{JsonValue, parse_json};
use crate::lexer::{count_word, strip_rust_comments};

/// Measured proof counts across all `.rs` files in the workspace.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProofCounts {
    /// Count of `proof fn` definitions.
    pub verus_proof_fns: u64,
    /// Count of `#[kani::proof]` / `#[kani::proof_for_contract]` attributes.
    pub kani_harnesses: u64,
    /// Count of `loom::model(` / `loom::model::Builder` invocations.
    pub loom_tests: u64,
}

fn collect_rs(dir: &Path, out: &mut Vec<std::path::PathBuf>) -> Result<(), String> {
    for e in fs::read_dir(dir).map_err(|e| e.to_string())? {
        let p = e.map_err(|e| e.to_string())?.path();
        let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if p.is_dir() {
            if name == "target" || name.starts_with('.') {
                continue;
            }
            collect_rs(&p, out)?;
        } else if p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(p);
        }
    }
    Ok(())
}

/// Scans all `.rs` files under `repo_root` and computes Verus/Kani/Loom counts.
pub fn scan_counts(repo_root: &Path) -> Result<ProofCounts, String> {
    let mut files = Vec::new();
    collect_rs(repo_root, &mut files)?;
    let mut c = ProofCounts::default();
    for fp in files {
        let Ok(raw) = fs::read_to_string(&fp) else {
            continue;
        };
        let stripped = strip_rust_comments(&raw);
        for line in stripped.lines() {
            let t = line.trim();
            if t.contains("proof fn ")
                && (t.starts_with("proof fn ")
                    || t.starts_with("pub proof fn ")
                    || t.starts_with("pub(crate) proof fn "))
            {
                c.verus_proof_fns += 1;
            }
            if t.contains("kani::proof") && (t.contains("#[") || t.contains("cfg_attr")) {
                c.kani_harnesses += 1;
            }
            if t.contains("loom::model(") || t.contains("loom::model::Builder") {
                c.loom_tests += 1;
            }
        }
        // Also catch `#[kani::proof_for_contract(` counted once above.
        let _ = count_word(&stripped, "assume");
    }
    Ok(c)
}

/// Checks monotonic ratchet counts against `formal/proof-ratchet.json`.
pub fn check_against_baseline(
    actual: ProofCounts,
    baseline_path: &Path,
) -> Result<ProofCounts, String> {
    let raw = fs::read_to_string(baseline_path)
        .map_err(|e| format!("read {}: {e}", baseline_path.display()))?;
    let val = parse_json(&raw)?;
    let counts = val
        .as_object()
        .and_then(|o| o.get("counts"))
        .and_then(|c| c.as_object())
        .ok_or_else(|| "missing 'counts' object in proof-ratchet.json".to_string())?;
    let get =
        |k: &str| -> u64 { counts.get(k).and_then(|v| v.as_i64()).unwrap_or(0).max(0) as u64 };
    let cap = ProofCounts {
        verus_proof_fns: get("verus_proof_fns"),
        kani_harnesses: get("kani_harnesses"),
        loom_tests: get("loom_tests"),
    };
    let mut errs = Vec::new();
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
    if !errs.is_empty() {
        return Err(errs.join("; "));
    }
    Ok(cap)
}

/// Executes the `proof-ratchet` subcommand (zero `jq`/`awk`/`python`).
pub fn run(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let json_out = args.iter().any(|a| a == "--json");
    let baseline = repo_root.join("formal").join("proof-ratchet.json");
    let actual = scan_counts(repo_root)?;
    let cap = check_against_baseline(actual, &baseline)?;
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
        println!("{}", JsonValue::Object(obj).to_pretty_string());
    } else {
        println!(
            "proof-ratchet: OK (verus_proof_fns={}/{}, kani_harnesses={}/{}, loom_tests={}/{})",
            actual.verus_proof_fns,
            cap.verus_proof_fns,
            actual.kani_harnesses,
            cap.kani_harnesses,
            actual.loom_tests,
            cap.loom_tests
        );
    }
    Ok(())
}

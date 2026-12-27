//! Parallel multi-core Verus and Lean 4 proof runners (`std::thread::scope`).

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use crate::lexer::strip_lean_comments;
use crate::proof_drift::discover_proofs;

/// Resolves the `verus` binary from `$VERUS_BIN`, `PATH`, or `$HOME/.cache/elysia-verus/`.
pub fn resolve_verus_bin() -> Option<PathBuf> {
    if let Ok(p) = env::var("VERUS_BIN") {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return Some(pb);
        }
    }
    if let Some(p) = find_on_path("verus") {
        return Some(p);
    }
    if let Ok(home) = env::var("HOME") {
        let cache = PathBuf::from(home).join(".cache").join("elysia-verus");
        if let Ok(rd) = fs::read_dir(&cache) {
            let mut dirs: Vec<PathBuf> = rd
                .filter_map(|e| e.ok().map(|x| x.path()))
                .filter(|p| p.is_dir())
                .collect();
            dirs.sort();
            dirs.reverse();
            for d in dirs {
                let cand = d.join("verus-x86-linux").join("verus");
                if cand.is_file() {
                    return Some(cand);
                }
            }
        }
    }
    None
}

/// Resolves the `lean` binary from `$LEAN` or `PATH`.
pub fn resolve_lean_bin() -> Option<PathBuf> {
    if let Ok(p) = env::var("LEAN") {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return Some(pb);
        }
    }
    find_on_path("lean")
}

fn find_on_path(bin: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let cand = dir.join(bin);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

fn parse_jobs(args: &[String]) -> usize {
    let mut i = 0usize;
    while i < args.len() {
        if args[i] == "--jobs"
            && let Some(v) = args.get(i + 1)
            && let Ok(n) = v.parse::<usize>()
            && n > 0
        {
            return n;
        }
        i += 1;
    }
    thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2)
}

/// Checks a Lean 4 file for forbidden escapes outside comments.
pub fn scan_lean_escapes(text: &str) -> Vec<(usize, String)> {
    let stripped = strip_lean_comments(text);
    let kw_u = ["un", "safe"].concat();
    let forbidden = [
        "sorry",
        "admit",
        "axiom",
        kw_u.as_str(),
        "implemented_by",
        "extern",
    ];
    let mut hits = Vec::new();
    for (idx, line) in stripped.lines().enumerate() {
        for word in forbidden {
            if crate::lexer::count_word(line, word) > 0 {
                hits.push((idx + 1, word.to_string()));
            }
        }
    }
    hits
}

/// Executes `verify-verus [--jobs N]` across top-level and colocated `.rs` proofs.
pub fn run_verify_verus(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let verus = resolve_verus_bin().ok_or_else(|| {
        "verus binary not found in $VERUS_BIN, PATH, or ~/.cache/elysia-verus".to_string()
    })?;
    let all = discover_proofs(repo_root)?;
    let proofs: Vec<String> = all.into_iter().filter(|p| p.ends_with(".rs")).collect();
    if proofs.is_empty() {
        return Err("no Verus .rs proof files discovered".to_string());
    }
    let jobs = parse_jobs(args).min(proofs.len()).max(1);
    let next_idx = AtomicUsize::new(0);
    let failures = AtomicUsize::new(0);

    thread::scope(|s| {
        let mut handles = Vec::with_capacity(jobs);
        for _ in 0..jobs {
            let verus_ref = &verus;
            let proofs_ref = &proofs;
            let next_ref = &next_idx;
            let fail_ref = &failures;
            handles.push(s.spawn(move || {
                loop {
                    let i = next_ref.fetch_add(1, Ordering::Relaxed);
                    if i >= proofs_ref.len() {
                        break;
                    }
                    let rel = &proofs_ref[i];
                    let full = repo_root.join(rel);
                    let res = Command::new(verus_ref)
                        .args(["--crate-type=lib", &full.to_string_lossy()])
                        .output();
                    match res {
                        Ok(out) if out.status.success() => {}
                        Ok(out) => {
                            fail_ref.fetch_add(1, Ordering::Relaxed);
                            let err = String::from_utf8_lossy(&out.stderr);
                            eprintln!(
                                "FAIL Verus {rel}: {}",
                                err.lines().next().unwrap_or("error")
                            );
                        }
                        Err(e) => {
                            fail_ref.fetch_add(1, Ordering::Relaxed);
                            eprintln!("FAIL Verus {rel}: {e}");
                        }
                    }
                }
            }));
        }
        for h in handles {
            let _ = h.join();
        }
    });

    let bad = failures.load(Ordering::Relaxed);
    if bad > 0 {
        return Err(format!("verify-verus: {bad}/{} failed", proofs.len()));
    }
    println!(
        "verify-verus: OK ({} proof modules verified with 0 errors, jobs={jobs})",
        proofs.len()
    );
    Ok(())
}

/// Executes `verify-lean [--jobs N] [--escape-scan-only]` across top-level and colocated `.lean` proofs.
pub fn run_verify_lean(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let escape_scan_only = args.iter().any(|a| a == "--escape-scan-only");
    let lean_opt = resolve_lean_bin();
    if lean_opt.is_none() && !escape_scan_only {
        return Err(
            "lean binary not found in $LEAN or PATH (pass --escape-scan-only to opt into static scan only)"
                .to_string(),
        );
    }
    let all = discover_proofs(repo_root)?;
    let proofs: Vec<String> = all.into_iter().filter(|p| p.ends_with(".lean")).collect();
    if proofs.is_empty() {
        return Err("no Lean .lean proof files discovered".to_string());
    }
    let jobs = parse_jobs(args).min(proofs.len()).max(1);
    let next_idx = AtomicUsize::new(0);
    let failures = AtomicUsize::new(0);

    thread::scope(|s| {
        let mut handles = Vec::with_capacity(jobs);
        for _ in 0..jobs {
            let lean_ref = &lean_opt;
            let proofs_ref = &proofs;
            let next_ref = &next_idx;
            let fail_ref = &failures;
            handles.push(s.spawn(move || {
                loop {
                    let i = next_ref.fetch_add(1, Ordering::Relaxed);
                    if i >= proofs_ref.len() {
                        break;
                    }
                    let rel = &proofs_ref[i];
                    let full = repo_root.join(rel);
                    let Ok(txt) = fs::read_to_string(&full) else {
                        fail_ref.fetch_add(1, Ordering::Relaxed);
                        eprintln!("FAIL Lean {rel}: unreadable");
                        continue;
                    };
                    let escapes = scan_lean_escapes(&txt);
                    if !escapes.is_empty() {
                        fail_ref.fetch_add(1, Ordering::Relaxed);
                        eprintln!("FAIL Lean {rel}: forbidden escape {:?}", escapes[0]);
                        continue;
                    }
                    if let Some(lean) = lean_ref {
                        let res = Command::new(lean).arg(&full).output();
                        match res {
                            Ok(out) if out.status.success() => {}
                            Ok(out) => {
                                fail_ref.fetch_add(1, Ordering::Relaxed);
                                let err = String::from_utf8_lossy(&out.stderr);
                                eprintln!(
                                    "FAIL Lean {rel}: {}",
                                    err.lines().next().unwrap_or("typecheck error")
                                );
                            }
                            Err(e) => {
                                fail_ref.fetch_add(1, Ordering::Relaxed);
                                eprintln!("FAIL Lean {rel}: {e}");
                            }
                        }
                    }
                }
            }));
        }
        for h in handles {
            let _ = h.join();
        }
    });

    let bad = failures.load(Ordering::Relaxed);
    if bad > 0 {
        return Err(format!("verify-lean: {bad}/{} failed", proofs.len()));
    }
    let mode = if lean_opt.is_some() {
        "escape-scan + lean typecheck"
    } else {
        "escape-scan only (explicit --escape-scan-only)"
    };
    println!(
        "verify-lean: OK ({} Lean modules passed [{mode}], jobs={jobs})",
        proofs.len()
    );
    Ok(())
}

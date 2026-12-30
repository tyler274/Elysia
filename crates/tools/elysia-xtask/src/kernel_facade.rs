//! Pure-Rust replacement for `scripts/check-kernel-facade-boundary.py`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::json::{JsonValue, parse_json};
use crate::lexer::count_word;

/// Ratchet JSON schema identifier.
pub const SCHEMA: &str = "elysian-kernel-facade-ratchet/v1";

const ATOMIC_TYPES: &[&str] = &[
    "AtomicBool",
    "AtomicI8",
    "AtomicI16",
    "AtomicI32",
    "AtomicI64",
    "AtomicIsize",
    "AtomicU8",
    "AtomicU16",
    "AtomicU32",
    "AtomicU64",
    "AtomicUsize",
    "AtomicPtr",
];

const ORDERINGS: &[&str] = &[
    "Ordering::Relaxed",
    "Ordering::Acquire",
    "Ordering::Release",
    "Ordering::AcqRel",
    "Ordering::SeqCst",
];

/// Measured thinness metrics for `crates/kernel/src/**/*.rs`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FacadeMetrics {
    /// Total `.rs` source files under `crates/kernel/src/`.
    pub rs_files: u64,
    /// Total line count across `crates/kernel/src/**/*.rs`.
    pub total_lines: u64,
    /// Lines excluding `lib.rs`, `main.rs`, and `arch/**`.
    pub non_wiring_lines: u64,
    /// `Atomic*` type references.
    pub atomic_refs: u64,
    /// `Ordering::{Relaxed,Acquire,Release,AcqRel,SeqCst}` references.
    pub ordering_refs: u64,
}

impl FacadeMetrics {
    fn to_json(self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("rs_files".to_string(), JsonValue::Int(self.rs_files as i64));
        m.insert(
            "total_lines".to_string(),
            JsonValue::Int(self.total_lines as i64),
        );
        m.insert(
            "non_wiring_lines".to_string(),
            JsonValue::Int(self.non_wiring_lines as i64),
        );
        m.insert(
            "atomic_refs".to_string(),
            JsonValue::Int(self.atomic_refs as i64),
        );
        m.insert(
            "ordering_refs".to_string(),
            JsonValue::Int(self.ordering_refs as i64),
        );
        JsonValue::Object(m)
    }

    /// Returns `true` when every metric is at or below its corresponding cap (zero-alloc).
    pub const fn is_within_cap(&self, cap: &Self) -> bool {
        self.rs_files <= cap.rs_files
            && self.total_lines <= cap.total_lines
            && self.non_wiring_lines <= cap.non_wiring_lines
            && self.atomic_refs <= cap.atomic_refs
            && self.ordering_refs <= cap.ordering_refs
    }

    /// Returns `(violations, improvements)` comparing `self` against `cap`.
    pub fn compare(&self, cap: &Self) -> (Vec<String>, Vec<String>) {
        let pairs = [
            ("rs_files", self.rs_files, cap.rs_files),
            ("total_lines", self.total_lines, cap.total_lines),
            (
                "non_wiring_lines",
                self.non_wiring_lines,
                cap.non_wiring_lines,
            ),
            ("atomic_refs", self.atomic_refs, cap.atomic_refs),
            ("ordering_refs", self.ordering_refs, cap.ordering_refs),
        ];
        let mut viols = Vec::new();
        let mut imps = Vec::new();
        for (name, cur, lim) in pairs {
            if cur > lim {
                viols.push(format!("{name}: {cur} exceeds cap {lim} (+{})", cur - lim));
            } else if cur < lim {
                imps.push(format!("{name}: {cur} < cap {lim} (-{})", lim - cur));
            }
        }
        (viols, imps)
    }
}

/// Returns `true` for thin facade/entrypoint/arch-wiring files.
pub fn is_wiring_file(rel_posix: &str) -> bool {
    rel_posix == "lib.rs" || rel_posix == "main.rs" || rel_posix.starts_with("arch/")
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let rd = fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
    let mut entries = Vec::new();
    for entry in rd {
        let entry = entry.map_err(|e| format!("dir entry {}: {e}", dir.display()))?;
        entries.push(entry.path());
    }
    entries.sort();
    for p in entries {
        if p.is_dir() {
            collect_rs_files(&p, out)?;
        } else if p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(p);
        }
    }
    Ok(())
}

/// Counts `Ordering::*` references using identifier boundaries.
pub fn count_ordering_refs(text: &str) -> u64 {
    ORDERINGS.iter().map(|o| count_word(text, o) as u64).sum()
}

/// Counts `Atomic*` type references using identifier boundaries.
pub fn count_atomic_refs(text: &str) -> u64 {
    ATOMIC_TYPES
        .iter()
        .map(|a| count_word(text, a) as u64)
        .sum()
}

/// Measures thinness metrics across `<repo_root>/crates/kernel/src/**/*.rs`.
pub fn measure_kernel_src(repo_root: &Path) -> Result<FacadeMetrics, String> {
    let ksrc = repo_root.join("crates").join("kernel").join("src");
    if !ksrc.is_dir() {
        return Err(format!(
            "missing kernel source directory: {}",
            ksrc.display()
        ));
    }
    let mut files = Vec::new();
    collect_rs_files(&ksrc, &mut files)?;
    let mut m = FacadeMetrics::default();
    for path in files {
        let rel = path
            .strip_prefix(&ksrc)
            .map_err(|e| e.to_string())?
            .to_string_lossy()
            .replace('\\', "/");
        let bytes = fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
        let text = String::from_utf8_lossy(&bytes);
        let line_count = text.lines().count() as u64;
        m.rs_files += 1;
        m.total_lines += line_count;
        if !is_wiring_file(&rel) {
            m.non_wiring_lines += line_count;
        }
        m.atomic_refs += count_atomic_refs(&text);
        m.ordering_refs += count_ordering_refs(&text);
    }
    Ok(m)
}

/// Loads and validates `formal/kernel-facade-ratchet.json`.
pub fn load_baseline(path: &Path) -> Result<FacadeMetrics, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let val = parse_json(&raw)?;
    let obj = val
        .as_object()
        .ok_or_else(|| "manifest root must be a JSON object".to_string())?;
    if obj.get("schema").and_then(|v| v.as_str()) != Some(SCHEMA) {
        return Err(format!("unexpected schema in {}", path.display()));
    }
    let max = obj
        .get("max")
        .and_then(|v| v.as_object())
        .ok_or_else(|| "manifest missing 'max' object".to_string())?;
    let get = |k: &str| -> Result<u64, String> {
        let n = max
            .get(k)
            .and_then(|v| v.as_i64())
            .ok_or_else(|| format!("max.{k} must be a non-negative integer"))?;
        if n < 0 {
            return Err(format!("max.{k} must be non-negative"));
        }
        Ok(n as u64)
    };
    Ok(FacadeMetrics {
        rs_files: get("rs_files")?,
        total_lines: get("total_lines")?,
        non_wiring_lines: get("non_wiring_lines")?,
        atomic_refs: get("atomic_refs")?,
        ordering_refs: get("ordering_refs")?,
    })
}

fn run_self_test() -> Result<(), String> {
    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let tmp =
        TempDirGuard(std::env::temp_dir().join(format!("elysia_xtask_kf_{}", std::process::id())));
    let _ = fs::remove_dir_all(&tmp.0);
    let ksrc = tmp.0.join("crates/kernel/src");
    fs::create_dir_all(ksrc.join("arch/x86_64")).map_err(|e| e.to_string())?;
    fs::write(ksrc.join("lib.rs"), "pub fn init() {}\n").map_err(|e| e.to_string())?;
    fs::write(ksrc.join("arch/x86_64/boot.rs"), "pub fn boot() {}\n").map_err(|e| e.to_string())?;
    let m = measure_kernel_src(&tmp.0)?;
    if m.rs_files != 2 || m.total_lines != 2 || m.non_wiring_lines != 0 {
        return Err(format!("self-test FAIL (wiring): {m:?}"));
    }
    fs::write(
        ksrc.join("logic.rs"),
        "use core::sync::atomic::Ordering;\npub fn f() { let _ = Ordering::Relaxed; }\n",
    )
    .map_err(|e| e.to_string())?;
    let m2 = measure_kernel_src(&tmp.0)?;
    let (viols, _) = m2.compare(&m);
    if viols.is_empty() {
        return Err("self-test FAIL: expected facade regression violation".to_string());
    }
    let (ok_viols, _) = m2.compare(&m2);
    if !ok_viols.is_empty() {
        return Err(format!("self-test FAIL (exact cap): {ok_viols:?}"));
    }
    println!("kernel-facade-boundary --self-test: PASS");
    Ok(())
}

/// Executes the `kernel-facade-boundary` subcommand.
pub fn run(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let mut update = false;
    let mut json_out = false;
    let mut manifest = repo_root.join("formal").join("kernel-facade-ratchet.json");
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--self-test" => return run_self_test(),
            "--check" => update = false,
            "--update" => update = true,
            "--json" => json_out = true,
            "--manifest" => {
                i += 1;
                manifest = PathBuf::from(args.get(i).ok_or("missing path after --manifest")?);
            }
            other => return Err(format!("unknown arg: {other}")),
        }
        i += 1;
    }

    let actual = measure_kernel_src(repo_root)?;
    if update {
        let caps = if manifest.is_file() {
            let old = load_baseline(&manifest)?;
            let (viols, _) = actual.compare(&old);
            if !viols.is_empty() {
                return Err(format!("refusing to raise cap: {}", viols.join("; ")));
            }
            FacadeMetrics {
                rs_files: actual.rs_files.min(old.rs_files),
                total_lines: actual.total_lines.min(old.total_lines),
                non_wiring_lines: actual.non_wiring_lines.min(old.non_wiring_lines),
                atomic_refs: actual.atomic_refs.min(old.atomic_refs),
                ordering_refs: actual.ordering_refs.min(old.ordering_refs),
            }
        } else {
            actual
        };
        let mut root_obj = BTreeMap::new();
        root_obj.insert("schema".to_string(), JsonValue::Str(SCHEMA.to_string()));
        root_obj.insert(
            "scope".to_string(),
            JsonValue::Str("crates/kernel/src/**/*.rs".to_string()),
        );
        root_obj.insert(
            "wiring_excluded_from_non_wiring_lines".to_string(),
            JsonValue::Array(vec![
                JsonValue::Str("src/lib.rs".to_string()),
                JsonValue::Str("src/main.rs".to_string()),
                JsonValue::Str("src/arch/**".to_string()),
            ]),
        );
        root_obj.insert("max".to_string(), caps.to_json());
        let text = format!("{}\n", JsonValue::Object(root_obj).to_pretty_string());
        if let Some(parent) = manifest.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        fs::write(&manifest, text).map_err(|e| e.to_string())?;
        println!("kernel-facade-boundary: updated {}", manifest.display());
        return Ok(());
    }

    let caps = load_baseline(&manifest)?;
    let (viols, imps) = actual.compare(&caps);
    if json_out {
        let mut out = BTreeMap::new();
        out.insert(
            "status".to_string(),
            JsonValue::Str(if viols.is_empty() { "ok" } else { "failed" }.to_string()),
        );
        out.insert("actual".to_string(), actual.to_json());
        out.insert("max".to_string(), caps.to_json());
        out.insert(
            "violations".to_string(),
            JsonValue::Array(viols.iter().cloned().map(JsonValue::Str).collect()),
        );
        out.insert(
            "improvements".to_string(),
            JsonValue::Array(imps.iter().cloned().map(JsonValue::Str).collect()),
        );
        println!("{}", JsonValue::Object(out).to_pretty_string());
    } else if viols.is_empty() {
        println!(
            "kernel-facade-boundary: OK (rs_files={}/{}, total_lines={}/{}, non_wiring_lines={}/{}, atomic_refs={}/{}, ordering_refs={}/{})",
            actual.rs_files,
            caps.rs_files,
            actual.total_lines,
            caps.total_lines,
            actual.non_wiring_lines,
            caps.non_wiring_lines,
            actual.atomic_refs,
            caps.atomic_refs,
            actual.ordering_refs,
            caps.ordering_refs
        );
    } else {
        for v in &viols {
            eprintln!("ERROR: kernel-facade-boundary: {v}");
        }
    }
    if viols.is_empty() {
        Ok(())
    } else {
        Err(format!("{} violation(s)", viols.len()))
    }
}

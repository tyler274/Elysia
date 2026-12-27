//! Unit and parity tests for `elysia-xtask`.

use std::path::PathBuf;
use std::process::Command;

use elysia_xtask::json::parse_json;
use elysia_xtask::kernel_facade::{load_baseline, measure_kernel_src};
use elysia_xtask::lexer::{eval_int_expr, strip_lean_comments, strip_rust_comments};
use elysia_xtask::proof_drift::{Manifest, check_drift, parse_manifest_fragment};
use elysia_xtask::runners::scan_lean_escapes;
use elysia_xtask::stale_brand::{MAX_ALLOWLIST_ENTRIES, line_matches_stale_brand, scan_repo};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

#[test]
fn json_and_lexer_helpers_work() {
    let v = parse_json(r#"{"a": [1, true, "hi\n"], "b": null}"#).unwrap();
    assert_eq!(v.as_object().unwrap().get("b").unwrap().as_str(), None);
    assert_eq!(eval_int_expr("(1 << 12) + 4u32"), Some(4100));
    assert_eq!(eval_int_expr("0x10_0000"), Some(1_048_576));
    assert_eq!(eval_int_expr("1 << 200"), None);
    let rs = strip_rust_comments("let x = 1; // comment /* nested\n/* a /* b */ c */ let y = 2;");
    assert!(rs.contains("let x = 1;") && rs.contains("let y = 2;") && !rs.contains("nested"));
    let ln = strip_lean_comments("def a := 1 -- tail\n/- outer /- inner -/ -/ def b := 2");
    assert!(ln.contains("def a := 1") && ln.contains("def b := 2") && !ln.contains("inner"));
    assert!(scan_lean_escapes("-- sorry\ntheorem t : True := trivial").is_empty());
    assert!(!scan_lean_escapes("theorem t : True := by sorry").is_empty());
}

#[test]
fn toml_fragment_parser_reads_entries_and_constants() {
    let sample = r#"
[ratchet]
max_unbound_proofs = 0

[[entry]]
proof = "crates/foo/formal/verus/p.rs"
targets = ["crates/foo/src/lib.rs"]
symbols = ["LIMIT"]
constants = { LIMIT = 4096 }
binding = "model-bound"
"#;
    let mut m = Manifest::default();
    parse_manifest_fragment(sample, &mut m).unwrap();
    assert_eq!(m.max_unbound_proofs, Some(0));
    assert_eq!(m.entries.len(), 1);
    assert_eq!(m.entries[0].constants.get("LIMIT"), Some(&4096));
}

#[test]
fn parity_kernel_facade_and_stale_brand_and_drift() {
    let root = repo_root();
    let actual = measure_kernel_src(&root).unwrap();
    let caps = load_baseline(&root.join("formal/kernel-facade-ratchet.json")).unwrap();
    let (viols, _) = actual.compare(&caps);
    assert!(viols.is_empty(), "facade violations: {viols:?}");

    // Compare exit status with legacy Python guard when available.
    if let Ok(out) = Command::new("python3")
        .arg(root.join("scripts/check-kernel-facade-boundary.py"))
        .output()
    {
        assert!(out.status.success());
    }

    let allow = root.join("scripts/stale-brand-allowlist.txt");
    let count = scan_repo(&root, &allow, MAX_ALLOWLIST_ENTRIES).unwrap();
    assert!(count <= MAX_ALLOWLIST_ENTRIES);
    assert!(line_matches_stale_brand(&["CU", "RIE", "_TEST"].concat()));
    assert!(!line_matches_stale_brand("elysia clean line"));

    let (proofs, entries, _, _) = check_drift(&root).unwrap();
    assert!(proofs > 100 && entries == proofs);
}

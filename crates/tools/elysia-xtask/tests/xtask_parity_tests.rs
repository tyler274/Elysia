//! Unit and parity tests for `elysia-xtask`.

use std::path::PathBuf;
use std::process::Command;

use elysia_xtask::json::parse_json;
use elysia_xtask::kernel_facade::{load_baseline, measure_kernel_src};
use elysia_xtask::lexer::{eval_int_expr, strip_lean_comments, strip_rust_comments};
use elysia_xtask::proof_drift::{
    Manifest, check_drift, parse_manifest_fragment, parse_manifest_fragment_with_mode,
};
use elysia_xtask::proof_ratchet::{ScanReport, scan_file_into};
use elysia_xtask::release::{
    BumpKind, SemVer, parse_tier_manifest, sync_dep_line_version, validate_manifest,
};
use elysia_xtask::runners::scan_lean_escapes;
use elysia_xtask::stale_brand::{MAX_ALLOWLIST_ENTRIES, line_matches_stale_brand, scan_repo};
use elysia_xtask::unsafe_ratchet::scan_repo as scan_unsafe_repo;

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

    let (proofs, entries, _, consts) = check_drift(&root).unwrap();
    assert!(proofs > 100 && entries == proofs);
    assert!(consts >= 600, "expected >=600 constants, got {consts}");
}

#[test]
fn proof_drift_rejects_fragment_ratchet_and_parses_subtable_constants() {
    let frag_with_ratchet = r#"
[ratchet]
max_unbound_proofs = 99
"#;
    let mut m = Manifest::default();
    assert!(parse_manifest_fragment_with_mode(frag_with_ratchet, &mut m, false).is_err());

    let subtable = r#"
[[entry]]
proof = "crates/foo/formal/verus/p.rs"
targets = ["crates/foo/src/lib.rs"]
symbols = ["FOO"]
binding = "model-bound"

[entry.constants]
ALPHA = 128
BETA = "0x10"
"#;
    // Use valid integer expression for BETA.
    let subtable = subtable.replace("\"0x10\"", "0x10");
    let mut m2 = Manifest::default();
    parse_manifest_fragment_with_mode(&subtable, &mut m2, false).unwrap();
    assert_eq!(m2.entries.len(), 1);
    assert_eq!(m2.entries[0].constants.get("ALPHA"), Some(&128));
    assert_eq!(m2.entries[0].constants.get("BETA"), Some(&16));
}

#[test]
fn proof_ratchet_detects_escapes_and_aliases() {
    let mut report = ScanReport::default();
    let sample = [
        "use kani::",
        "assume as my_a;\n",
        "fn f() { my_a(true); }\n",
        "#[verifier::",
        "external_body]\nfn g() {}\n",
        "fn h() { ad",
        "mit(); }\n",
    ]
    .concat();
    scan_file_into("crates/x/src/lib.rs", &sample, &mut report);
    let kinds: Vec<&str> = report.escapes.keys().map(|k| k.kind.as_str()).collect();
    assert!(kinds.contains(&"kani::assume"), "kinds={kinds:?}");
    assert!(kinds.contains(&"verus::external_body"), "kinds={kinds:?}");
    assert!(kinds.contains(&"verus::admit"), "kinds={kinds:?}");
}

#[test]
fn unsafe_ratchet_counts_all_items_and_ignores_cfg_test_string_braces() {
    let u = ["un", "safe"].concat();
    let tmp = std::env::temp_dir().join(format!("elysia_xtask_ur_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let src_dir = tmp.join("src");
    std::fs::create_dir_all(&src_dir).unwrap();
    std::fs::write(tmp.join("Cargo.toml"), "[package]\nname = \"t\"\n").unwrap();
    let code = format!(
        "#[cfg(test)]\nmod t {{\n    fn s() {{ let _ = \"{{{{}}\"; {u} {{}} }}\n}}\n\
         pub fn p() {{ {u} {{ let _ = 1; }} }}\n\
         pub {u} fn f() {{}}\n\
         {u} impl Send for () {{}}\n\
         {u} trait T {{}}\n\
         {u} extern \"C\" {{ fn c(); }}\n"
    );
    std::fs::write(src_dir.join("lib.rs"), code).unwrap();
    let (crates, totals) = scan_unsafe_repo(&tmp).unwrap();
    let _ = std::fs::remove_dir_all(&tmp);
    assert_eq!(crates.len(), 1);
    assert_eq!(totals.unsafe_blocks, 1, "totals={totals:?}");
    assert_eq!(totals.unsafe_fns, 1, "totals={totals:?}");
    assert_eq!(totals.unsafe_impls, 1, "totals={totals:?}");
    assert_eq!(totals.unsafe_traits, 1, "totals={totals:?}");
    assert_eq!(totals.unsafe_externs, 1, "totals={totals:?}");
    assert!(!totals.all_targets_forbid);
}

#[test]
fn release_bump_validates_tiers_and_semver_monotonic() {
    let a1 = SemVer::parse("0.1.0-alpha.1").unwrap();
    let a2 = a1.bump(BumpKind::Alpha).unwrap();
    let rel = a2.bump(BumpKind::Patch).unwrap();
    let p1 = rel.bump(BumpKind::Patch).unwrap();
    assert_eq!(a2.to_string(), "0.1.0-alpha.2");
    assert_eq!(rel.to_string(), "0.1.0");
    assert_eq!(p1.to_string(), "0.1.1");
    assert!(a2.is_strictly_greater(&a1));
    assert!(rel.is_strictly_greater(&a2));
    assert!(p1.is_strictly_greater(&rel));
    assert!(!a1.is_strictly_greater(&a1));

    let root = repo_root();
    let text =
        std::fs::read_to_string(root.join("docs/release/elysia-publish-tiers.toml")).unwrap();
    let manifest = parse_tier_manifest(&text).unwrap();
    validate_manifest(&root, &manifest).unwrap();
    assert_eq!(manifest.total_crates, 112);
    assert_eq!(manifest.total_tiers, 8);

    let mut bumped = std::collections::BTreeMap::new();
    bumped.insert("elysia-caps".to_string(), "0.1.1".to_string());
    bumped.insert("elysia-core".to_string(), "0.2.3".to_string());
    assert_eq!(
        sync_dep_line_version(
            r#"caps = { package = "elysia-caps", version = "0.1.0", path = "crates/security/caps" }"#,
            &bumped
        )
        .as_deref(),
        Some(r#"caps = { package = "elysia-caps", version = "0.1.1", path = "crates/security/caps" }"#)
    );
    assert_eq!(
        sync_dep_line_version(
            r#"elysia-core = { version = "0.2.2", path = "crates/core/elysia-core" }"#,
            &bumped
        )
        .as_deref(),
        Some(r#"elysia-core = { version = "0.2.3", path = "crates/core/elysia-core" }"#)
    );
    assert_eq!(
        sync_dep_line_version(r#"bitflags = { version = "2.11.1" }"#, &bumped),
        None
    );
}

#[test]
fn proof_drift_supports_unified_proofs_layout_and_rejects_escape() {
    let tmp = std::env::temp_dir().join(format!("elysia_xtask_pd_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(tmp.join("formal")).unwrap();
    std::fs::create_dir_all(tmp.join("crates/demo/src")).unwrap();
    std::fs::create_dir_all(tmp.join("crates/demo/proofs/verus")).unwrap();
    std::fs::create_dir_all(tmp.join("crates/demo/proofs/lean")).unwrap();
    std::fs::write(
        tmp.join("formal/proof-manifest.toml"),
        "[ratchet]\nmax_unbound_proofs = 0\nmax_orphan_crates = 0\n",
    )
    .unwrap();
    std::fs::write(
        tmp.join("crates/demo/src/lib.rs"),
        "pub const DEMO_MAX: usize = 16;\npub fn demo_fn() {}\n",
    )
    .unwrap();
    std::fs::write(
        tmp.join("crates/demo/proofs/verus/d.rs"),
        "pub const DEMO_MAX: usize = 16;\n",
    )
    .unwrap();
    std::fs::write(
        tmp.join("crates/demo/proofs/lean/D.lean"),
        "def DEMO_MAX : Nat := 16\n",
    )
    .unwrap();
    std::fs::write(
        tmp.join("crates/demo/proofs/manifest.toml"),
        r#"
[[entry]]
proof = "verus/d.rs"
targets = ["../src/lib.rs"]
symbols = ["demo_fn"]
constants = { DEMO_MAX = 16 }
binding = "model-bound"

[[entry]]
proof = "lean/D.lean"
targets = ["../src/lib.rs"]
symbols = ["demo_fn"]
constants = { DEMO_MAX = 16 }
binding = "extracted"
"#,
    )
    .unwrap();

    let (proofs, entries, syms, consts) = check_drift(&tmp).unwrap();
    assert_eq!((proofs, entries, syms, consts), (2, 2, 2, 2));

    std::fs::write(
        tmp.join("crates/demo/proofs/manifest.toml"),
        r#"
[[entry]]
proof = "verus/d.rs"
targets = ["../../../../../etc/passwd"]
symbols = []
binding = "model-bound"
"#,
    )
    .unwrap();
    let err = check_drift(&tmp).unwrap_err();
    let _ = std::fs::remove_dir_all(&tmp);
    assert!(err.contains("escapes repo root"), "err={err}");
}

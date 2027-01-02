//! Unit and parity tests for `elysia-xtask`.

use std::path::PathBuf;
use std::process::Command;

use elysia_xtask::json::{compare_nonneg_decimals, parse_json};
use elysia_xtask::kernel_facade::{load_baseline, measure_kernel_src};
use elysia_xtask::lexer::{eval_int_expr, strip_lean_comments, strip_rust_comments};
use elysia_xtask::model_refinement::{
    PARITY_BINDINGS, ParityBinding, check_parity as check_model_parity,
    extract_symbol_value_from_text,
};
use elysia_xtask::proof_drift::{
    Manifest, check_drift, check_drift_with_manifest, discover_orphan_crates,
    parse_manifest_fragment, parse_manifest_fragment_with_mode,
};
use elysia_xtask::proof_ratchet::{
    ScanReport, check_tcb_against_baseline, check_tcb_against_baseline_exact, measure_tcb,
    scan_file_into, scan_repo as scan_proof_repo,
};
use elysia_xtask::publish_tiers::{
    self_test as publish_tiers_self_test, verify_manifest as verify_publish_tiers,
};
use elysia_xtask::release::{
    BumpKind, SemVer, parse_tier_manifest, sync_dep_line_version, validate_manifest,
};
use elysia_xtask::runners::scan_lean_escapes;
use elysia_xtask::semver_check::{
    SemVer2, read_cargo_version, self_test as semver_self_test, suggest_bump_from_commits,
};
use elysia_xtask::stale_brand::{MAX_ALLOWLIST_ENTRIES, line_matches_stale_brand, scan_repo};
use elysia_xtask::traceability::{
    check_texts, self_test as traceability_self_test, strip_html_comments,
};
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
    assert_eq!(manifest.total_crates, 134);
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

#[test]
fn model_refinement_parity_matches_repo_and_detects_drift() {
    let root = repo_root();
    let (errors, checked) = check_model_parity(&root, PARITY_BINDINGS);
    assert!(errors.is_empty(), "model refinement errors: {errors:?}");
    assert_eq!(checked, PARITY_BINDINGS.len());

    let tmp = std::env::temp_dir().join(format!("elysia_xtask_mr_t_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    std::fs::write(
        tmp.join("v.rs"),
        "pub spec const PAGE_BYTES: nat = 4096;\npub spec const PHASE_DONE: nat = 5;\n",
    )
    .unwrap();
    std::fs::write(
        tmp.join("r.rs"),
        "pub const PAGE_SIZE: usize = 1 << 12;\npub enum Phase { Done = 5, }\n",
    )
    .unwrap();
    let ok = [
        ParityBinding {
            verus_file: "v.rs",
            verus_const: "PAGE_BYTES",
            rust_file: "r.rs",
            rust_const: "PAGE_SIZE",
        },
        ParityBinding {
            verus_file: "v.rs",
            verus_const: "PHASE_DONE",
            rust_file: "r.rs",
            rust_const: "Done",
        },
    ];
    let (errs, n) = check_model_parity(&tmp, &ok);
    assert!(errs.is_empty() && n == 2, "errs={errs:?} n={n}");

    std::fs::write(tmp.join("r.rs"), "pub const PAGE_SIZE: usize = 8192;\n").unwrap();
    let (drift_errs, dn) = check_model_parity(&tmp, &ok[..1]);
    assert_eq!(dn, 1);
    assert!(drift_errs[0].contains("drift detected"), "{drift_errs:?}");

    let (miss_errs, mn) = check_model_parity(&tmp, &ok[1..]);
    let _ = std::fs::remove_dir_all(&tmp);
    assert_eq!(mn, 0);
    assert!(miss_errs[0].contains("missing"), "{miss_errs:?}");
}

#[test]
fn proof_drift_enforces_orphan_cap_and_unbound_binding_and_as_cast() {
    let tmp = std::env::temp_dir().join(format!("elysia_xtask_pd_o_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(tmp.join("formal")).unwrap();
    std::fs::create_dir_all(tmp.join("crates/demo/src")).unwrap();
    std::fs::create_dir_all(tmp.join("crates/demo/proofs/verus")).unwrap();
    std::fs::write(
        tmp.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/demo\"]\n",
    )
    .unwrap();
    std::fs::write(
        tmp.join("crates/demo/Cargo.toml"),
        "[package]\nname = \"demo\"\n",
    )
    .unwrap();
    std::fs::write(
        tmp.join("formal/proof-manifest.toml"),
        "[ratchet]\nmax_unbound_proofs = 1\nmax_orphan_crates = 0\n",
    )
    .unwrap();
    std::fs::write(
        tmp.join("crates/demo/src/lib.rs"),
        "pub const DEMO_MAX: usize = 32 as usize;\npub fn demo_fn() {}\n",
    )
    .unwrap();
    std::fs::write(
        tmp.join("crates/demo/proofs/verus/d.rs"),
        "pub const DEMO_MAX: usize = 32;\n",
    )
    .unwrap();
    std::fs::write(
        tmp.join("crates/demo/proofs/manifest.toml"),
        "[[entry]]\nproof = \"verus/d.rs\"\ntargets = [\"../src/lib.rs\"]\nsymbols = [\"demo_fn\"]\nconstants = { DEMO_MAX = 32 }\nbinding = \"model-bound\"\n",
    )
    .unwrap();
    let stats = check_drift_with_manifest(&tmp, &tmp.join("formal/proof-manifest.toml")).unwrap();
    assert_eq!(stats.orphan_crates, 0);
    assert_eq!(stats.constants_checked, 1);

    // Unbound entry with binding != model-bound must fail.
    std::fs::write(
        tmp.join("crates/demo/proofs/manifest.toml"),
        "[[entry]]\nproof = \"verus/d.rs\"\ntargets = []\nsymbols = []\nbinding = \"direct\"\n",
    )
    .unwrap();
    let unbound_err =
        check_drift_with_manifest(&tmp, &tmp.join("formal/proof-manifest.toml")).unwrap_err();
    assert!(unbound_err.contains("FAILED"), "err={unbound_err}");

    // Restore valid entry and add an orphan crate under crates/.
    std::fs::write(
        tmp.join("crates/demo/proofs/manifest.toml"),
        "[[entry]]\nproof = \"verus/d.rs\"\ntargets = [\"../src/lib.rs\"]\nsymbols = [\"demo_fn\"]\nconstants = { DEMO_MAX = 32 }\nbinding = \"model-bound\"\n",
    )
    .unwrap();
    std::fs::create_dir_all(tmp.join("crates/orphan")).unwrap();
    std::fs::write(
        tmp.join("crates/orphan/Cargo.toml"),
        "[package]\nname = \"orphan\"\n",
    )
    .unwrap();
    assert_eq!(
        discover_orphan_crates(&tmp).unwrap(),
        vec!["crates/orphan".to_string()]
    );
    let orphan_err =
        check_drift_with_manifest(&tmp, &tmp.join("formal/proof-manifest.toml")).unwrap_err();
    let _ = std::fs::remove_dir_all(&tmp);
    assert!(orphan_err.contains("FAILED"), "err={orphan_err}");
}

#[test]
fn proof_ratchet_tcb_matches_repo_and_detects_dropped_forbid() {
    let root = repo_root();
    let tcb = measure_tcb(&root).unwrap();
    assert!(tcb.total_crates >= 100);
    let (crate_cap, loc_cap) =
        check_tcb_against_baseline(&tcb, &root.join("formal/tcb-ratchet.json")).unwrap();
    assert!(tcb.crate_pct_tenths >= crate_cap);
    assert!(tcb.loc_pct_tenths >= loc_cap);

    let tmp = std::env::temp_dir().join(format!("elysia_xtask_tcb_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(tmp.join("crates/demo/src")).unwrap();
    std::fs::write(
        tmp.join("crates/demo/Cargo.toml"),
        "[package]\nname = \"demo\"\n",
    )
    .unwrap();
    std::fs::write(tmp.join("crates/demo/src/lib.rs"), "pub fn f() {}\n").unwrap();
    let baseline = tmp.join("tcb-ratchet.json");
    let kw = ["un", "safe_code"].concat();
    std::fs::write(
        &baseline,
        format!(
            "{{\"crate_share\":{{\"pct\":100,\"forbid_crates\":[\"crates/demo\"]}},\"loc_share\":{{\"pct\":100.0}}}}"
        ),
    )
    .unwrap();
    let tmp_tcb = measure_tcb(&tmp).unwrap();
    let err = check_tcb_against_baseline(&tmp_tcb, &baseline).unwrap_err();
    let _ = std::fs::remove_dir_all(&tmp);
    assert!(err.contains("FAILED"), "kw={kw} err={err}");
}

#[test]
fn json_decimal_exact_comparison_and_tcb_comment_safety() {
    let a = parse_json("94.55").unwrap().as_nonneg_decimal().unwrap();
    let b = parse_json("94.5").unwrap().as_nonneg_decimal().unwrap();
    let c = parse_json("94").unwrap().as_nonneg_decimal().unwrap();
    assert_eq!(
        compare_nonneg_decimals(a, b),
        Some(std::cmp::Ordering::Greater)
    );
    assert_eq!(
        compare_nonneg_decimals(b, a),
        Some(std::cmp::Ordering::Less)
    );
    assert_eq!(
        compare_nonneg_decimals(c, b),
        Some(std::cmp::Ordering::Less)
    );

    // Decoy "crate_share"/"pct" text inside $comment must never fool JSON lookup.
    let tmp = std::env::temp_dir().join(format!("elysia_xtask_tcb_dec_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let kw = ["un", "safe_code"].concat();
    std::fs::create_dir_all(tmp.join("crates/demo/src")).unwrap();
    std::fs::write(
        tmp.join("crates/demo/Cargo.toml"),
        "[package]\nname = \"demo\"\n",
    )
    .unwrap();
    std::fs::write(
        tmp.join("crates/demo/src/lib.rs"),
        format!("#![forbid({kw})]\npub fn f() {{}}\n"),
    )
    .unwrap();
    let baseline = tmp.join("tcb-ratchet.json");
    std::fs::write(
        &baseline,
        "{\"$comment\":\"crate_share { pct: 999 }\",\"crate_share\":{\"pct\":99.95,\"forbid_crates\":[\"crates/demo\"]},\"loc_share\":{\"pct\":100.0}}",
    )
    .unwrap();
    let tcb = measure_tcb(&tmp).unwrap();
    let (cc, lc) = check_tcb_against_baseline_exact(&tcb, &baseline).unwrap();
    assert_eq!(cc, (9995, 2));
    assert_eq!(lc, (100, 0));

    // Multi-digit decimal cap (99.95% > 99.9%) must fail closed rather than truncating to 99.9%.
    let mut lower = tcb.clone();
    lower.crate_pct_tenths = 999;
    let err = check_tcb_against_baseline_exact(&lower, &baseline).unwrap_err();
    let _ = std::fs::remove_dir_all(&tmp);
    assert!(err.contains("FAILED"), "err={err}");

    // Non-ASCII character immediately preceding an enum discriminant must not truncate via `as u8`.
    let non_ascii = "pub enum E { \u{0141}Done = 7, Ok = 9, }";
    assert_eq!(extract_symbol_value_from_text(non_ascii, "Ok"), Some(9));
    assert_eq!(extract_symbol_value_from_text(non_ascii, "Done"), Some(7));
}

#[test]
fn proof_ratchet_counts_miri_tests_and_doctests_on_repo() {
    let root = repo_root();
    let report = scan_proof_repo(&root).unwrap();
    assert!(
        report.counts.miri_tests >= 1900,
        "miri_tests={}",
        report.counts.miri_tests
    );
    assert!(
        report.counts.miri_doctests >= 20,
        "miri_doctests={}",
        report.counts.miri_doctests
    );
}

#[test]
fn semver_check_parity_and_large_numeric_ordering() {
    semver_self_test().unwrap();
    let root = repo_root();
    let ver = read_cargo_version(&root.join("crates/kernel/Cargo.toml")).unwrap();
    let parsed = SemVer2::parse(&ver).unwrap();
    assert_eq!(parsed.to_string(), ver);

    let small = SemVer2::parse("10000000000000000000000.0.0").unwrap();
    let big = SemVer2::parse("99999999999999999999999.0.0").unwrap();
    assert_eq!(small.cmp_precedence(&big), std::cmp::Ordering::Less);
    assert_eq!(
        suggest_bump_from_commits(&["perf(io): batch reads"]),
        "patch"
    );
    assert_eq!(
        suggest_bump_from_commits(&["refactor(net): clean up", "feat(vmm): cap"]),
        "minor"
    );
}

#[test]
fn traceability_parity_and_multiline_comment_stripping() {
    traceability_self_test().unwrap();
    assert_eq!(
        strip_html_comments("before<!-- first\nsecond -->after\n"),
        "before\nafter\n"
    );
    let body = concat!(
        "## Traceability\nRefs DAB-123\n<!-- Refs DAB-NNN -->\n",
        "## Summary\nS\n## Verification\nV\n## Unverified\nU\n## Impact\nI\n## Safety\nOk\n",
    );
    let human_commit = "feat: ok\nCo-Authored-By: Jane Abbot <jane@example.com>\n";
    assert!(check_texts(body, human_commit).is_ok());

    let bot_commit = "feat: x\nCo-Authored-By: helper [bot] <h@example.com>\n";
    assert!(check_texts(body, bot_commit).is_err());

    let leaked_placeholder = format!("{body}Refs DAB-NNN\n");
    assert!(check_texts(&leaked_placeholder, human_commit).is_err());
}

#[test]
fn publish_tiers_parity_matches_repo_and_self_test() {
    publish_tiers_self_test().unwrap();
    let root = repo_root();
    let (errors, total_crates, total_tiers) =
        verify_publish_tiers(&root, &root.join("docs/release/elysia-publish-tiers.toml")).unwrap();
    assert!(errors.is_empty(), "publish-tiers errors: {errors:?}");
    assert_eq!(total_crates, 134);
    assert_eq!(total_tiers, 8);
}

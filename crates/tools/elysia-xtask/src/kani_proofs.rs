//! Assume-free Kani bounded model-checking proofs for `elysia-xtask`.

use crate::kernel_facade::{FacadeMetrics, is_wiring_file};
use crate::lexer::is_ident_byte;

#[kani::proof]
fn kani_facade_metrics_within_cap_monotonic() {
    let actual = FacadeMetrics {
        rs_files: kani::any(),
        total_lines: kani::any(),
        non_wiring_lines: kani::any(),
        atomic_refs: kani::any(),
        ordering_refs: kani::any(),
    };
    let cap = FacadeMetrics {
        rs_files: kani::any(),
        total_lines: kani::any(),
        non_wiring_lines: kani::any(),
        atomic_refs: kani::any(),
        ordering_refs: kani::any(),
    };
    assert_eq!(
        actual.is_within_cap(&cap),
        actual.rs_files <= cap.rs_files
            && actual.total_lines <= cap.total_lines
            && actual.non_wiring_lines <= cap.non_wiring_lines
            && actual.atomic_refs <= cap.atomic_refs
            && actual.ordering_refs <= cap.ordering_refs
    );
    assert!(actual.is_within_cap(&actual));
}

#[kani::proof]
fn kani_lexer_ident_and_wiring_sound() {
    let b: u8 = kani::any();
    assert_eq!(is_ident_byte(b), b.is_ascii_alphanumeric() || b == b'_');
    assert!(is_wiring_file("lib.rs"));
    assert!(is_wiring_file("main.rs"));
    assert!(is_wiring_file("arch/x86_64/boot.rs"));
    assert!(!is_wiring_file("drivers/foo.rs"));
}

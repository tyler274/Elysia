#![forbid(unsafe_code)]

use vfs::path::{Path, PathWalkStack};
use vfs::pathbuf::PathBuf;

fn drain_stack(path: &str) -> Vec<String> {
    let mut stack = PathWalkStack::new(Path::new(path));
    let mut out = Vec::new();
    while let Some(comp) = stack.pop_next() {
        out.push(comp.as_str().to_owned());
        stack.restore_remainder(comp);
    }
    assert!(stack.is_empty());
    out
}

#[test]
fn path_walk_stack_handles_empty_slash_only_and_repeated_slashes() {
    for input in ["", "/", "//", "///", "////////"] {
        let mut stack = PathWalkStack::new(Path::new(input));
        assert!(stack.is_empty(), "input={input:?}");
        assert!(stack.pop_next().is_none(), "input={input:?}");
        assert!(stack.is_empty(), "input={input:?}");
    }

    assert_eq!(drain_stack("///a///b///c///"), vec!["a", "b", "c"]);
    assert_eq!(drain_stack("single"), vec!["single"]);
    assert_eq!(drain_stack("single/"), vec!["single"]);
    assert_eq!(drain_stack("/./../a/./"), vec![".", "..", "a", "."]);
}

#[test]
fn path_walk_stack_preserves_trailing_slash_on_symlink_targets() {
    for slash_target in ["/", "//", "///"] {
        let mut stack = PathWalkStack::new(Path::new("/link/after"));
        let first = stack.pop_next().unwrap();
        assert_eq!(first.as_str(), "link");
        stack.restore_remainder(first);
        stack.push_symlink(PathBuf::from(slash_target));
        assert!(!stack.is_empty());

        let second = stack.pop_next().unwrap();
        assert_eq!(second.as_str(), ".", "target={slash_target:?}");
        stack.restore_remainder(second);

        let third = stack.pop_next().unwrap();
        assert_eq!(third.as_str(), "after", "target={slash_target:?}");
        stack.restore_remainder(third);
        assert!(stack.is_empty());
    }

    // Empty symlink target is ignored and does not disturb the remaining root tail.
    let mut stack = PathWalkStack::new(Path::new("/link/tail"));
    let first = stack.pop_next().unwrap();
    assert_eq!(first.as_str(), "link");
    stack.restore_remainder(first);
    stack.push_symlink(PathBuf::from(""));
    let second = stack.pop_next().unwrap();
    assert_eq!(second.as_str(), "tail");
    stack.restore_remainder(second);
    assert!(stack.is_empty());

    // Symlink target with trailing slash after components emits components then synthetic ".".
    let mut trailing = PathWalkStack::new(Path::new("/sym/end"));
    let c0 = trailing.pop_next().unwrap();
    assert_eq!(c0.as_str(), "sym");
    trailing.restore_remainder(c0);
    trailing.push_symlink(PathBuf::from("dir/sub/"));
    let mut got = Vec::new();
    while let Some(c) = trailing.pop_next() {
        got.push(c.as_str().to_owned());
        trailing.restore_remainder(c);
    }
    assert_eq!(got, vec!["dir", "sub", ".", "end"]);
}

#[test]
fn path_walk_stack_bounds_caller_driven_symlink_loop_without_panic() {
    // PathWalkStack itself stores pushed symlink frames LIFO; loop termination is
    // enforced by VFS::walk_raw via MAX_SYMLINK. Simulate a self-referential loop
    // hitting a depth limit and verify clean unwinding and drop.
    const MAX_SYMLINK: usize = 40;
    let mut stack = PathWalkStack::new(Path::new("/loop/tail"));
    let mut hops = 0usize;
    let mut looped = false;
    while let Some(comp) = stack.pop_next() {
        let name = comp.as_str().to_owned();
        stack.restore_remainder(comp);
        if name == "loop" {
            hops += 1;
            if hops > MAX_SYMLINK {
                looped = true;
                break;
            }
            stack.push_symlink(PathBuf::from("loop/nested/"));
            assert!(!stack.is_empty());
        }
    }
    assert!(looped);
    assert_eq!(hops, MAX_SYMLINK + 1);
    assert!(!stack.is_empty());
    drop(stack);
}

#[test]
fn path_walk_stack_handles_utf8_boundaries_and_oversized_components() {
    // Raw invalid UTF-8 bytes are rejected at the &str boundary before Path::new.
    for invalid in [
        &[0xFF][..],
        &[0xC3, 0x28][..],
        &[0x2F, 0x80, 0x2F][..],
        &[0xF0, 0x90, 0x80][..],
    ] {
        assert!(core::str::from_utf8(invalid).is_err());
    }

    // 2-, 3-, and 4-byte UTF-8 codepoints adjacent to '/' must slice intact.
    let multi = "/caf\u{00e9}/\u{65e5}\u{672c}\u{8a9e}/\u{1f980}/end";
    assert_eq!(
        drain_stack(multi),
        vec![
            "caf\u{00e9}",
            "\u{65e5}\u{672c}\u{8a9e}",
            "\u{1f980}",
            "end"
        ]
    );

    // Oversized path components (255, 256, 4096 bytes) pass through intact without truncation.
    for size in [255usize, 256, 4096] {
        let comp = "x".repeat(size);
        let full = format!("/{comp}/tail");
        let got = drain_stack(&full);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].len(), size);
        assert_eq!(got[1], "tail");
    }

    // Oversized symlink component preserves tail cleanly.
    let big_sym = format!("{}/after", "z".repeat(4096));
    let mut stack = PathWalkStack::new(Path::new("/s/final"));
    let first = stack.pop_next().unwrap();
    assert_eq!(first.as_str(), "s");
    stack.restore_remainder(first);
    stack.push_symlink(PathBuf::from(big_sym.as_str()));
    let s0 = stack.pop_next().unwrap();
    assert_eq!(s0.as_str().len(), 4096);
    stack.restore_remainder(s0);
    let s1 = stack.pop_next().unwrap();
    assert_eq!(s1.as_str(), "after");
    stack.restore_remainder(s1);
    let s2 = stack.pop_next().unwrap();
    assert_eq!(s2.as_str(), "final");
    stack.restore_remainder(s2);
    assert!(stack.is_empty());
}

#[test]
fn path_walk_stack_dropping_component_without_restore_discards_only_symlink_tail() {
    let mut stack = PathWalkStack::new(Path::new("/sym/root_tail"));
    let first = stack.pop_next().unwrap();
    assert_eq!(first.as_str(), "sym");
    stack.restore_remainder(first);

    stack.push_symlink(PathBuf::from("a/b/c"));
    let popped = stack.pop_next().unwrap();
    assert_eq!(popped.as_str(), "a");
    // Deliberately drop without restore_remainder: only symlink tail ("b/c") is dropped;
    // the outer root_rem ("/root_tail") remains intact.
    drop(popped);

    let next = stack.pop_next().unwrap();
    assert_eq!(next.as_str(), "root_tail");
    stack.restore_remainder(next);
    assert!(stack.is_empty());
}

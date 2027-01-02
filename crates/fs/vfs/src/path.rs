//! A module for path manipulation that works with string slices.
//!
//! Re-exports [`Path`] and [`Components`] from `elysia-core` so
//! `vfs` stays `#![forbid(unsafe_code)]`.

pub use elysia_core::path::{Components, Path};

use crate::pathbuf::PathBuf;
use alloc::vec::Vec;

#[inline]
fn next_comp_range(s: &str) -> Option<(usize, usize)> {
    let bytes = s.as_bytes();
    let mut start = 0;
    while start < bytes.len() && bytes[start] == b'/' {
        start += 1;
    }
    if start == bytes.len() {
        return None;
    }
    let mut end = start;
    while end < bytes.len() && bytes[end] != b'/' {
        end += 1;
    }
    Some((start, end))
}

/// One component popped from [`PathWalkStack`] without allocating a `String`.
pub struct WalkComponent<'a>(WalkComponentInner<'a>);

enum WalkComponentInner<'a> {
    Root(&'a str),
    Symlink {
        buf: PathBuf,
        start: usize,
        end: usize,
        need_dot: bool,
        has_more: bool,
    },
    TrailingDot,
}

impl WalkComponent<'_> {
    /// Returns the component string slice.
    #[inline]
    pub fn as_str(&self) -> &str {
        match &self.0 {
            WalkComponentInner::Root(s) => s,
            WalkComponentInner::Symlink {
                buf, start, end, ..
            } => &buf.as_str()[*start..*end],
            WalkComponentInner::TrailingDot => ".",
        }
    }
}

/// Zero-allocation LIFO path-component stack for VFS pathname resolution.
///
/// Borrows components directly from the initial `&Path` and only allocates
/// inside `symlinks` when a symlink target is expanded via [`Self::push_symlink`].
/// Every entry stored in `symlinks` yields at least one component, so
/// [`Self::is_empty`] accurately mirrors whether further components remain.
pub struct PathWalkStack<'a> {
    root_rem: &'a str,
    symlinks: Vec<(PathBuf, usize, bool)>,
}

impl<'a> PathWalkStack<'a> {
    /// Creates a new stack starting at `path`.
    #[inline]
    pub fn new(path: &'a Path) -> Self {
        Self {
            root_rem: path.as_str(),
            symlinks: Vec::new(),
        }
    }

    /// Returns `true` when no further components remain in the stack.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.symlinks.is_empty() && next_comp_range(self.root_rem).is_none()
    }

    /// Pops the next path component, or returns `None` when exhausted.
    #[inline]
    pub fn pop_next(&mut self) -> Option<WalkComponent<'a>> {
        while let Some((buf, pos, need_dot)) = self.symlinks.pop() {
            if let Some((s, e)) = next_comp_range(&buf.as_str()[pos..]) {
                let start = pos + s;
                let end = pos + e;
                let has_more = need_dot || next_comp_range(&buf.as_str()[end..]).is_some();
                return Some(WalkComponent(WalkComponentInner::Symlink {
                    buf,
                    start,
                    end,
                    need_dot,
                    has_more,
                }));
            }
            if need_dot {
                return Some(WalkComponent(WalkComponentInner::TrailingDot));
            }
        }
        let (s, e) = next_comp_range(self.root_rem)?;
        let comp = &self.root_rem[s..e];
        self.root_rem = &self.root_rem[e..];
        Some(WalkComponent(WalkComponentInner::Root(comp)))
    }

    /// Returns the unread tail of a symlink component back to the stack after
    /// the caller finishes borrowing [`WalkComponent::as_str`].
    #[inline]
    pub fn restore_remainder(&mut self, comp: WalkComponent<'a>) {
        if let WalkComponent(WalkComponentInner::Symlink {
            buf,
            end,
            need_dot,
            has_more: true,
            ..
        }) = comp
        {
            self.symlinks.push((buf, end, need_dot));
        }
    }

    /// Prepends a symlink target onto the top of the stack, preserving trailing
    /// slash semantics by emitting a synthetic `"."`.
    #[inline]
    pub fn push_symlink(&mut self, target: PathBuf) {
        let trailing_dot = target.as_str().ends_with('/');
        if trailing_dot || next_comp_range(target.as_str()).is_some() {
            self.symlinks.push((target, 0, trailing_dot));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Path;
    use alloc::vec::Vec;

    #[test]
    fn test_new_path() {
        let p = Path::new("/a/b/c");
        assert_eq!(p.as_str(), "/a/b/c");
    }

    #[test]
    fn test_is_absolute() {
        assert!(Path::new("/").is_absolute());
        assert!(Path::new("/a/b").is_absolute());
        assert!(!Path::new("a/b").is_absolute());
        assert!(!Path::new("").is_absolute());
    }

    #[test]
    fn test_is_relative() {
        assert!(Path::new("a/b").is_relative());
        assert!(Path::new("").is_relative());
        assert!(!Path::new("/a/b").is_relative());
    }

    #[test]
    fn test_components() {
        let p = Path::new("/a/b/c");
        let mut comps = p.components();
        assert_eq!(comps.next(), Some("a"));
        assert_eq!(comps.next(), Some("b"));
        assert_eq!(comps.next(), Some("c"));
        assert_eq!(comps.next(), None);

        let p2 = Path::new("a//b/./c/");
        assert_eq!(p2.components().collect::<Vec<_>>(), vec!["a", "b", "c"]);
    }

    #[test]
    fn test_join() {
        assert_eq!(Path::new("/a/b").join(Path::new("c/d")), "/a/b/c/d".into());
        assert_eq!(Path::new("/a/b/").join(Path::new("c")), "/a/b/c".into());
        assert_eq!(Path::new("a").join(Path::new("b")), "a/b".into());
        assert_eq!(Path::new("/a").join(Path::new("/b")), "/b".into());
        assert_eq!(Path::new("").join(Path::new("a")), "a".into());
    }

    #[test]
    fn test_strip_prefix() {
        let p = Path::new("/a/b/c");
        assert_eq!(p.strip_prefix(Path::new("/a")), Some(Path::new("b/c")));
        assert_eq!(p.strip_prefix(Path::new("/a/b")), Some(Path::new("c")));
        assert_eq!(p.strip_prefix(Path::new("/a/b/c")), Some(Path::new("")));
        assert_eq!(p.strip_prefix(Path::new("/d")), None);
        assert_eq!(p.strip_prefix(Path::new("/a/b/c/d")), None);
        assert_eq!(Path::new("/a/bc").strip_prefix(Path::new("/a/b")), None);
    }

    #[test]
    fn test_parent() {
        assert_eq!(Path::new("/a/b/c").parent(), Some(Path::new("/a/b")));
        assert_eq!(Path::new("/a/b").parent(), Some(Path::new("/a")));
        assert_eq!(Path::new("/a").parent(), None);
        assert_eq!(Path::new("/").parent(), None);
        assert_eq!(Path::new("a/b").parent(), Some(Path::new("a")));
        assert_eq!(Path::new("a").parent(), None);
    }

    #[test]
    fn test_file_name() {
        assert_eq!(Path::new("/a/b/c.txt").file_name(), Some("c.txt"));
        assert_eq!(Path::new("/a/b/").file_name(), Some("b"));
        assert_eq!(Path::new("c.txt").file_name(), Some("c.txt"));
        assert_eq!(Path::new("/").file_name(), None);
        assert_eq!(Path::new(".").file_name(), None);
    }

    #[test]
    fn test_path_walk_stack_borrows_and_expands_symlinks() {
        use super::PathWalkStack;
        use crate::pathbuf::PathBuf;
        use alloc::string::String;

        for empty in ["", "/", "///"] {
            let mut s = PathWalkStack::new(Path::new(empty));
            assert!(s.is_empty());
            assert!(s.pop_next().is_none());
        }

        let mut stack = PathWalkStack::new(Path::new("/proc/self/stat"));
        let mut got = Vec::new();
        while let Some(c) = stack.pop_next() {
            got.push(String::from(c.as_str()));
            stack.restore_remainder(c);
        }
        assert_eq!(got, vec!["proc", "self", "stat"]);
        assert!(stack.is_empty());

        // Expand relative, trailing-slash, and nested symlinks in LIFO order.
        let mut nested = PathWalkStack::new(Path::new("/a//b/c/"));
        let mut seq = Vec::new();
        while let Some(c) = nested.pop_next() {
            let name = String::from(c.as_str());
            nested.restore_remainder(c);
            seq.push(name.clone());
            match name.as_str() {
                "b" => {
                    assert!(!nested.is_empty());
                    nested.push_symlink(PathBuf::from("x/y/"));
                }
                "x" => {
                    assert!(!nested.is_empty());
                    nested.push_symlink(PathBuf::from("/p/q"));
                }
                "q" => nested.push_symlink(PathBuf::from("")),
                _ => {}
            }
        }
        assert_eq!(seq, vec!["a", "b", "x", "p", "q", "y", ".", "c"]);
        assert!(nested.is_empty());

        // Slash-only symlink target emits synthetic ".".
        let mut root_sym = PathWalkStack::new(Path::new("/link/tail"));
        let c0 = root_sym.pop_next().unwrap();
        assert_eq!(c0.as_str(), "link");
        root_sym.restore_remainder(c0);
        root_sym.push_symlink(PathBuf::from("/"));
        assert!(!root_sym.is_empty());
        let c1 = root_sym.pop_next().unwrap();
        assert_eq!(c1.as_str(), ".");
        root_sym.restore_remainder(c1);
        let c2 = root_sym.pop_next().unwrap();
        assert_eq!(c2.as_str(), "tail");
        root_sym.restore_remainder(c2);
        assert!(root_sym.is_empty());

        // Multi-byte UTF-8 components slice strictly on '/' boundaries.
        let mut utf8 = PathWalkStack::new(Path::new("/tmp/caf\u{00e9}/ok"));
        let mut ugot = Vec::new();
        while let Some(c) = utf8.pop_next() {
            ugot.push(String::from(c.as_str()));
            utf8.restore_remainder(c);
        }
        assert_eq!(ugot, vec!["tmp", "caf\u{00e9}", "ok"]);
    }
}

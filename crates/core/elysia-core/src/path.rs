//! A module for path manipulation that works with string slices.
//!
//! This module provides a `#[repr(transparent)]` [`Path`] wrapper around `str`,
//! offering methods for path inspection and manipulation.

#[cfg(feature = "alloc")]
use alloc::borrow::ToOwned;

#[cfg(feature = "alloc")]
use super::pathbuf::PathBuf;

/// Represents a path slice, akin to `str`.
///
/// This struct is `#[repr(transparent)]` over `str`, so `&str` can be viewed
/// as `&Path` with zero cost or allocation.
#[repr(transparent)]
#[derive(Debug, Eq, PartialEq, PartialOrd, Ord, Hash)]
pub struct Path {
    inner: str,
}

impl Path {
    /// Creates a new `Path` from a string slice.
    ///
    /// This is a cost-free conversion.
    ///
    /// # Examples
    ///
    /// ```
    /// use elysia_core::path::Path;
    ///
    /// let path = Path::new("/usr/bin/ls");
    /// assert_eq!(path.as_str(), "/usr/bin/ls");
    /// ```
    pub fn new<S: AsRef<str> + ?Sized>(s: &S) -> &Self {
        let s = s.as_ref();
        // SAFETY: `Path` is `#[repr(transparent)]` over `str`, so `*const str`
        // and `*const Path` have identical layout, alignment, and slice length
        // metadata. The returned lifetime is tied to `s`.
        unsafe { &*(s as *const str as *const Path) }
    }

    /// Returns the underlying string slice.
    ///
    /// # Examples
    ///
    /// ```
    /// use elysia_core::path::Path;
    ///
    /// let path = Path::new("/etc/passwd");
    /// assert_eq!(path.as_str(), "/etc/passwd");
    /// ```
    pub fn as_str(&self) -> &str {
        &self.inner
    }

    /// Determines whether the path is absolute.
    ///
    /// An absolute path starts with a `/`.
    ///
    /// # Examples
    ///
    /// ```
    /// use elysia_core::path::Path;
    ///
    /// assert!(Path::new("/home/user").is_absolute());
    /// assert!(!Path::new("home/user").is_absolute());
    /// ```
    pub fn is_absolute(&self) -> bool {
        self.inner.starts_with('/')
    }

    /// Determines whether the path is relative.
    ///
    /// A relative path does not start with a `/`.
    ///
    /// # Examples
    ///
    /// ```
    /// use elysia_core::path::Path;
    ///
    /// assert!(Path::new("src/main.rs").is_relative());
    /// assert!(!Path::new("/src/main.rs").is_relative());
    /// ```
    pub fn is_relative(&self) -> bool {
        !self.is_absolute()
    }

    /// Produces an iterator over the components of the path.
    ///
    /// Components are the non-empty parts of the path separated by `/`.
    /// Repeated separators are ignored.
    ///
    /// # Examples
    ///
    /// ```
    /// use elysia_core::path::Path;
    ///
    /// let path = Path::new("/some//path/./file.txt");
    /// let components: Vec<_> = path.components().collect();
    /// assert_eq!(components, vec!["some", "path", "file.txt"]);
    /// ```
    pub fn components(&self) -> Components<'_> {
        Components {
            remaining: &self.inner,
        }
    }

    /// Joins two paths together.
    ///
    /// This will allocate a new [`PathBuf`] to hold the joined path. If the
    /// `other` path is absolute, it replaces the current one.
    ///
    /// # Examples
    ///
    /// ```
    /// use elysia_core::path::Path;
    /// use elysia_core::pathbuf::PathBuf;
    ///
    /// let path1 = Path::new("/usr/local");
    /// let path2 = Path::new("bin/rustc");
    /// assert_eq!(path1.join(path2), PathBuf::from("/usr/local/bin/rustc"));
    ///
    /// let path3 = Path::new("/etc/init.d");
    /// assert_eq!(path1.join(path3), PathBuf::from("/etc/init.d"));
    /// ```
    #[cfg(feature = "alloc")]
    pub fn join(&self, other: &Path) -> PathBuf {
        let mut ret: PathBuf = PathBuf::with_capacity(self.inner.len() + other.inner.len());

        ret.push(self);
        ret.push(other);

        ret
    }

    /// Strips a prefix from the path.
    ///
    /// If the path starts with `base`, returns a new `Path` slice with the
    /// prefix removed. Otherwise, returns `None`.
    ///
    /// # Examples
    ///
    /// ```
    /// use elysia_core::path::Path;
    ///
    /// let path = Path::new("/usr/lib/x86_64-linux-gnu");
    /// let prefix = Path::new("/usr");
    ///
    /// assert_eq!(path.strip_prefix(prefix), Some(Path::new("lib/x86_64-linux-gnu")));
    /// assert_eq!(prefix.strip_prefix(path), None);
    /// ```
    pub fn strip_prefix(&self, base: &Path) -> Option<&Path> {
        let full = self.inner.as_bytes();
        let pfx = base.inner.as_bytes();
        if pfx.len() > full.len() || &full[..pfx.len()] != pfx {
            return None;
        }
        if pfx.len() == full.len() {
            return Some(Path::new(""));
        }
        // `b'/'` is pure ASCII (< 0x80), so byte offsets after `/` are always
        // valid UTF-8 character boundaries.
        if full[pfx.len()] == b'/' {
            let start = if pfx.ends_with(b"/") {
                pfx.len()
            } else {
                pfx.len() + 1
            };
            return Some(Path::new(&self.inner[start..]));
        }
        None
    }

    /// Returns the parent directory of the path.
    ///
    /// Returns `None` if the path is a root directory or has no parent.
    ///
    /// # Examples
    ///
    /// ```
    /// use elysia_core::path::Path;
    ///
    /// let path = Path::new("/foo/bar");
    /// assert_eq!(path.parent(), Some(Path::new("/foo")));
    ///
    /// let path_root = Path::new("/");
    /// assert_eq!(path_root.parent(), None);
    /// ```
    pub fn parent(&self) -> Option<&Path> {
        let bytes = self.inner.as_bytes();
        let mut end = bytes.len();

        // Skip trailing slashes and `.` segments to locate the final component.
        loop {
            while end > 0 && bytes[end - 1] == b'/' {
                end -= 1;
            }
            if end == 0 {
                return None;
            }
            let mut start = end;
            while start > 0 && bytes[start - 1] != b'/' {
                start -= 1;
            }
            if &bytes[start..end] == b"." {
                end = start;
                continue;
            }
            end = start;
            break;
        }

        // Skip separating slashes and any intermediate `.` segments preceding
        // the removed final component to find the parent's end offset.
        loop {
            while end > 0 && bytes[end - 1] == b'/' {
                end -= 1;
            }
            if end == 0 {
                return None;
            }
            let mut start = end;
            while start > 0 && bytes[start - 1] != b'/' {
                start -= 1;
            }
            if &bytes[start..end] == b"." {
                end = start;
                continue;
            }
            break;
        }

        Some(Path::new(&self.inner[..end]))
    }

    /// Returns the final component of the path, if there is one.
    ///
    /// This is the file name for a file path, or the directory name for a
    /// directory path.
    ///
    /// # Examples
    ///
    /// ```
    /// use elysia_core::path::Path;
    ///
    /// assert_eq!(Path::new("/home/user/file.txt").file_name(), Some("file.txt"));
    /// assert_eq!(Path::new("/home/user/").file_name(), Some("user"));
    /// assert_eq!(Path::new("/").file_name(), None);
    /// ```
    pub fn file_name(&self) -> Option<&str> {
        self.components().last()
    }
}

impl AsRef<Path> for str {
    fn as_ref(&self) -> &Path {
        Path::new(self)
    }
}

impl AsRef<Path> for Path {
    fn as_ref(&self) -> &Path {
        self
    }
}

#[cfg(feature = "alloc")]
impl ToOwned for Path {
    type Owned = PathBuf;

    fn to_owned(&self) -> Self::Owned {
        PathBuf::from(self.as_str())
    }
}

/// An iterator over the components of a [`Path`].
#[derive(Clone, Debug)]
pub struct Components<'a> {
    remaining: &'a str,
}

impl<'a> Iterator for Components<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<Self::Item> {
        let bytes = self.remaining.as_bytes();
        let mut pos = 0usize;
        loop {
            while pos < bytes.len() && bytes[pos] == b'/' {
                pos += 1;
            }
            if pos >= bytes.len() {
                self.remaining = "";
                return None;
            }
            let start = pos;
            while pos < bytes.len() && bytes[pos] != b'/' {
                pos += 1;
            }
            let component = &self.remaining[start..pos];
            if component == "." {
                continue;
            }
            self.remaining = &self.remaining[pos..];
            return Some(component);
        }
    }
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use super::Path;
    use alloc::vec::Vec;

    #[test]
    fn components_and_parent_handle_dup_slashes_dots_and_utf8() {
        let p = Path::new("/a//b/./c/./");
        assert_eq!(p.components().collect::<Vec<_>>(), ["a", "b", "c"]);
        assert_eq!(p.parent(), Some(Path::new("/a//b")));
        assert_eq!(Path::new("/a/./b").parent(), Some(Path::new("/a")));
        assert_eq!(Path::new("/././a").parent(), None);
        assert_eq!(Path::new("/a/b/c.txt").parent(), Some(Path::new("/a/b")));
        assert_eq!(Path::new("/café/über").parent(), Some(Path::new("/café")));
        assert_eq!(Path::new("a/b").parent(), Some(Path::new("a")));
        assert_eq!(Path::new("a").parent(), None);
        assert_eq!(Path::new("/").parent(), None);
        assert_eq!(Path::new("").parent(), None);
        assert_eq!(
            Path::new("/a/b/").strip_prefix(Path::new("/a/b")),
            Some(Path::new(""))
        );
        assert_eq!(Path::new("/a/bc").strip_prefix(Path::new("/a/b")), None);

        // Deeply repeated `.` segments must iterate without recursion.
        let deep_dots = alloc::format!("/{}leaf", "./".repeat(1024));
        assert_eq!(
            Path::new(&deep_dots).components().collect::<Vec<_>>(),
            ["leaf"]
        );
    }
}

//! Validated ASCII route paths and prefixes.

use snafu::Snafu;

use super::ConfigError;

/// A validated ASCII request path or path prefix, cookie- and header-safe by
/// construction: starts with `/` and contains no `?`, `#`, `;`, control
/// characters, or non-ASCII bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutePath(String);

impl RoutePath {
    /// Validates `path` (must be ASCII and start with `/`; no `?`, `#`, `;`, or
    /// control chars) and wraps it.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidRoutePath`] with the offending value and reason.
    pub fn new(path: impl Into<String>) -> Result<Self, InvalidRoutePath> {
        let path = path.into();
        if !path.starts_with('/') {
            return Err(InvalidRoutePath {
                path,
                reason: "must start with '/'",
            });
        }
        if path.contains('?') || path.contains('#') || path.contains(';') {
            return Err(InvalidRoutePath {
                path,
                reason: "must not contain '?', '#', or ';'",
            });
        }
        if path.bytes().any(|b| b.is_ascii_control()) {
            return Err(InvalidRoutePath {
                path,
                reason: "must not contain ASCII control characters",
            });
        }
        if !path.is_ascii() {
            return Err(InvalidRoutePath {
                path,
                reason: "must contain only ASCII characters; percent-encode non-ASCII path bytes",
            });
        }
        Ok(Self(path))
    }

    /// Validates `path`, mapping a rejection through `make_error`.
    pub(super) fn validated(
        path: String,
        make_error: impl FnOnce(String, &'static str) -> ConfigError,
    ) -> Result<Self, ConfigError> {
        Self::new(path).map_err(|InvalidRoutePath { path, reason }| make_error(path, reason))
    }

    /// The validated path as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Removes this path prefix from `path` when it ends on a path-segment
    /// boundary. The returned path always starts with `/`.
    ///
    /// `/app` therefore matches `/app` and `/app/page`, but not
    /// `/application`. A root prefix is a no-op, while a trailing slash in the
    /// prefix is retained as the returned path's leading slash.
    pub(crate) fn strip_from<'a>(&self, path: &'a str) -> Option<&'a str> {
        let prefix = self.as_str();

        if prefix == "/" {
            return path.starts_with('/').then_some(path);
        }

        let remainder = path.strip_prefix(prefix)?;
        if prefix.ends_with('/') {
            return Some(&path[prefix.len() - 1..]);
        }
        if remainder.is_empty() {
            return Some(&path[..1]);
        }
        remainder.starts_with('/').then_some(remainder)
    }

    /// The root path `/`. Infallible — `/` is always cookie- and header-safe.
    #[must_use]
    pub fn root() -> Self {
        Self("/".to_owned())
    }
}

/// Error returned by [`RoutePath::new`] when a path fails validation.
#[derive(Debug, Clone, PartialEq, Eq, Snafu)]
#[snafu(display("invalid route path {path:?}: {reason}"))]
pub struct InvalidRoutePath {
    /// The offending path.
    pub path: String,
    /// Why the path was rejected.
    pub reason: &'static str,
}

// `TryFrom`, not `From`: validation is fallible, so an infallible `From` would
// have to panic. These mirror [`RoutePath::new`] for `?`/`try_into()` callers.
impl TryFrom<String> for RoutePath {
    type Error = InvalidRoutePath;
    fn try_from(path: String) -> Result<Self, Self::Error> {
        Self::new(path)
    }
}

impl TryFrom<&str> for RoutePath {
    type Error = InvalidRoutePath;
    fn try_from(path: &str) -> Result<Self, Self::Error> {
        Self::new(path)
    }
}

// Enables `"/scope".parse::<RoutePath>()` and inference at call sites that
// expect a `RoutePath` (e.g. the `cookie_path` builder setters).
impl std::str::FromStr for RoutePath {
    type Err = InvalidRoutePath;
    fn from_str(path: &str) -> Result<Self, Self::Err> {
        Self::new(path)
    }
}

impl std::fmt::Display for RoutePath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for RoutePath {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl PartialEq<str> for RoutePath {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for RoutePath {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}


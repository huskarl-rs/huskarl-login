//! Configuration error types.

use snafu::Snafu;

use super::AuthRequirementsError;
use crate::ClaimRequirementsError;

/// Configuration errors from building a [`LoginConfig`](super::LoginConfig),
/// [`LogoutConfig`](super::LogoutConfig), or
/// [`LoginEngine`](crate::engine::LoginEngine).
#[derive(Debug, Snafu)]
#[non_exhaustive]
pub enum ConfigError {
    /// A selected authorization-claim path is malformed.
    #[snafu(display("invalid claim retention: {source}"))]
    InvalidClaimRetention {
        /// Why the selected claim path was rejected.
        source: ClaimRequirementsError,
    },
    /// The baseline authentication requirements cannot be satisfied.
    #[snafu(display("invalid authentication requirements: {source}"))]
    InvalidAuthRequirements {
        /// Why the requirements cannot be satisfied.
        source: AuthRequirementsError,
    },
    /// The `callback_path` is invalid.
    #[snafu(display("invalid callback_path {path:?}: {reason}"))]
    InvalidCallbackPath {
        /// The offending path.
        path: String,
        /// Why the path was rejected.
        reason: &'static str,
    },
    /// The `base_path` is invalid.
    #[snafu(display("invalid base_path {path:?}: {reason}"))]
    InvalidBasePath {
        /// The offending path.
        path: String,
        /// Why the path was rejected.
        reason: &'static str,
    },
    /// The `strip_prefix` is invalid.
    #[snafu(display("invalid strip_prefix {prefix:?}: {reason}"))]
    InvalidStripPrefix {
        /// The offending prefix.
        prefix: String,
        /// Why the prefix was rejected.
        reason: &'static str,
    },
    /// The logout `path` is invalid.
    #[snafu(display("invalid logout path {path:?}: {reason}"))]
    InvalidLogoutPath {
        /// The offending path.
        path: String,
        /// Why the path was rejected.
        reason: &'static str,
    },
    /// The `post_logout_redirect_uri` is invalid.
    #[snafu(display("invalid post_logout_redirect_uri {url:?}: {reason}"))]
    InvalidPostLogoutRedirectUri {
        /// The offending URL.
        url: String,
        /// Why the URL was rejected.
        reason: &'static str,
    },
    /// The `login_cookie_prefix` is invalid.
    #[snafu(display("invalid login_cookie_prefix {prefix:?}: {reason}"))]
    InvalidLoginCookiePrefix {
        /// The offending prefix.
        prefix: String,
        /// Why the prefix was rejected.
        reason: &'static str,
    },
    /// The session cookie's `Path` does not cover an engine route that needs
    /// to observe or clear it.
    #[snafu(display(
        "invalid session cookie path {path:?}: it must cover the browser-facing {route} path {route_path:?}"
    ))]
    InvalidSessionCookiePath {
        /// The configured session-cookie path.
        path: String,
        /// The engine route the cookie must cover (`"callback"` or `"logout"`).
        route: &'static str,
        /// The browser-facing route path.
        route_path: String,
    },
    /// A duration setting holds an invalid value (e.g. zero).
    #[snafu(display("invalid {field}: {reason}"))]
    InvalidDuration {
        /// The name of the offending field.
        field: &'static str,
        /// Why the value was rejected.
        reason: &'static str,
    },
    /// The grant's `redirect_uri` is not a usable absolute URL, so the engine
    /// cannot reconstruct the client-facing base URL from it. Checked when
    /// building a [`LoginEngine`](crate::engine::LoginEngine).
    #[snafu(display("invalid redirect_uri {url:?}: {reason}"))]
    InvalidRedirectUri {
        /// The offending URL.
        url: String,
        /// Why the URL was rejected.
        reason: &'static str,
    },
}

//! Login behavior and route configuration.
//!
//! [`LoginConfig`] holds the settings governing the OAuth 2.0 Authorization
//! Code flow after the client itself has been configured. Authorization-server
//! endpoints, client credentials, and the redirect URI belong to
//! [`AuthorizationCodeGrant`](crate::client::grant::authorization_code::AuthorizationCodeGrant);
//! persistence belongs to the selected session store; server-side idle
//! tracking belongs to [`LivenessConfig`](crate::LivenessConfig).

use std::time::Duration;

use http::HeaderMap;

use crate::{
    claims::validate_claim_paths,
    cookie::CookieName,
    core::EndpointUrl,
    engine::{is_cross_site_request, is_navigation_request},
};

mod auth_requirements;
mod error;
mod route_path;

pub use auth_requirements::{AuthRequirements, AuthRequirementsError};
pub use error::ConfigError;
pub use route_path::{InvalidRoutePath, RoutePath};

/// Which requests count as user activity for liveness tracking; only activity
/// advances `last_active` (idle expiry runs regardless). Classified from
/// fetch-metadata headers. Defaults to [`FirstParty`](Self::FirstParty).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum ActivityPolicy {
    /// Only top-level browser navigations count.
    NavigationsOnly,
    /// Everything except cross-site requests that are not top-level
    /// navigations. Requests without fetch-metadata count as first-party.
    #[default]
    FirstParty,
    /// Every authenticated request counts as activity.
    AllRequests,
}

impl ActivityPolicy {
    /// Returns whether a request with these headers advances `last_active`.
    #[must_use]
    pub fn counts_as_activity(self, headers: &HeaderMap) -> bool {
        match self {
            Self::NavigationsOnly => is_navigation_request(headers),
            Self::FirstParty => !is_cross_site_request(headers) || is_navigation_request(headers),
            Self::AllRequests => true,
        }
    }
}

/// Configuration for retaining and refreshing upstream OAuth 2.0 access tokens.
///
/// Attach this to [`LoginConfig::upstream_tokens`] when the application or
/// reverse proxy requires a valid access token to call upstream APIs. When
/// omitted, the engine operates in login-only mode: new sessions omit access
/// and refresh tokens, and no token refreshes are performed. Existing sessions
/// can retain tokens, but the engine does not check their expiry or refresh them.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct UpstreamTokensConfig {
    /// Maximum proactive refresh margin before access-token expiry. Defaults
    /// to 30 seconds. Each load independently samples a threshold between 75%
    /// and 100% of this margin (22.5–30 seconds by default), reducing
    /// synchronized refresh attempts. Expired tokens are always due; zero
    /// disables proactive refresh.
    pub refresh_margin: Duration,
    /// Lifetime assumed when the token response omits `expires_in`. Defaults
    /// to 1 hour.
    pub default_token_lifetime: Duration,
}

impl Default for UpstreamTokensConfig {
    fn default() -> Self {
        Self {
            refresh_margin: Duration::from_secs(30),
            default_token_lifetime: Duration::from_hours(1),
        }
    }
}

#[bon::bon]
impl UpstreamTokensConfig {
    /// Builds an [`UpstreamTokensConfig`], validating its durations.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::InvalidDuration`] if `default_token_lifetime` is
    /// zero or `refresh_margin >= default_token_lifetime`.
    #[builder]
    pub fn new(
        /// Maximum proactive refresh margin before access-token expiry.
        /// Defaults to 30 seconds.
        #[builder(default = Duration::from_secs(30))]
        refresh_margin: Duration,
        /// Lifetime assumed when the token response omits `expires_in`.
        /// Defaults to 1 hour.
        #[builder(default = Duration::from_hours(1))]
        default_token_lifetime: Duration,
    ) -> Result<Self, ConfigError> {
        let cfg = Self {
            refresh_margin,
            default_token_lifetime,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub(crate) fn validate(&self) -> Result<(), ConfigError> {
        if self.default_token_lifetime.is_zero() {
            return Err(ConfigError::InvalidDuration {
                field: "default_token_lifetime",
                reason: "must be greater than zero",
            });
        }
        if self.refresh_margin >= self.default_token_lifetime {
            return Err(ConfigError::InvalidDuration {
                field: "refresh_margin",
                reason: "must be less than default_token_lifetime",
            });
        }
        Ok(())
    }
}

/// Validates the lifetime/interval settings against each other.
fn validate_durations(
    max_lifetime: Duration,
    upstream_tokens: Option<&UpstreamTokensConfig>,
    login_state_ttl: Duration,
) -> Result<(), ConfigError> {
    let zero = |field| ConfigError::InvalidDuration {
        field,
        reason: "must be greater than zero",
    };
    if max_lifetime.is_zero() {
        return Err(zero("max_lifetime"));
    }
    if login_state_ttl.is_zero() {
        return Err(zero("login_state_ttl"));
    }
    if let Some(upstream) = upstream_tokens {
        upstream.validate()?;
    }
    Ok(())
}

fn validate_auth_requirements(requirements: Option<&AuthRequirements>) -> Result<(), ConfigError> {
    if let Some(requirements) = requirements {
        requirements
            .validate()
            .map_err(|source| ConfigError::InvalidAuthRequirements { source })?;
    }
    Ok(())
}

/// Validates the configured post-logout redirect while preserving the exact
/// string supplied for the authorization server's byte-for-byte comparison.
fn validate_post_logout_redirect_uri(logout: Option<&LogoutConfig>) -> Result<(), ConfigError> {
    let Some(uri) = logout.and_then(|logout| logout.post_logout_redirect_uri.as_ref()) else {
        return Ok(());
    };
    let absolute = uri
        .parse::<http::Uri>()
        .is_ok_and(|parsed| parsed.scheme().is_some() && parsed.authority().is_some());
    if !absolute {
        return Err(ConfigError::InvalidPostLogoutRedirectUri {
            url: uri.clone(),
            reason: "must be an absolute URL with scheme and authority",
        });
    }
    Ok(())
}

/// Computes and validates a browser-facing route path: the `base_path` prefix
/// joined to `route_path` with `strip_prefix` removed. Independent of the
/// origin.
fn browser_path(
    route_path: &RoutePath,
    strip_prefix: Option<&RoutePath>,
    base_path: Option<&RoutePath>,
) -> Result<RoutePath, ConfigError> {
    let route_path = route_path.as_str();
    let stripped_route = match strip_prefix {
        // An exact non-root prefix maps to the public base without adding a
        // slash, just as PublicUrlMapping does.
        Some(prefix) if !prefix.as_str().ends_with('/') && prefix.as_str() == route_path => "",
        Some(prefix) => prefix.strip_from(route_path).unwrap_or(route_path),
        None => route_path,
    };
    let browser_path = match base_path {
        Some(base) => {
            let base = base.as_str().trim_end_matches('/');
            format!("{base}{stripped_route}")
        }
        None => stripped_route.to_owned(),
    };
    let browser_path = if browser_path.is_empty() {
        "/".to_owned()
    } else {
        browser_path
    };
    RoutePath::new(browser_path).map_err(|e| ConfigError::InvalidBasePath {
        path: base_path.map_or_else(String::new, |path| path.as_str().to_owned()),
        reason: e.reason,
    })
}

/// Configures the engine's POST logout route and optional provider logout.
///
/// Attach this to [`LoginConfig::logout`]. The request must carry an `Origin`
/// matching the grant's public origin. The engine clears browser cookies and
/// attempts server-side revocation, then returns a `303` redirect. Without an
/// `end_session_endpoint`, provider SSO remains active. See
/// [Troubleshoot logout](crate::_docs::how_to::troubleshooting#logout-fails-or-appears-to-sign-in-again).
#[derive(Debug)]
#[non_exhaustive]
pub struct LogoutConfig {
    /// Path at which the logout endpoint is mounted (e.g. `"/logout"`).
    pub path: RoutePath,
    /// Authorization server's end-session endpoint for relying-party
    /// initiated logout (OIDC RP-Initiated Logout 1.0).
    pub end_session_endpoint: Option<EndpointUrl>,
    /// Absolute URI to redirect to after the local session is cleared; defaults
    /// to the reconstructed base URL (the grant's `redirect_uri` origin joined
    /// with `base_path`). Held as the exact string supplied, as the `OpenID`
    /// Provider (OP) matches
    /// it byte-for-byte (OIDC RP-Initiated Logout 1.0 §3): it (and the base-URL
    /// default, if relied on) must be registered at the authorization server, or
    /// the OP silently drops the redirect and strands the user on its logout
    /// page.
    pub post_logout_redirect_uri: Option<String>,
    /// Whether to retain the raw ID token in [`SessionState::id_token`](crate::SessionState::id_token)
    /// so logout can pass it as `id_token_hint` to `end_session_endpoint`.
    /// Defaults to `false` to keep session cookies small (~1 KB saved).
    pub retain_id_token: bool,
}

#[bon::bon]
impl LogoutConfig {
    /// Creates a logout configuration, validating the `path` shape.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::InvalidLogoutPath`] if `path` is malformed.
    #[builder]
    pub fn new(
        /// Path at which the logout endpoint is mounted (e.g. `"/logout"`).
        #[builder(into)]
        path: String,
        /// Authorization server's end-session endpoint for relying-party
        /// initiated logout.
        end_session_endpoint: Option<EndpointUrl>,
        /// Absolute URL to redirect to after logout, preserved exactly as
        /// supplied. Defaults to the reconstructed base URL.
        #[builder(into)]
        post_logout_redirect_uri: Option<String>,
        /// Whether to retain the raw ID token in [`SessionState`](crate::SessionState)
        /// for `id_token_hint` on logout. Defaults to `false`.
        #[builder(default)]
        retain_id_token: bool,
    ) -> Result<Self, ConfigError> {
        let path = RoutePath::validated(path, |path, reason| ConfigError::InvalidLogoutPath {
            path,
            reason,
        })?;
        Ok(Self {
            path,
            end_session_endpoint,
            post_logout_redirect_uri,
            retain_id_token,
        })
    }
}

/// Routes, scopes, and session policy for the login engine.
///
/// Construct with [`builder`](Self::builder); `callback_path`, `scope`, and
/// `max_lifetime` are required. Authorization server endpoints, client
/// credentials, and the public redirect URI are configured on the
/// [`AuthorizationCodeGrant`](crate::client::grant::authorization_code::AuthorizationCodeGrant)
/// instead. Configure persistence on the session store and idle tracking with
/// [`LivenessConfig`](crate::LivenessConfig).
///
/// By default the engine operates in **login-only mode**: no access or refresh
/// tokens are retained and no token refreshes are performed. Attach
/// [`upstream_tokens`](Self::upstream_tokens) when the service needs a live
/// access token to call upstream APIs.
///
/// # Example
///
/// For a grant whose redirect URI is `https://app.example.com/callback`:
///
/// ```
/// use std::time::Duration;
///
/// use huskarl_login::{LoginConfig, LogoutConfig};
///
/// let config = LoginConfig::builder()
///     .callback_path("/callback")
///     .scope(vec!["openid".to_owned()])
///     .max_lifetime(Duration::from_secs(8 * 60 * 60))
///     .logout(LogoutConfig::builder().path("/logout").build()?)
///     .build()?;
/// # Ok::<(), huskarl_login::ConfigError>(())
/// ```
///
/// See [Configure public and ingress URLs](crate::_docs::how_to::url_mapping)
/// for proxy prefixes, and [Session lifetime policy](crate::_docs::explanation::session_lifetime)
/// for choosing a lifetime.
#[derive(Debug)]
#[non_exhaustive]
pub struct LoginConfig {
    /// Optional mapping between public URLs and engine-side request paths.
    /// Its public origin must match the grant's redirect URI. The builder
    /// derives `base_path` and `strip_prefix` from it; do not supply those
    /// settings separately. See [URL mapping](crate::_docs::how_to::url_mapping).
    pub url_mapping: Option<crate::core::url_mapping::PublicUrlMapping>,
    /// Path at which the callback endpoint is mounted (e.g. `"/callback"`).
    pub callback_path: RoutePath,
    /// OAuth 2.0 scopes to request (e.g. `bon::vec!["openid"]`).
    pub scope: Vec<String>,
    /// Absolute maximum session lifetime from login, regardless of activity.
    /// Must be greater than zero. Frozen into each session at login
    /// ([`SessionState::expire_at`](crate::SessionState::expire_at)); lowering
    /// this value applies immediately to existing sessions while raising it
    /// applies to new logins only. Idle timeout is configured separately on the
    /// liveness store.
    pub max_lifetime: Duration,
    /// Baseline authentication assurance (`acr`) and freshness (`max_age`)
    /// requirements enforced on callback and on every [`LoginEngine::load_session`](crate::engine::LoginEngine::load_session).
    /// Stricter per-route requirements may also be passed to
    /// [`LoginEngine::load_session_with`](crate::engine::LoginEngine::load_session_with)
    /// and [`LoginEngine::redirect_to_login_with`](crate::engine::LoginEngine::redirect_to_login_with).
    /// An empty baseline ACR set is rejected during configuration and engine construction.
    pub auth_requirements: Option<AuthRequirements>,
    /// Exact JSON Pointers to validated ID-token claims to retain for
    /// authorization, such as `/groups`, `/email_verified`, or
    /// `/realm_access/roles`. Empty by default. Only selected values are stored;
    /// `/sub` is also available. Raw ID-token retention is independent.
    /// Snapshots are captured at login and preserved during access-token refresh.
    pub retain_claims: Vec<String>,
    /// Opt-in configuration for retaining and refreshing upstream OAuth 2.0
    /// access tokens. When `None` (the default), the engine runs in login-only
    /// mode: new sessions omit access/refresh tokens, and existing tokens are
    /// neither refreshed nor checked for expiry.
    pub upstream_tokens: Option<UpstreamTokensConfig>,
    /// Which requests count as user activity. Only affects sessions with a
    /// liveness store. Defaults to [`ActivityPolicy::FirstParty`].
    pub activity_policy: ActivityPolicy,
    /// Lifetime (and `Max-Age`) of the per-flow login-state cookie; the user
    /// has this long to complete authentication. Defaults to 10 minutes.
    pub login_state_ttl: Duration,
    /// Public path prefix the app is mounted under behind a front proxy (e.g.
    /// `"/app"`), prepended when reconstructing the client-facing URL. The
    /// scheme and host come from the grant's `redirect_uri` at engine build, so
    /// only the path prefix is configured here. `None` means mounted at the
    /// origin root.
    pub base_path: Option<RoutePath>,
    /// Path prefix added by a front proxy, stripped from the request path
    /// before constructing the original URL (e.g. `"/internal"`).
    pub strip_prefix: Option<RoutePath>,
    /// Logout endpoint configuration. When `None`, no logout endpoint is
    /// mounted.
    pub logout: Option<LogoutConfig>,
    /// Prefix for login-state cookie names. The full name is
    /// `{security_prefix}{login_cookie_prefix}_{state}`. Defaults to
    /// `"huskarl_login"`.
    pub login_cookie_prefix: CookieName,
    /// Browser-facing callback path, derived from `base_path`, `strip_prefix`,
    /// and `callback_path`; used as the `Path` scope on login-state cookies.
    pub browser_callback_path: RoutePath,
    /// Browser-facing logout path, derived from `base_path`, `strip_prefix`,
    /// and [`LogoutConfig::path`]. `None` when logout is disabled.
    pub browser_logout_path: Option<RoutePath>,
}

#[bon::bon]
impl LoginConfig {
    /// Revalidates mutable settings and recomputes browser-facing paths from
    /// the canonical route configuration.
    ///
    /// `LoginConfig` exposes its fields for adapter inspection, so callers can
    /// mutate them after using the builder. The engine calls this before it
    /// derives cookie policy to ensure stale derived fields cannot bypass route
    /// visibility checks.
    pub(crate) fn validate_and_recompute(&mut self) -> Result<(), ConfigError> {
        if let Some(mapping) = &self.url_mapping {
            let (base, ingress) = mapping_paths(mapping);
            if self.base_path.as_ref().map(RoutePath::as_str) != base.as_deref()
                || self.strip_prefix.as_ref().map(RoutePath::as_str) != ingress.as_deref()
            {
                return Err(ConfigError::InvalidBasePath {
                    path: mapping.public_base().path().to_owned(),
                    reason: "mutable prefix fields disagree with url_mapping",
                });
            }
        }
        validate_durations(
            self.max_lifetime,
            self.upstream_tokens.as_ref(),
            self.login_state_ttl,
        )?;
        validate_post_logout_redirect_uri(self.logout.as_ref())?;
        validate_auth_requirements(self.auth_requirements.as_ref())?;
        validate_claim_paths(&self.retain_claims)
            .map_err(|source| ConfigError::InvalidClaimRetention { source })?;

        if let Some(prefix) = &self.strip_prefix {
            if prefix.strip_from(self.callback_path.as_str()).is_none() {
                return Err(ConfigError::InvalidCallbackPath {
                    path: self.callback_path.as_str().to_owned(),
                    reason: "must be within strip_prefix when strip_prefix is set",
                });
            }
            if let Some(logout) = &self.logout
                && prefix.strip_from(logout.path.as_str()).is_none()
            {
                return Err(ConfigError::InvalidLogoutPath {
                    path: logout.path.as_str().to_owned(),
                    reason: "must be within strip_prefix when strip_prefix is set",
                });
            }
        }

        let browser_callback_path = browser_path(
            &self.callback_path,
            self.strip_prefix.as_ref(),
            self.base_path.as_ref(),
        )?;
        let browser_logout_path = self
            .logout
            .as_ref()
            .map(|logout| {
                browser_path(
                    &logout.path,
                    self.strip_prefix.as_ref(),
                    self.base_path.as_ref(),
                )
            })
            .transpose()?;
        self.browser_callback_path = browser_callback_path;
        self.browser_logout_path = browser_logout_path;
        Ok(())
    }

    /// Builds a [`LoginConfig`], validating paths, durations, and authentication requirements.
    ///
    /// The client-facing origin (scheme + host) is **not** configured here: it
    /// is reconstructed from the grant's `redirect_uri` when the
    /// [`LoginEngine`](crate::engine::LoginEngine) is built. Only the callback
    /// path and, behind a front proxy, the public `base_path` prefix live here.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if any path is malformed, the durations are
    /// invalid, the baseline authentication requirements are unsatisfiable,
    /// or the cookie `Path` derived from `base_path` and
    /// `callback_path` is not cookie-safe.
    #[builder]
    pub fn new(
        /// Path at which the callback endpoint is mounted (e.g. `"/callback"`).
        #[builder(into)]
        callback_path: String,
        /// OAuth 2.0 scopes to request (e.g. `bon::vec!["openid"]`, which
        /// converts each element via `Into<String>`).
        scope: Vec<String>,
        /// Absolute maximum session lifetime from login. Must be greater than
        /// zero; required — there is no default.
        max_lifetime: Duration,
        /// Baseline authentication assurance (`acr`) and freshness (`max_age`)
        /// requirements enforced on callback and on every session load.
        auth_requirements: Option<AuthRequirements>,
        /// Exact non-root JSON Pointers of validated ID-token claims selected
        /// for authorization snapshots. Omit to retain no additional claims.
        #[builder(default)]
        retain_claims: Vec<String>,
        /// Opt-in configuration for retaining and refreshing upstream OAuth 2.0
        /// access tokens. Omit for login-only sessions.
        upstream_tokens: Option<UpstreamTokensConfig>,
        /// Which requests count as user activity. Defaults to
        /// [`ActivityPolicy::FirstParty`].
        #[builder(default)]
        activity_policy: ActivityPolicy,
        /// Lifetime of the per-flow login-state cookie. Defaults to 10 minutes.
        #[builder(default = Duration::from_mins(10))]
        login_state_ttl: Duration,
        /// Public path prefix the app is mounted under behind a front proxy
        /// (e.g. `"/app"`); the scheme and host come from the grant's
        /// `redirect_uri` at engine build. Omit when mounted at the origin root.
        #[builder(into)]
        base_path: Option<String>,
        /// Validated public/ingress mapping; cannot be combined with
        /// `base_path` or `strip_prefix`. Derive the callback with
        /// [`crate::url::callback_path`]. See [URL mapping](crate::_docs::how_to::url_mapping).
        url_mapping: Option<crate::core::url_mapping::PublicUrlMapping>,
        /// Front-proxy path prefix to strip before reconstructing the URL.
        #[builder(into)]
        strip_prefix: Option<String>,
        /// Logout endpoint configuration. When `None`, no logout endpoint is
        /// mounted.
        logout: Option<LogoutConfig>,
        /// Prefix for login-state cookie names. Defaults to `"huskarl_login"`.
        #[builder(
            into,
            default = crate::cookie::DEFAULT_LOGIN_COOKIE_PREFIX.to_owned()
        )]
        login_cookie_prefix: String,
    ) -> Result<Self, ConfigError> {
        let (base_path, strip_prefix) = if let Some(mapping) = &url_mapping {
            if base_path.is_some() || strip_prefix.is_some() {
                return Err(ConfigError::InvalidBasePath {
                    path: mapping.public_base().path().to_owned(),
                    reason: "url_mapping cannot be combined with base_path or strip_prefix",
                });
            }
            mapping_paths(mapping)
        } else {
            (base_path, strip_prefix)
        };
        let callback_path = RoutePath::validated(callback_path, |path, reason| {
            ConfigError::InvalidCallbackPath { path, reason }
        })?;
        let base_path = base_path
            .map(|prefix| {
                RoutePath::validated(prefix, |path, reason| ConfigError::InvalidBasePath {
                    path,
                    reason,
                })
            })
            .transpose()?;
        let strip_prefix = strip_prefix
            .map(|prefix| {
                RoutePath::validated(prefix, |prefix, reason| ConfigError::InvalidStripPrefix {
                    prefix,
                    reason,
                })
            })
            .transpose()?;
        // `logout.path`'s shape was validated by `LogoutConfig::builder`; the
        // redirect URI still needs an absolute-URL check. It is parsed only to
        // validate — the stored value stays exact for the OP's byte comparison.
        validate_post_logout_redirect_uri(logout.as_ref())?;
        // Engine-side paths carry the front proxy's prefix; a path outside it
        // would silently never match a real request (and, for the callback,
        // corrupt the derived cookie scope) — reject the contradiction.
        if let Some(ref prefix) = strip_prefix {
            if prefix.strip_from(callback_path.as_str()).is_none() {
                return Err(ConfigError::InvalidCallbackPath {
                    path: callback_path.as_str().to_owned(),
                    reason: "must be within strip_prefix when strip_prefix is set",
                });
            }
            if let Some(ref logout) = logout
                && prefix.strip_from(logout.path.as_str()).is_none()
            {
                return Err(ConfigError::InvalidLogoutPath {
                    path: logout.path.as_str().to_owned(),
                    reason: "must be within strip_prefix when strip_prefix is set",
                });
            }
        }
        // The prefix is interpolated into cookie names, so it carries the same
        // cookie-name invariant as the stores' `cookie_name`: validate it as a
        // `CookieName` rather than re-checking the charset by hand.
        let login_cookie_prefix = CookieName::new(login_cookie_prefix).map_err(|e| {
            ConfigError::InvalidLoginCookiePrefix {
                prefix: e.name,
                reason: e.reason,
            }
        })?;
        validate_durations(max_lifetime, upstream_tokens.as_ref(), login_state_ttl)?;
        validate_auth_requirements(auth_requirements.as_ref())?;
        validate_claim_paths(&retain_claims)
            .map_err(|source| ConfigError::InvalidClaimRetention { source })?;

        // The `base_path` prefix joined to `callback_path` (minus any
        // `strip_prefix`). Both are already validated `RoutePath`s, but the
        // joined result is re-validated before it is emitted as a cookie `Path`,
        // closing the one route by which a `;`/control char could reach a
        // `Set-Cookie` header. Independent of the origin, so it's known here.
        let browser_callback_path =
            browser_path(&callback_path, strip_prefix.as_ref(), base_path.as_ref())?;
        let browser_logout_path = logout
            .as_ref()
            .map(|logout| browser_path(&logout.path, strip_prefix.as_ref(), base_path.as_ref()))
            .transpose()?;

        Ok(Self {
            url_mapping,
            callback_path,
            scope,
            max_lifetime,
            auth_requirements,
            retain_claims,
            upstream_tokens,
            activity_policy,
            login_state_ttl,
            base_path,
            strip_prefix,
            logout,
            login_cookie_prefix,
            browser_callback_path,
            browser_logout_path,
        })
    }
}

fn mapping_paths(
    mapping: &crate::core::url_mapping::PublicUrlMapping,
) -> (Option<String>, Option<String>) {
    let base = mapping.public_base().path().trim_end_matches('/');
    let prefix = mapping.incoming_prefix();
    (
        (!base.is_empty()).then(|| base.to_owned()),
        (prefix != "/").then(|| prefix.to_owned()),
    )
}

#[cfg(test)]
mod tests;

//! Framework-neutral login state machine and HTTP boundary types.
//!
//! [`LoginEngine`] exposes the OAuth 2.0 Authorization Code flow as operations
//! a framework adapter can compose into middleware:
//!
//! 1. route callbacks and logout through
//!    [`LoginEngine::try_handle_login_route`];
//! 2. classify the request with [`LoginEngine::load_session`];
//! 3. serve the application or start login with
//!    [`LoginEngine::redirect_to_login`]; and
//! 4. deliver every [`LoginResponse`] and [`SetCookies`] value returned.
//!
//! See [Build a framework adapter](crate::_docs::how_to::adapter) for the full
//! request lifecycle.

use std::sync::Arc;

use http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use serde::{Deserialize, Serialize};

use crate::{
    AuthRequirements, ClaimRequirements, ClaimRequirementsError, ConfigError, DefaultErrorPage,
    ErrorPage, InvalidSessionReason, LoginConfig, Session, SessionDriver, SessionError,
    SessionErrorKind, Timestamp,
    client::grant::{
        authorization_code::{AuthorizationCodeGrant, PendingState},
        core::OAuth2ExchangeGrant as _,
    },
    cookie::SessionCipher,
    core::{
        crypto::seal::AeadSealerUnsealer,
        time::{Clock, Timer},
    },
    metrics::{LoginCompleteResult, LoginStartResult, RefreshResult},
    time::{elapsed_since, unix_secs},
};

/// Engine operation whose error was consumed rather than returned.
#[derive(Clone, Copy, Debug, PartialEq, Eq, strum::AsRefStr)]
#[strum(serialize_all = "snake_case")]
#[non_exhaustive]
pub enum DiagnosticOperation {
    /// Construct the authorization redirect.
    Start,
    /// Complete the authorization-code exchange.
    Exchange,
    /// Create a session after exchange.
    Create,
    /// Load an existing session during callback fallback.
    CallbackLoad,
    /// Persist refreshed tokens eagerly (a deferred retry follows).
    EagerPersist,
    /// Refresh tokens, after the retry loop has terminated.
    Refresh,
    /// Revoke a session during automatic teardown.
    Revoke,
    /// Load a session during logout.
    LogoutLoad,
    /// Revoke a session during logout.
    LogoutRevoke,
    /// Construct the end-session URL (falls back to the local target).
    LogoutUrl,
    /// Encode the logout redirect header.
    LogoutRedirect,
}

/// Borrowed operational diagnostic; not a durable audit or lifecycle event.
#[derive(Debug)]
pub struct LoginDiagnostic<'a> {
    /// Operation that failed.
    pub operation: DiagnosticOperation,
    /// Original error and source chain; potentially sensitive or untrusted.
    /// Downcast to the concrete error type to inspect its domain classification.
    pub error: &'a (dyn std::error::Error + 'static),
}

type DiagnosticHandler = Arc<dyn Fn(LoginDiagnostic<'_>) + Send + Sync>;

mod callback;
mod logout;
mod redirect;
mod refresh;
mod request;
mod response;
mod session;

pub use request::{error_chain, is_cors_preflight, is_cross_site_request, is_navigation_request};
pub use response::{
    DefaultPersistFailurePolicy, LoadedSession, LoginResponse, PendingPersist,
    PendingPersistBuilder, PersistFailurePolicy, SetCookies, StepUpChallenge, TeardownReason,
    TerminateSessionOutcome,
};

#[cfg(test)]
use refresh::REFRESH_MAX_ATTEMPTS;
use session::is_too_far_future;

#[cfg(test)]
mod tests;

// ── Internal types ────────────────────────────────────────────────────────────

/// Encrypted payload stored in the per-flow login-state cookie. The AEAD
/// associated data is [`login_state_aad`] over the flow's `state` value.
#[derive(Serialize, Deserialize)]
struct LoginStateCookie {
    original_url: String,
    pending_state: PendingState,
    /// Flow start time; enforces [`LoginConfig::login_state_ttl`] server-side.
    /// Cookies sealed before this field existed decode as the epoch (treated
    /// as expired).
    #[serde(with = "unix_secs", default = "unix_epoch")]
    created_at: Timestamp,
    /// Effective authentication requirements (`acr_values` / `max_age`) for
    /// this flow (baseline tightened with any per-route step-up requirements),
    /// verified against the returned ID token on callback.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    auth_requirements: Option<AuthRequirements>,
}

/// `#[serde(default)]` helper — see [`LoginStateCookie::created_at`].
fn unix_epoch() -> Timestamp {
    Timestamp::UNIX_EPOCH
}

/// AEAD associated data for the login-state cookie: `"login_state:{state}"`.
/// The `login_state:` prefix domain-separates this seal from the session
/// seals (`"session:{name}"` / `"session_ptr:{name}"`) by construction, so a
/// shared AEAD key can never confuse the two — independent of the state's
/// charset.
pub(super) fn login_state_aad(state: &str) -> Vec<u8> {
    format!("login_state:{state}").into_bytes()
}

// ── LoginEngine ───────────────────────────────────────────────────────────────

/// Drives login, callback, session loading and refresh, and logout.
///
/// `SD` selects the persistence model through a [`SessionDriver`]. The engine
/// is HTTP-framework-neutral: an adapter calls its operations and converts
/// [`LoginResponse`] and [`SetCookies`] values into framework responses. Build
/// an engine with [`LoginEngine::builder`].
///
/// The engine validates sessions but does not decide which application routes
/// require authentication. That policy remains in the adapter or application.
///
/// See [Build a login engine](crate::_docs::tutorial::getting_started) for
/// construction and [Build a framework adapter](crate::_docs::how_to::adapter)
/// for routing, session loading, and response handling.
#[non_exhaustive]
pub struct LoginEngine<SD> {
    clock: Arc<dyn Clock>,
    timer: Arc<dyn Timer>,
    /// The login configuration.
    config: LoginConfig,
    grant: AuthorizationCodeGrant,
    /// The session store, kept private so construction-time policy stamping
    /// cannot be invalidated by replacing it afterward.
    session_store: SD,
    /// Client-facing base URL, reconstructed at build from the grant's
    /// `redirect_uri` origin joined with [`LoginConfig::base_path`].
    base_url: http::Uri,
    /// Whether the deployment is HTTPS, from the `redirect_uri` scheme; drives
    /// `Secure`/`__Host-` on the cookies this engine sets.
    secure: bool,
    cipher: SessionCipher,
    error_page: Box<dyn ErrorPage>,
    /// Instance `name` label for emitted counters; `None` uses the empty string.
    metrics_name: Option<Arc<str>>,
    diagnostic_handler: Option<DiagnosticHandler>,
}

// ── Constructor ───────────────────────────────────────────────────────────────

#[bon::bon]
impl<SD> LoginEngine<SD>
where
    SD: SessionDriver,
{
    /// Builds a [`LoginEngine`]; invoked via `LoginEngine::builder()`.
    ///
    /// `grant` drives the OAuth flow per its own configuration.
    /// Its [`Clock`] and [`Timer`] are shared with the engine; its clock is
    /// also applied to the session driver. Configure time providers on the
    /// grant to control session creation, expiry, cookie lifetimes, and retry
    /// waits together.
    ///
    /// `sealer` seals the short-lived login-state cookie. Optional: defaults
    /// to the store's own sealer ([`SessionDriver::session_sealer`]); the seals
    /// are AAD-domain-separated, so sharing one key is safe — see
    /// [cookie security](crate::_docs::explanation::cookie_security). Pass it
    /// only to use a distinct login-state sealer.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if configuration revalidation fails, the grant's
    /// redirect URI is unusable or disagrees with the public URL mapping or
    /// callback path, or the session cookie path does not cover the required
    /// routes. Cookie paths must cover logout for both drivers and the callback
    /// for store-backed sessions. See [Configure public and ingress
    /// URLs](crate::_docs::how_to::url_mapping) for a mapped deployment.
    #[builder]
    pub fn new(
        mut config: LoginConfig,
        grant: AuthorizationCodeGrant,
        session_store: SD,
        #[builder(with = |sealer: impl AeadSealerUnsealer + 'static| Arc::new(sealer) as Arc<dyn AeadSealerUnsealer>)]
        sealer: Option<Arc<dyn AeadSealerUnsealer>>,
        /// Custom error page renderer. Defaults to [`DefaultErrorPage`].
        #[builder(default = Box::new(DefaultErrorPage) as Box<dyn ErrorPage>)]
        error_page: Box<dyn ErrorPage>,
        /// Instance name added as the `name` label on every counter this
        /// engine and its session store emit, telling engines apart when one
        /// process runs several. `None` (the default) uses `name=""`. Keep names
        /// bounded by configuration.
        #[builder(into)]
        metrics_name: Option<String>,
        /// Receives errors consumed by the engine. Runs synchronously and may
        /// run concurrently; must not block or panic. Handler panics propagate.
        /// Error sources can contain secrets or untrusted text: redact before
        /// export. No durable delivery or security-event semantics are implied.
        /// Works without `metrics`. See [Observe login failures](crate::_docs::how_to::observability).
        #[builder(with = |handler: impl Fn(LoginDiagnostic<'_>) + Send + Sync + 'static| Arc::new(handler) as DiagnosticHandler)]
        diagnostics: Option<DiagnosticHandler>,
    ) -> Result<Self, ConfigError> {
        // Re-derive these values at the trust boundary. `LoginConfig` fields
        // are public for adapter inspection and may have been changed after
        // the builder ran; stale derived paths must not bypass cookie-scope
        // validation or leak into login-state cookies.
        config.validate_and_recompute()?;
        let clock = grant.clock();
        let timer = grant.timer();

        // The client-facing origin is the single source of truth: the grant's
        // `redirect_uri`. Reconstruct the base URL from its origin joined with
        // the config's `base_path`, and derive `secure` from its scheme. Because
        // the origin comes from the same value the AS returns the browser to,
        // the session cookie's host is correct by construction — there is no
        // second origin to disagree with. (The grant validates `redirect_uri`,
        // so the error paths are defensive.)
        let redirect =
            grant
                .redirect_uri
                .parse::<Uri>()
                .map_err(|_| ConfigError::InvalidRedirectUri {
                    url: grant.redirect_uri.clone(),
                    reason: "must be a valid absolute URL",
                })?;
        let (Some(scheme), Some(authority)) = (
            redirect.scheme_str(),
            redirect.authority().map(http::uri::Authority::as_str),
        ) else {
            return Err(ConfigError::InvalidRedirectUri {
                url: grant.redirect_uri.clone(),
                reason: "must be an absolute URL with scheme and authority",
            });
        };
        let base_path = config.base_path.as_ref().map_or("", |p| p.as_str());
        let base_url = format!("{scheme}://{authority}{base_path}")
            .parse::<Uri>()
            .map_err(|_| ConfigError::InvalidRedirectUri {
                url: grant.redirect_uri.clone(),
                reason: "origin is not a valid base URL",
            })?;
        if let Some(mapping) = &config.url_mapping
            && (mapping.public_base().scheme() != redirect.scheme()
                || mapping.public_base().authority() != redirect.authority())
        {
            return Err(ConfigError::InvalidRedirectUri {
                url: grant.redirect_uri.clone(),
                reason: "redirect origin disagrees with url_mapping",
            });
        }
        if config.browser_callback_path.as_str() != redirect.path() {
            return Err(ConfigError::InvalidRedirectUri {
                url: grant.redirect_uri.clone(),
                reason: "public callback path does not match the mapped callback_path",
            });
        }
        let secure = scheme == "https";

        // Single source of truth for cookie security and session lifetime:
        // stamp the store with the reconstructed `secure` and the
        // `max_lifetime` bound, so session cookies share one
        // `secure`/`__Host-` policy and no cookie outlives the session cap.
        let mut session_store = session_store;
        let session_policy = crate::session::SessionPolicy::builder()
            .clock(clock.clone())
            .secure(secure)
            .max_lifetime(config.max_lifetime)
            .maybe_upstream_default_lifetime(
                config
                    .upstream_tokens
                    .as_ref()
                    .map(|cfg| cfg.default_token_lifetime),
            )
            .retain_id_token(config.logout.as_ref().is_some_and(|l| l.retain_id_token))
            .retained_claims(config.retain_claims.clone())
            .maybe_metrics_name(metrics_name.as_deref())
            .browser_callback_path(config.browser_callback_path.clone())
            .maybe_browser_logout_path(config.browser_logout_path.clone())
            .build();
        session_store.apply_session_policy(&session_policy)?;
        // Default here rather than in each adapter, so every adapter gets the
        // shared-key setup (and its safety argument) without reimplementing it.
        let sealer = sealer.unwrap_or_else(|| session_store.session_sealer());
        Ok(Self {
            clock,
            timer,
            config,
            grant,
            session_store,
            base_url,
            secure,
            cipher: sealer,
            error_page,
            metrics_name: metrics_name.map(Arc::from),
            diagnostic_handler: diagnostics,
        })
    }
}

// ── Accessors, routing, authorization, error rendering, and telemetry ─────────

impl<SD> LoginEngine<SD>
where
    SD: SessionDriver,
{
    /// Returns the immutable login configuration validated at construction.
    ///
    /// Route and browser-cookie paths are frozen together so their visibility
    /// invariants cannot drift after the engine has stamped its session
    /// driver policy.
    #[must_use]
    pub fn config(&self) -> &LoginConfig {
        &self.config
    }

    /// Returns the session store stamped with this engine's cookie, lifetime,
    /// route, and metrics policy.
    ///
    /// The reference is immutable so the validated store cannot be replaced or
    /// have its construction-time policy changed after engine construction.
    #[must_use]
    pub fn session_store(&self) -> &SD {
        &self.session_store
    }

    /// Removes this engine's session credentials from request cookies while
    /// preserving unrelated application cookies.
    ///
    /// Reverse-proxy adapters should call this on the request headers they send
    /// upstream. Cookie names and layouts remain an implementation detail of
    /// the session driver, including chunk cookies and key-id sidecars.
    pub fn strip_session_credentials(&self, headers: &mut HeaderMap) {
        self.session_store.strip_session_credentials(headers);
    }

    /// If `uri`'s path is the configured callback or logout path, returns the
    /// corresponding response; otherwise `None` (the adapter falls through).
    ///
    /// Pass the engine-side URI (including any front-proxy `strip_prefix`). The
    /// callback accepts only `GET`, logout only `POST`; other methods on these
    /// paths get `405 Method Not Allowed` with an `Allow` header.
    /// Logout also requires the request's `Origin` to match the public origin;
    /// preserve that header when forwarding the request. A rejected origin
    /// produces `403 Forbidden`.
    pub async fn try_handle_login_route(
        &self,
        method: &Method,
        headers: &HeaderMap,
        uri: &Uri,
    ) -> Option<LoginResponse> {
        let path = uri.path();
        if self.config.callback_path == path {
            if *method != Method::GET {
                return Some(self.method_not_allowed("GET"));
            }
            return Some(self.handle_callback(uri, headers).await);
        }
        if let Some(logout) = &self.config.logout
            && logout.path == path
        {
            if *method != Method::POST {
                return Some(self.method_not_allowed("POST"));
            }
            return Some(self.handle_logout(logout, headers).await);
        }
        None
    }

    /// Converts a trusted, already resolved public URL to the engine's ingress
    /// coordinates. Used by adapters with an explicit public URL override;
    /// rejects another origin or a path outside the configured public prefix.
    ///
    /// # Errors
    /// Rejects another origin or a URL outside the configured public mapping.
    pub fn incoming_uri(
        &self,
        public: &Uri,
    ) -> Result<Uri, crate::core::url_mapping::MappingError> {
        crate::core::url_mapping::PublicUrlMapping::new(
            &self.base_url.to_string(),
            self.config
                .strip_prefix
                .as_ref()
                .map_or("/", crate::config::RoutePath::as_str),
        )?
        .incoming_uri(public)
    }

    /// Builds a `405 Method Not Allowed` response with an `Allow` header.
    fn method_not_allowed(&self, allow: &'static str) -> LoginResponse {
        let mut resp =
            self.build_error_response(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        resp.push_rendered_header(header::ALLOW, HeaderValue::from_static(allow));
        resp
    }

    /// Validates claim policy against this engine's configured retention.
    /// Adapters should call this for every composed baseline/route policy
    /// during construction, before accepting requests.
    ///
    /// # Errors
    ///
    /// Returns [`ClaimRequirementsError`] for malformed policy or a referenced
    /// path not selected in [`LoginConfig::retain_claims`].
    pub fn validate_claim_requirements(
        &self,
        requirements: &ClaimRequirements,
    ) -> Result<(), ClaimRequirementsError> {
        requirements.validate_retention(&self.config.retain_claims)
    }

    /// Checks authorization against a loaded session's login-time claim snapshot.
    /// `false` means access is forbidden; use [`claim_denied_response`](Self::claim_denied_response).
    /// Existing sessions missing required claims fail closed. No I/O, refresh,
    /// reauthentication, or session teardown is performed.
    ///
    /// Adapters own path matching and compose baseline and route policies with
    /// [`ClaimRequirements::tighten`]. Run this before the application handler,
    /// preserving owed cookies and pending writes even when access is denied.
    /// Session-loading methods enforce authentication only; they do not invoke
    /// this authorization check automatically.
    ///
    /// # Errors
    ///
    /// Returns [`ClaimRequirementsError`] for invalid policy or retention
    /// configuration. This is a configuration failure, not a user denial.
    pub fn check_claims(
        &self,
        session: &SD::SessionType,
        requirements: &ClaimRequirements,
    ) -> Result<bool, ClaimRequirementsError> {
        self.validate_claim_requirements(requirements)?;
        Ok(requirements.satisfied_by(session.claim_snapshot()))
    }

    /// Renders the default `403 Forbidden` authorization denial through the
    /// configured [`ErrorPage`] with `Cache-Control: no-store`. The message
    /// does not include claim values, and the session is retained for other routes.
    pub fn claim_denied_response(&self) -> LoginResponse {
        self.build_error_response(StatusCode::FORBIDDEN, "access denied")
    }

    /// Produces the default response for [`LoadedSession::RefreshUnavailable`].
    ///
    /// Renders `503 Service Unavailable` through the configured [`ErrorPage`],
    /// with `Cache-Control: no-store` and `Retry-After: 5`. The five-second delay
    /// is local retry guidance, not a delay supplied by the authorization server
    /// or a guarantee of recovery. The outcome carries no provider retry advice.
    ///
    /// This only builds a response: it neither starts a login flow nor clears
    /// the existing session. Use [`render_error`](Self::render_error) and a
    /// custom response if the application needs different retry guidance.
    pub fn refresh_unavailable_response(&self) -> LoginResponse {
        let mut response = self.build_error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "session refresh unavailable",
        );
        response.push_rendered_header(header::RETRY_AFTER, HeaderValue::from_static("5"));
        response
    }

    /// Produces a default response for a classified session error, rendered
    /// through the configured [`ErrorPage`] with `Cache-Control: no-store`.
    ///
    /// Uses the same status mapping as [`DefaultPersistFailurePolicy`]:
    /// [`Unavailable`](SessionErrorKind::Unavailable) → `503`,
    /// [`Conflict`](SessionErrorKind::Conflict) → `409`,
    /// [`Gone`](SessionErrorKind::Gone) → `401` with `WWW-Authenticate: Cookie`,
    /// and all other kinds → `500`. No retry delay is inferred from the error.
    ///
    /// The public message is generic; error context and sources are not passed
    /// to the renderer. The adapter remains responsible for observing the
    /// returned error. This helper performs no store work or session teardown.
    /// For a deferred save failure after the application handler has run, let
    /// [`PersistFailurePolicy`] decide whether to replace its response.
    pub fn session_error_response(&self, error: &SessionError) -> LoginResponse {
        let status = session_error_status(error.kind());
        let mut response = self.build_error_response(status, "session unavailable");
        if status == StatusCode::UNAUTHORIZED {
            response
                .push_rendered_header(header::WWW_AUTHENTICATE, HeaderValue::from_static("Cookie"));
        }
        response
    }

    /// Renders an error response through the configured [`ErrorPage`].
    pub fn render_error(&self, status: StatusCode, message: &str) -> LoginResponse {
        self.build_error_response(status, message)
    }

    fn build_error_response(&self, status: StatusCode, message: &str) -> LoginResponse {
        let rendered = self.error_page.render(status, message);
        LoginResponse::Rendered {
            status,
            headers: vec![
                (
                    header::CONTENT_TYPE,
                    HeaderValue::from_static(rendered.content_type),
                ),
                (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            ],
            body: rendered.body,
        }
    }

    fn diagnose(&self, operation: DiagnosticOperation, error: &(dyn std::error::Error + 'static)) {
        crate::metrics::emit_counter(
            "huskarl.login.handled_failure",
            [("operation", operation.as_ref())],
            self.metrics_name.as_deref(),
        );
        if let Some(handler) = &self.diagnostic_handler {
            handler(LoginDiagnostic { operation, error });
        }
    }

    fn set_cookies(&self, headers: Vec<HeaderValue>) -> SetCookies {
        SetCookies::new(headers).with_metrics_name(self.metrics_name.as_ref())
    }

    fn record_login_start(&self, result: &LoginStartResult) {
        crate::metrics::emit_counter(
            "huskarl.login.start",
            [("outcome", result.as_str())],
            self.metrics_name.as_deref(),
        );
    }

    fn record_login_complete(&self, result: &LoginCompleteResult, as_error: Option<&'static str>) {
        crate::metrics::emit_counter(
            "huskarl.login.complete",
            [
                ("outcome", result.as_str()),
                ("error", as_error.unwrap_or("none")),
            ],
            self.metrics_name.as_deref(),
        );
    }

    fn record_refresh(&self, result: &RefreshResult) {
        crate::metrics::emit_counter(
            "huskarl.session.refresh",
            [("outcome", result.as_str())],
            self.metrics_name.as_deref(),
        );
    }

    fn record_teardown(&self, reason: TeardownReason) {
        self.record_teardown_with_invalid_reason(reason, None);
    }

    fn record_teardown_with_invalid_reason(
        &self,
        reason: TeardownReason,
        invalid_reason: Option<InvalidSessionReason>,
    ) {
        crate::metrics::emit_counter(
            "huskarl.session.teardown",
            [
                ("reason", reason.as_str()),
                (
                    "invalid_reason",
                    invalid_reason.map_or("none", |reason| reason.as_str()),
                ),
            ],
            self.metrics_name.as_deref(),
        );
    }
}

/// Shared default classification for request-time and deferred-persist failures.
fn session_error_status(kind: SessionErrorKind) -> StatusCode {
    match kind {
        SessionErrorKind::Gone => StatusCode::UNAUTHORIZED,
        SessionErrorKind::Conflict => StatusCode::CONFLICT,
        SessionErrorKind::Crypto | SessionErrorKind::Encoding | SessionErrorKind::Store => {
            StatusCode::INTERNAL_SERVER_ERROR
        }
        SessionErrorKind::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
    }
}

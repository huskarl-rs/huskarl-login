//! HTTP responses, session outcomes, and response-phase persistence guards.

use std::sync::Arc;

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};

use super::{LoginEngine, session_error_status};
use crate::{
    AuthRequirements, SessionDriver, SessionError, UpstreamTokensConfig,
    client::grant::core::TokenResponse,
    core::{platform::MaybeSendSync, time::Duration},
};

/// A framework-neutral HTTP response produced by the login engine.
///
/// Framework adapters convert this into their native response type via
/// [`into_parts`](Self::into_parts) at the response boundary.
#[must_use]
pub enum LoginResponse {
    /// A redirect: `302 Found` from GET contexts (login start, callback),
    /// `303 See Other` after a POST (logout), which pins the follow-up
    /// request to GET. The boundary also emits `Cache-Control: no-store`,
    /// since these redirects carry session-bearing cookies.
    Redirect {
        /// The redirect status (`302` or `303`).
        status: StatusCode,
        /// The `Location` to redirect to.
        location: HeaderValue,
        /// `Set-Cookie` values to emit alongside the redirect: after the
        /// callback they mint the initial session cookie, after logout they
        /// clear it — every one must reach the response. Prefer
        /// [`into_parts`](LoginResponse::into_parts), which cannot lose them.
        set_cookies: Vec<HeaderValue>,
    },
    /// A response rendered with an explicit status, header set, and body.
    Rendered {
        /// HTTP status code.
        status: StatusCode,
        /// Response headers (may repeat a name, e.g. multiple `Set-Cookie`).
        headers: Vec<(HeaderName, HeaderValue)>,
        /// Response body.
        body: Bytes,
    },
}

impl LoginResponse {
    /// The status code this response is served with.
    #[must_use]
    pub fn status(&self) -> StatusCode {
        match self {
            Self::Redirect { status, .. } | Self::Rendered { status, .. } => *status,
        }
    }

    /// Converts this response into concrete HTTP parts: status, full header list,
    /// and body (a [`Redirect`](Self::Redirect)'s headers are materialized here).
    #[must_use]
    pub fn into_parts(self) -> (StatusCode, Vec<(HeaderName, HeaderValue)>, Bytes) {
        match self {
            Self::Redirect {
                status,
                location,
                set_cookies,
            } => {
                let mut headers = Vec::with_capacity(set_cookies.len() + 2);
                headers.push((header::LOCATION, location));
                headers.push((header::CACHE_CONTROL, HeaderValue::from_static("no-store")));
                for c in set_cookies {
                    headers.push((header::SET_COOKIE, c));
                }
                (status, headers, Bytes::new())
            }
            Self::Rendered {
                status,
                headers,
                body,
            } => (status, headers, body),
        }
    }

    /// The full header list this response is served with, materialized
    /// (cloning). For non-clone access at the boundary prefer
    /// [`into_parts`](Self::into_parts).
    #[must_use]
    pub fn headers(&self) -> Vec<(HeaderName, HeaderValue)> {
        match self {
            Self::Redirect {
                location,
                set_cookies,
                ..
            } => {
                let mut headers = Vec::with_capacity(set_cookies.len() + 2);
                headers.push((header::LOCATION, location.clone()));
                headers.push((header::CACHE_CONTROL, HeaderValue::from_static("no-store")));
                for c in set_cookies {
                    headers.push((header::SET_COOKIE, c.clone()));
                }
                headers
            }
            Self::Rendered { headers, .. } => headers.clone(),
        }
    }

    /// Appends a header to a [`Rendered`](Self::Rendered) response; a no-op on
    /// [`Redirect`](Self::Redirect).
    pub(super) fn push_rendered_header(&mut self, name: HeaderName, value: HeaderValue) {
        if let Self::Rendered { headers, .. } = self {
            headers.push((name, value));
        }
    }
}

/// Session `Set-Cookie` headers owed to the client's response.
///
/// A drop-guard around the cookie headers produced by
/// [`load_session`](LoginEngine::load_session) and the explicit
/// persist/save/terminate methods. Consume it with
/// [`into_headers`](Self::into_headers) (or iterate it) and append every
/// value to the outgoing response.
///
/// Dropping a **non-empty**, unconsumed `SetCookies` increments the optional
/// dropped-work counter; dropping an empty guard (the steady state) is silent. For what a discarded cookie
/// costs, see the [refresh explanation](crate::_docs::explanation::refresh).
#[must_use = "session Set-Cookie headers must be appended to the response"]
#[derive(Default)]
pub struct SetCookies {
    #[cfg(feature = "metrics")]
    metrics_name: Option<Arc<str>>,
    headers: Vec<HeaderValue>,
    /// Test-only observer incremented when the guard fires, so tests can
    /// assert drop detection deterministically (a global counter would race
    /// across parallel tests).
    #[cfg(test)]
    drop_probe: Option<std::sync::Arc<std::sync::atomic::AtomicUsize>>,
}

impl SetCookies {
    pub(super) fn with_metrics_name(mut self, name: Option<&Arc<str>>) -> Self {
        #[cfg(feature = "metrics")]
        {
            self.metrics_name = name.cloned();
        }
        #[cfg(not(feature = "metrics"))]
        {
            let _ = (&mut self, name);
        }
        self
    }

    fn metrics_name(&self) -> Option<&str> {
        #[cfg(feature = "metrics")]
        {
            self.metrics_name.as_deref()
        }
        #[cfg(not(feature = "metrics"))]
        {
            let _ = self;
            None
        }
    }

    /// Wraps headers owed to the response. Crate-internal: adapters only
    /// consume this type.
    pub(crate) fn new(headers: Vec<HeaderValue>) -> Self {
        Self {
            headers,
            #[cfg(test)]
            drop_probe: None,
            #[cfg(feature = "metrics")]
            metrics_name: None,
        }
    }

    /// `true` when there is nothing to append.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.headers.is_empty()
    }

    /// Number of `Set-Cookie` headers owed.
    #[must_use]
    pub fn len(&self) -> usize {
        self.headers.len()
    }

    /// Consumes the guard, returning the `Set-Cookie` values to append to the
    /// response.
    #[must_use = "session Set-Cookie headers must be appended to the response"]
    pub fn into_headers(mut self) -> Vec<HeaderValue> {
        std::mem::take(&mut self.headers)
    }

    /// Consumes the guard without counting a drop, dropping the cookies.
    ///
    /// Only correct when the response is already gone — e.g. a persistence
    /// fallback that runs after the response was written, where non-delivery
    /// is a fact rather than a bug. Everywhere else, append the cookies to
    /// the response; to also report what could not be delivered, use
    /// [`into_headers`](Self::into_headers) and inspect the result instead.
    pub fn discard(mut self) {
        self.headers.clear();
    }

    /// Attaches the test drop-probe — see [`Self::drop_probe`].
    #[cfg(test)]
    pub(crate) fn with_drop_probe(
        mut self,
        probe: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) -> Self {
        self.drop_probe = Some(probe);
        self
    }
}

/// Consuming iteration for `response.extend(set_cookies)`-style appends;
/// defuses the drop guard like [`into_headers`](SetCookies::into_headers).
impl IntoIterator for SetCookies {
    type Item = HeaderValue;
    type IntoIter = std::vec::IntoIter<HeaderValue>;
    fn into_iter(self) -> Self::IntoIter {
        self.into_headers().into_iter()
    }
}

// Manual `Debug`: the values are live session cookies — print only the count.
impl std::fmt::Debug for SetCookies {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("SetCookies")
            .field(&self.headers.len())
            .finish()
    }
}

impl Drop for SetCookies {
    fn drop(&mut self) {
        // During unwinding the cookies are collateral of the panic — an error
        // here would misdirect whoever is diagnosing that panic.
        if self.headers.is_empty() || std::thread::panicking() {
            return;
        }
        #[cfg(test)]
        if let Some(probe) = &self.drop_probe {
            probe.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        crate::metrics::emit_counter(
            "huskarl.session.dropped",
            [("operation", "set_cookies")],
            self.metrics_name(),
        );
    }
}

/// Result of explicit session termination.
///
/// Browser clearing and authoritative server-side revocation are independent:
/// even when revocation fails, the clears returned by [`into_parts`](Self::into_parts)
/// must still be appended to the current response. Keeping both values in one
/// outcome prevents an error return from accidentally discarding the browser
/// action.
#[must_use = "session cookie clears and the revocation result must both be handled"]
pub struct TerminateSessionOutcome {
    pub(super) clears: SetCookies,
    pub(super) revocation: Result<(), SessionError>,
}

impl TerminateSessionOutcome {
    /// Consumes the outcome into the browser clears and revocation result.
    #[must_use = "append the cookie clears and inspect the revocation result"]
    pub fn into_parts(self) -> (SetCookies, Result<(), SessionError>) {
        (self.clears, self.revocation)
    }
}

impl std::fmt::Debug for TerminateSessionOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TerminateSessionOutcome")
            .field("clears", &self.clears.len())
            .field("revocation", &self.revocation)
            .finish()
    }
}

/// A session requiring stronger or fresher authentication, together with the
/// effective requirements captured when the engine loaded it.
///
/// Created by the engine in [`LoadedSession::StepUpRequired`]. Pass it to
/// [`LoginEngine::respond_to_step_up`] to produce a response using those
/// requirements, without passing route policy again.
#[must_use]
pub struct StepUpChallenge<S> {
    pub(super) session: S,
    pub(super) requirements: AuthRequirements,
}

impl<S> StepUpChallenge<S> {
    /// The existing session. It does **not** satisfy the challenged route's
    /// requirements; it remains usable on routes with weaker requirements.
    pub fn session(&self) -> &S {
        &self.session
    }

    /// The composed baseline and route requirements that the session failed.
    /// These are preserved when responding via [`LoginEngine::respond_to_step_up`].
    #[must_use]
    pub fn requirements(&self) -> &AuthRequirements {
        &self.requirements
    }

    /// Recovers the existing session without initiating authentication.
    /// The session still does **not** satisfy the challenged route's requirements.
    #[must_use]
    pub fn into_session(self) -> S {
        self.session
    }
}

// The session can contain tokens or PII and need not implement Debug.
impl<S> std::fmt::Debug for StepUpChallenge<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StepUpChallenge")
            .field("requirements", &self.requirements)
            .finish_non_exhaustive()
    }
}

/// The authentication state observed by [`LoginEngine::load_session`].
///
/// Loading classifies a request; it never redirects. The adapter decides
/// whether a missing or cleared session requires login or may continue
/// anonymously. This enum is intentionally exhaustive: adding a state causes
/// a compile error at every adapter that must decide how to handle it.
#[must_use]
pub enum LoadedSession<S> {
    /// The request carried no session cookie.
    Missing,
    /// A session was presented but torn down. `clears` must reach the final
    /// response to drop the now-stale session cookies.
    Cleared {
        /// Why the session was torn down.
        reason: TeardownReason,
        /// `Set-Cookie` clears for the stale session cookies.
        clears: SetCookies,
    },
    /// Authenticated, with no deferred store write required. Any `set_cookies`
    /// must still be delivered on the final response.
    Active {
        /// The loaded session.
        session: S,
        /// `Set-Cookie` headers that must reach the final response (re-sealed
        /// session cookies after an eager refresh, else empty); see
        /// [`load_session`](LoginEngine::load_session) on caching.
        set_cookies: SetCookies,
    },
    /// A session was presented, its access token has expired, and the token
    /// refresh failed without an `invalid_grant` verdict — authentication
    /// can be neither confirmed nor refuted right now. The session and its
    /// cookies are retained so a later request can retry the refresh once the
    /// authorization server recovers or the client configuration is fixed.
    ///
    /// Also returned when the refresh was conclusively rejected (or there was
    /// no refresh token) but the session store failed while checking whether a
    /// concurrent request had already refreshed the session. Tearing down on a
    /// guess could log the user out of that request's new credentials. If
    /// newer credentials are found but their access token has already expired,
    /// this outcome also keeps the session for a later refresh.
    ///
    /// Serve a retryable error via
    /// [`LoginEngine::refresh_unavailable_response`]. Do **not** treat the request as
    /// anonymous: that would bounce the user into a login flow against the
    /// same unavailable server, and an anonymous fallback page could leak
    /// that state into caches keyed on the user.
    RefreshUnavailable,
    /// A valid session was presented, but its ID-token authentication claims
    /// (`acr` or `auth_time`) do not satisfy the request's [`AuthRequirements`].
    ///
    /// The existing session is **not** cleared — it remains usable for routes
    /// with weaker requirements. Pass `challenge` to
    /// [`LoginEngine::respond_to_step_up`] to initiate step-up or
    /// re-authentication using the captured requirements (or serve anonymously
    /// on optional-auth routes).
    StepUpRequired {
        /// The existing session and the effective requirements it failed.
        challenge: StepUpChallenge<S>,
    },
    /// Authenticated, with a save owed after the inner handler responds.
    /// Arises only when the eager persist of a refreshed session failed.
    ActivePending {
        /// The refreshed session together with the save owed for it. Serve
        /// [`PendingPersist::session`] (or a shared
        /// [`PendingPersist::session_arc`] handle) during the request, then
        /// call [`PendingPersist::commit`] once the inner handler has
        /// responded.
        pending: PendingPersist<S>,
    },
}

impl<S> LoadedSession<S> {
    /// Convenience accessor: the session, when the request is authenticated
    /// and satisfies any checked [`AuthRequirements`].
    pub fn session(&self) -> Option<&S> {
        match self {
            Self::Missing
            | Self::Cleared { .. }
            | Self::RefreshUnavailable
            | Self::StepUpRequired { .. } => None,
            Self::Active { session, .. } => Some(session),
            Self::ActivePending { pending } => Some(pending.session()),
        }
    }
}

// Manual `Debug` so the impl holds without `S: Debug` and never prints the
// session payload (which can carry tokens/PII) — only the variant and its
// non-secret metadata.
impl<S> std::fmt::Debug for LoadedSession<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing => f.write_str("Missing"),
            Self::RefreshUnavailable => f.write_str("RefreshUnavailable"),
            Self::StepUpRequired { challenge } => f
                .debug_struct("StepUpRequired")
                .field("challenge", challenge)
                .finish(),
            Self::Cleared { reason, clears } => f
                .debug_struct("Cleared")
                .field("reason", reason)
                .field("clears", &clears.len())
                .finish(),
            Self::Active { set_cookies, .. } => f
                .debug_struct("Active")
                .field("set_cookies", &set_cookies.len())
                .finish_non_exhaustive(),
            Self::ActivePending { .. } => f.debug_struct("ActivePending").finish_non_exhaustive(),
        }
    }
}

/// The save owed by a [`LoadedSession::ActivePending`]: the refreshed session
/// and the refresh response that must be re-committed, bound together so an
/// adapter cannot pair a session with the wrong refresh. Hold it across the
/// inner handler, then [`commit`](Self::commit) it in the response phase.
///
/// Serve the session during the request via [`session`](Self::session), or
/// take a shared [`session_arc`](Self::session_arc) handle (e.g. for a
/// request extension) — `commit` does not need the handle back.
///
/// Dropping an uncommitted `PendingPersist` forfeits the retry of the failed
/// eager persist, so, like [`SetCookies`], the drop is detected at runtime
/// and counted when `metrics` is enabled; for what a forfeited retry costs, see
/// [refresh explanation](crate::_docs::explanation::refresh). The one
/// legitimate abandonment (the session was deleted instead) is spelled
/// [`abandon`](Self::abandon).
#[must_use = "an owed session persist must be committed after the response"]
pub struct PendingPersist<S> {
    #[cfg(feature = "metrics")]
    metrics_name: Option<Arc<str>>,
    /// The loaded session, with the refresh applied in memory. Shared so
    /// adapters can serve it while this value waits out the inner handler.
    pub(super) session: Arc<S>,
    /// The refresh response to re-commit against fresh store state. Boxed to
    /// keep the rare variant from inflating every [`LoadedSession`] returned,
    /// and `Some` until [`commit`](Self::commit) or [`abandon`](Self::abandon)
    /// consumes it — `Drop` reports a still-armed guard.
    token_response: Option<Box<TokenResponse>>,
    /// Revision observed before exchange, retained even if the eager write
    /// committed but its acknowledgement was lost.
    pub(super) expected_refresh_revision: u64,
    /// Assumed access-token lifetime when the refresh response omits
    /// `expires_in`, carried from the [`UpstreamTokensConfig`] that initiated
    /// the refresh.
    default_token_lifetime: Duration,
    /// Test-only observer incremented when the guard fires, so tests can
    /// assert drop detection deterministically — same rationale as
    /// [`SetCookies::drop_probe`].
    #[cfg(test)]
    drop_probe: Option<std::sync::Arc<std::sync::atomic::AtomicUsize>>,
}

#[bon::bon]
impl<S> PendingPersist<S> {
    pub(super) fn with_metrics_name(mut self, name: Option<&Arc<str>>) -> Self {
        #[cfg(feature = "metrics")]
        {
            self.metrics_name = name.cloned();
        }
        #[cfg(not(feature = "metrics"))]
        {
            let _ = (&mut self, name);
        }
        self
    }

    fn metrics_name(&self) -> Option<&str> {
        #[cfg(feature = "metrics")]
        {
            self.metrics_name.as_deref()
        }
        #[cfg(not(feature = "metrics"))]
        {
            let _ = self;
            None
        }
    }

    /// Pairs a refreshed session with the refresh response whose persist is
    /// owed. [`LoginEngine::load_session`] constructs these; the constructor
    /// is public so adapter tests can fabricate the deferred-persist path
    /// without arranging a failing store.
    /// `expected_refresh_revision` must be the revision from before exchange,
    /// not one inferred from the already-refreshed session.
    #[builder]
    pub fn new(
        session: S,
        token_response: TokenResponse,
        expected_refresh_revision: u64,
        #[builder(default = UpstreamTokensConfig::default().default_token_lifetime)]
        default_token_lifetime: Duration,
    ) -> Self {
        Self {
            session: Arc::new(session),
            token_response: Some(Box::new(token_response)),
            expected_refresh_revision,
            default_token_lifetime,
            #[cfg(test)]
            drop_probe: None,
            #[cfg(feature = "metrics")]
            metrics_name: None,
        }
    }

    /// Attaches the test drop-probe — see [`Self::drop_probe`].
    #[cfg(test)]
    pub(crate) fn with_drop_probe(
        mut self,
        probe: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) -> Self {
        self.drop_probe = Some(probe);
        self
    }

    /// The refreshed session (the owed refresh is already applied in memory).
    #[must_use]
    pub fn session(&self) -> &S {
        &self.session
    }

    /// A shared handle to the session, for serving it while this value waits
    /// out the inner handler. The handle never has to be returned: one still
    /// alive at [`commit`](Self::commit) time keeps its pre-commit view and
    /// the commit proceeds on a clone.
    #[must_use]
    pub fn session_arc(&self) -> Arc<S> {
        Arc::clone(&self.session)
    }

    /// Commits the owed refresh after the inner service responded, returning
    /// [`SetCookies`] to append. The refresh is re-committed through the same
    /// merge-safe path as the eager persist, so a concurrent
    /// [`StoreBackedSessionStore::update`] landing in between is preserved.
    /// `request_headers` are the original request cookies (used by
    /// cookie-backed stores to clear stale slots); see
    /// [`LoginEngine::load_session`] on response caching.
    ///
    /// This is why the session type must be `Clone`: a
    /// [`session_arc`](Self::session_arc) handle still alive at commit time
    /// keeps its pre-commit view, and the commit proceeds on a clone.
    ///
    /// [`StoreBackedSessionStore::update`]: crate::StoreBackedSessionStore::update
    ///
    /// # Cancellation
    ///
    /// Once polled, this future disarms the dropped-persist guard before awaiting
    /// the store. Cancellation during that await emits neither a dropped-persist
    /// count nor a completed-operation result. The backend may already have
    /// committed; cancellation does not establish whether persistence succeeded.
    /// Dropping an unpolled commit future still drops an armed guard.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError`] if the session store fails to write.
    pub async fn commit<SD>(
        mut self,
        engine: &LoginEngine<SD>,
        request_headers: &HeaderMap,
    ) -> Result<SetCookies, SessionError>
    where
        SD: SessionDriver<SessionType = S>,
        // Always satisfiable: the trait requires `SessionType: Clone`, but
        // rustc does not carry that bound through the `SessionType = S`
        // equality, so it is restated here for `Arc::make_mut`.
        S: Clone,
    {
        // Taking the response disarms the drop guard; it is present here by
        // construction — only `commit` and `abandon` remove it, and both
        // consume `self`.
        let Some(token_response) = self.token_response.take() else {
            return Ok(SetCookies::default());
        };
        // Post-response the serving handles are normally gone, so this mutates
        // in place; a handle a handler stashed away keeps its pre-commit view
        // and the commit works on a clone instead.
        let session = Arc::make_mut(&mut self.session);
        engine
            .session_store
            .apply_refresh_and_save(
                session,
                &token_response,
                self.expected_refresh_revision,
                self.default_token_lifetime,
                request_headers,
            )
            .await
            .map(|headers| engine.set_cookies(headers))
    }

    /// Defuses the drop guard without committing — only correct when the owed
    /// save became moot because the session was deleted instead.
    pub fn abandon(mut self) {
        self.token_response = None;
    }
}

// Manual `Debug` for the same reason as [`LoadedSession`]: never print the
// session payload or the token response.
impl<S> std::fmt::Debug for PendingPersist<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingPersist").finish_non_exhaustive()
    }
}

impl<S> Drop for PendingPersist<S> {
    fn drop(&mut self) {
        // During unwinding the owed persist is collateral of the panic — an
        // error here would misdirect whoever is diagnosing that panic.
        if self.token_response.is_none() || std::thread::panicking() {
            return;
        }
        #[cfg(test)]
        if let Some(probe) = &self.drop_probe {
            probe.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        crate::metrics::emit_counter(
            "huskarl.session.dropped",
            [("operation", "persist")],
            self.metrics_name(),
        );
    }
}

/// Why [`LoginEngine::load_session`] tore down a presented session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, strum::AsRefStr, strum::IntoStaticStr)]
#[strum(serialize_all = "snake_case")]
#[non_exhaustive]
pub enum TeardownReason {
    /// The [`LoginConfig::max_lifetime`](crate::LoginConfig::max_lifetime) cap
    /// exceeded.
    MaxLifetime,
    /// Idle timeout exceeded (server-side liveness verdict
    /// [`crate::LivenessVerdict::Expired`]).
    IdleTimeout,
    /// Session timestamps too far in the future — corrupt or forged.
    ClockSkew,
    /// The authorization server rejected the refresh token with
    /// `invalid_grant`.
    RefreshRejected,
    /// The access token expired and the session holds no refresh token.
    NoRefreshToken,
    /// [`LoginConfig::upstream_tokens`](crate::LoginConfig::upstream_tokens) is
    /// enabled, but the loaded session carries no upstream tokens (e.g. it was
    /// created while the service was running in login-only mode).
    MissingUpstreamTokens,
    /// Session-shaped browser state was malformed, undecryptable, or pointed
    /// to a record that no longer exists.
    InvalidSession,
}

impl TeardownReason {
    /// Returns a `&'static str` suitable for use as a Prometheus label value.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        self.into()
    }
}

/// Decides how a framework adapter reacts when the deferred save of a
/// refreshed session fails.
///
/// The inner handler has already run (including side effects) by the time this
/// is called; a replacement response will cause well-behaved clients to retry.
pub trait PersistFailurePolicy: MaybeSendSync + 'static {
    /// Decide what to do after a [`LoadedSession::ActivePending`] save failed.
    /// `Some(response)` replaces the handler's response; `None` lets it pass
    /// through.
    fn handle(&self, error: &SessionError) -> Option<LoginResponse>;
}

/// Default policy: fail closed when the refreshed-session save fails, replacing
/// the response to force a clean retry.
///
/// The replacement status is derived from a [`SessionError`]'s
/// [`SessionErrorKind`]: [`Conflict`](crate::SessionErrorKind::Conflict) → `409`,
/// [`Gone`](crate::SessionErrorKind::Gone) → `401`,
/// [`Crypto`](crate::SessionErrorKind::Crypto)/[`Encoding`](crate::SessionErrorKind::Encoding)/
/// [`Store`](crate::SessionErrorKind::Store) → `500`, and
/// [`Unavailable`](crate::SessionErrorKind::Unavailable) → `503`.
/// This shares its classification with [`LoginEngine::session_error_response`],
/// but returns an empty body and leaves the post-handler decision to this policy.
///
/// [`SessionErrorKind`]: crate::SessionErrorKind
pub struct DefaultPersistFailurePolicy;

impl PersistFailurePolicy for DefaultPersistFailurePolicy {
    fn handle(&self, error: &SessionError) -> Option<LoginResponse> {
        let status = session_error_status(error.kind());
        let mut headers = vec![(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))];
        if status == StatusCode::UNAUTHORIZED {
            headers.push((header::WWW_AUTHENTICATE, HeaderValue::from_static("Cookie")));
        }
        Some(LoginResponse::Rendered {
            status,
            // Same rule as every engine-rendered response: session-adjacent
            // responses are never cacheable.
            headers,
            body: Bytes::new(),
        })
    }
}

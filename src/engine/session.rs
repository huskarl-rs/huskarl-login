//! Session loading, validation, persistence, and termination on [`LoginEngine`].

use http::HeaderMap;

use super::{
    DiagnosticOperation, LoadedSession, LoginEngine, SetCookies, StepUpChallenge, TeardownReason,
    TerminateSessionOutcome, refresh::refresh_due,
};
use crate::{
    AuthRequirements, DriverLoad, LivenessVerdict, Session, SessionDriver, SessionError, Timestamp,
    core::time::Duration,
};

impl<SD> LoginEngine<SD>
where
    SD: SessionDriver,
{
    /// Loads and validates the session from request cookies, enforcing
    /// [`LoginConfig::auth_requirements`](crate::LoginConfig::auth_requirements)
    /// and (when [`LoginConfig::upstream_tokens`](crate::LoginConfig::upstream_tokens)
    /// is enabled) refreshing the access token if near expiry.
    ///
    /// Returns a session state without producing an HTTP response; store
    /// failures return [`SessionError`]. A successful refresh is persisted
    /// eagerly, yielding [`LoadedSession::Active`] (or
    /// [`LoadedSession::ActivePending`] if that persist failed).
    ///
    /// For per-route step-up authentication (`acr` / `max_age`), use
    /// [`load_session_with`](Self::load_session_with).
    ///
    /// # Response caching
    ///
    /// Any response carrying session `Set-Cookie` values — `Active`'s
    /// `set_cookies`, [`LoadedSession::Cleared`]'s clears, or those from
    /// [`PendingPersist::commit`](super::PendingPersist::commit) — MUST be made
    /// non-cacheable by the adapter, or a shared cache could replay a session
    /// cookie.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError`] if the session store fails to load.
    pub async fn load_session(
        &self,
        headers: &HeaderMap,
    ) -> Result<LoadedSession<SD::SessionType>, SessionError> {
        self.load_session_inner(headers, None).await
    }

    /// Loads and validates the session from request cookies, enforcing both
    /// [`LoginConfig::auth_requirements`](crate::LoginConfig::auth_requirements)
    /// (when configured) and the additional per-route `requirements` against
    /// the session's ID-token `acr` and `auth_time` claims.
    ///
    /// Route requirements only tighten the baseline — adding a route-specific
    /// `max_age`, for example, still enforces any baseline `acr_values`. When
    /// either requirement is not satisfied, returns
    /// [`LoadedSession::StepUpRequired`] without clearing the existing session
    /// or refreshing upstream tokens. The returned challenge owns the
    /// effective requirements; pass it to
    /// [`respond_to_step_up`](Self::respond_to_step_up) to initiate step-up or
    /// re-authentication without passing route policy again.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError`] if the session store fails to load.
    pub async fn load_session_with(
        &self,
        headers: &HeaderMap,
        requirements: &AuthRequirements,
    ) -> Result<LoadedSession<SD::SessionType>, SessionError> {
        self.load_session_inner(headers, Some(requirements)).await
    }

    async fn load_session_inner(
        &self,
        headers: &HeaderMap,
        extra_requirements: Option<&AuthRequirements>,
    ) -> Result<LoadedSession<SD::SessionType>, SessionError> {
        let session = match self.session_store.load(headers).await? {
            DriverLoad::Absent => return Ok(LoadedSession::Missing),
            DriverLoad::Valid(session) => session,
            DriverLoad::Invalid(invalid_reason) => {
                let reason = TeardownReason::InvalidSession;
                self.record_teardown_with_invalid_reason(reason, Some(invalid_reason));
                return Ok(LoadedSession::Cleared {
                    reason,
                    clears: self.set_cookies(self.session_store.clear_session_cookies(headers)),
                });
            }
        };

        let now = self.clock.now();

        if let Some(reason) = self.session_teardown_reason(&session, now) {
            let clears = self.terminate_best_effort(&session, headers).await;
            self.record_teardown(reason);
            return Ok(LoadedSession::Cleared { reason, clears });
        }

        // Server-side liveness. `check_liveness` returns the idle verdict
        // (always, so expiry is enforced) and, when this request counts as
        // activity under the configured `ActivityPolicy`, records it as a side
        // effect (throttled in the store). It is `Untracked` for cookie sessions
        // and store-backed sessions without a liveness store, and fails open so
        // an outage never expires a session. The engine acts only on `Expired`.
        let record_activity = self.config.activity_policy.counts_as_activity(headers);
        let expire_at = self.session_deadline(&session);
        if self
            .session_store
            .check_liveness(&session, now, record_activity, expire_at)
            .await?
            == LivenessVerdict::Expired
        {
            let clears = self.terminate_best_effort(&session, headers).await;
            let reason = TeardownReason::IdleTimeout;
            self.record_teardown(reason);
            return Ok(LoadedSession::Cleared { reason, clears });
        }

        // Check the joined baseline + per-route ID-token assurance/freshness
        // requirements before refreshing upstream tokens: if the user must
        // re-authenticate at the OP anyway, there is no reason to spend a
        // refresh-token exchange first.
        if let Some(requirements) = self.compose_auth_requirements(extra_requirements)
            && !session.satisfies(&requirements, now)
        {
            return Ok(LoadedSession::StepUpRequired {
                challenge: StepUpChallenge {
                    session,
                    requirements,
                },
            });
        }

        if let Some(ref upstream_cfg) = self.config.upstream_tokens {
            let Some(tokens) = session.upstream_tokens() else {
                // Upstream tokens are required by config, but the loaded
                // session carries none (e.g. minted before upstream tokens were
                // enabled). Tear it down so the user re-authenticates.
                let clears = self.terminate_best_effort(&session, headers).await;
                let reason = TeardownReason::MissingUpstreamTokens;
                self.record_teardown(reason);
                return Ok(LoadedSession::Cleared { reason, clears });
            };
            if refresh_due(
                tokens.token_expiry,
                now,
                upstream_cfg.refresh_margin,
                &mut rand::rng(),
            ) {
                return Ok(self.refresh_or_clear(session, upstream_cfg, headers).await);
            }
        }

        Ok(LoadedSession::Active {
            session,
            set_cookies: SetCookies::default(),
        })
    }

    /// The session's effective absolute deadline: the earlier of the deadline
    /// frozen into the session at login ([`Session::expire_at`]) and the one
    /// the live config implies (`created_at` + [`LoginConfig::max_lifetime`](crate::LoginConfig::max_lifetime)).
    pub(super) fn session_deadline(&self, session: &SD::SessionType) -> Timestamp {
        let configured = session
            .created_at()
            .checked_add(self.config.max_lifetime)
            .unwrap_or(Timestamp::MAX);
        session.expire_at().min(configured)
    }

    /// Returns the teardown reason from the absolute checks (clock skew, max
    /// lifetime), or `None`. Idle timeout is enforced separately via
    /// [`SessionDriver::check_liveness`].
    pub(super) fn session_teardown_reason(
        &self,
        session: &SD::SessionType,
        now: Timestamp,
    ) -> Option<TeardownReason> {
        if is_too_far_future(session.created_at(), now) {
            return Some(TeardownReason::ClockSkew);
        }
        if now > self.session_deadline(session) {
            return Some(TeardownReason::MaxLifetime);
        }
        None
    }

    /// Builds browser clears first, then attempts authoritative revocation.
    /// A backend failure is reported to the diagnostic handler but cannot
    /// prevent returning clears for the current browser.
    pub(super) async fn terminate_best_effort(
        &self,
        session: &SD::SessionType,
        headers: &HeaderMap,
    ) -> SetCookies {
        let clears = self.set_cookies(self.session_store.clear_session_cookies(headers));
        if let Err(e) = self.session_store.revoke(session).await {
            self.diagnose(DiagnosticOperation::Revoke, &e);
        }
        clears
    }

    /// Terminates a session, returning both the [`SetCookies`] that clear the
    /// browser and the independent server-side revocation result.
    ///
    /// The clears are constructed before revocation and remain available when
    /// the backend fails. Consume [`TerminateSessionOutcome::into_parts`], append
    /// the clears to the response, then handle or report the revocation result.
    pub async fn terminate_session(
        &self,
        session: &SD::SessionType,
        request_headers: &HeaderMap,
    ) -> TerminateSessionOutcome {
        let clears = self.set_cookies(self.session_store.clear_session_cookies(request_headers));
        let revocation = self.session_store.revoke(session).await;
        TerminateSessionOutcome { clears, revocation }
    }

    /// Explicitly saves a session (e.g. after the
    /// application mutated it), returning [`SetCookies`]; unlike the deferred
    /// [`PendingPersist::commit`](super::PendingPersist::commit). See
    /// [`PendingPersist::commit`](super::PendingPersist::commit) for
    /// `request_headers`.
    ///
    /// Store-backed saves require matching refresh revision, token, and expiry
    /// (at serialized whole-second precision), preserving the stored expiry
    /// and committing via CAS. Mismatches return [`SessionErrorKind::Conflict`](crate::SessionErrorKind::Conflict).
    /// Within
    /// that generation, application fields remain last-writer-wins. Cookie
    /// saves remain last-writer-wins in the browser. For store-backed sessions
    /// that may be mutated concurrently, prefer
    /// [`StoreBackedSessionStore::update`](crate::StoreBackedSessionStore::update),
    /// which merges via compare-and-swap.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError`] if the session store fails to save.
    pub async fn save_session(
        &self,
        session: &SD::SessionType,
        request_headers: &HeaderMap,
    ) -> Result<SetCookies, SessionError> {
        self.session_store
            .save(session, request_headers)
            .await
            .map(|headers| self.set_cookies(headers))
    }
}

/// Maximum tolerated clock skew when validating sealed timestamps: a session
/// or login-state `created_at` further than this ahead of the wall clock is
/// treated as corrupted and rejected.
///
/// Within the tolerance the record is served as-is: a future `created_at`
/// can only extend the absolute deadline (or the login-state TTL window) by
/// the skew amount, and [`crate::time::elapsed_since`] already clamps future timestamps
/// to zero. The value is sized for real fleet incidents (one node with a
/// stalled NTP daemon or a paused VM), where records minted on healthy nodes
/// look future to the lagging one — rejecting them there would destroy valid
/// sessions fleet-wide.
const MAX_CLOCK_SKEW: Duration = Duration::from_mins(5);

/// Returns `true` if `timestamp` is more than [`MAX_CLOCK_SKEW`] ahead of `now`.
pub(super) fn is_too_far_future(timestamp: Timestamp, now: Timestamp) -> bool {
    Duration::try_from(timestamp.duration_since(now)).is_ok_and(|ahead| ahead > MAX_CLOCK_SKEW)
}

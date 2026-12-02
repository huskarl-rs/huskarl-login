//! Upstream token refresh, retry backoff, and observed-credential teardown.

use http::HeaderMap;
use rand::RngExt as _;

use super::{
    DiagnosticOperation, LoadedSession, LoginEngine, PendingPersist, SetCookies, TeardownReason,
};
use crate::{
    InvalidSessionReason, Session, SessionDriver, SessionErrorKind, Timestamp,
    UpstreamTokensConfig,
    client::{
        grant::{
            core::{OAuth2ExchangeGrant as _, TokenResponse},
            refresh::RefreshGrantParameters,
        },
        token::RefreshToken,
    },
    core::{Error, OAuthErrorCode, RetryAdvice, time::Duration},
    metrics::RefreshResult,
};

impl<SD> LoginEngine<SD>
where
    SD: SessionDriver,
{
    /// Exchanges the refresh token. Any failure other than `invalid_grant`
    /// retains the session: it keeps serving while the access token is still
    /// valid, and yields [`LoadedSession::RefreshUnavailable`] after expiry
    /// (fail the request, not the session). Only `invalid_grant` — or an
    /// expired access token with no refresh token — tears the session down
    /// and emits cookie clears, but only if no concurrent request has committed
    /// newer credentials first.
    pub(super) async fn refresh_or_clear(
        &self,
        mut session: SD::SessionType,
        upstream_cfg: &UpstreamTokensConfig,
        headers: &HeaderMap,
    ) -> LoadedSession<SD::SessionType> {
        let expected_refresh_revision = session.state().refresh_revision();
        let Some(tokens) = session.upstream_tokens() else {
            let clears = self.terminate_best_effort(&session, headers).await;
            let reason = TeardownReason::MissingUpstreamTokens;
            self.record_teardown(reason);
            return LoadedSession::Cleared { reason, clears };
        };
        let (token_expiry, refresh_token) = (tokens.token_expiry, tokens.refresh_token.clone());
        let Some(rt) = refresh_token else {
            // The refresh margin schedules proactive refresh; it does not
            // shorten the lifetime of a token that cannot be refreshed.
            if self.clock.now() < token_expiry {
                return LoadedSession::Active {
                    session,
                    set_cookies: SetCookies::default(),
                };
            }
            return self
                .teardown_observed(
                    &session,
                    headers,
                    TeardownReason::NoRefreshToken,
                    &RefreshResult::NoRefreshToken,
                )
                .await;
        };
        match self.refresh_with_retry(&rt).await {
            Ok(token_response) => {
                self.record_refresh(&RefreshResult::Ok);
                // Persist eagerly rather than waiting for the adapter's
                // post-response phase: with refresh-token rotation, a later
                // phase that is skipped or fails would strand the rotated
                // token and lock the session out. The driver applies the
                // refresh as a replayable mutation (store-backed sessions
                // commit via CAS so a concurrent `update` is merged, not
                // overwritten). On failure, fall back to `ActivePending` so
                // the adapter's persist step (and its `PersistFailurePolicy`)
                // gets a second attempt.
                match self
                    .session_store
                    .apply_refresh_and_save(
                        &mut session,
                        &token_response,
                        expected_refresh_revision,
                        upstream_cfg.default_token_lifetime,
                        headers,
                    )
                    .await
                {
                    Ok(set_cookies) => LoadedSession::Active {
                        session,
                        set_cookies: self.set_cookies(set_cookies),
                    },
                    Err(e) if e.kind() == SessionErrorKind::Gone => {
                        let reason = self
                            .session_teardown_reason(&session, self.clock.now())
                            .unwrap_or(TeardownReason::InvalidSession);
                        let invalid_reason = (reason == TeardownReason::InvalidSession)
                            .then_some(InvalidSessionReason::SessionNotFound);
                        self.record_teardown_with_invalid_reason(reason, invalid_reason);
                        LoadedSession::Cleared {
                            reason,
                            clears: self
                                .set_cookies(self.session_store.clear_session_cookies(headers)),
                        }
                    }
                    Err(e) => {
                        self.diagnose(DiagnosticOperation::EagerPersist, &e);
                        LoadedSession::ActivePending {
                            pending: PendingPersist::builder()
                                .session(session)
                                .token_response(token_response)
                                .expected_refresh_revision(expected_refresh_revision)
                                .default_token_lifetime(upstream_cfg.default_token_lifetime)
                                .build()
                                .with_metrics_name(self.metrics_name.as_ref()),
                        }
                    }
                }
            }
            // `invalid_grant` is the only response that says something about
            // the refresh token itself (RFC 6749 §5.2): invalid, expired,
            // revoked — possibly by reuse detection. Tear the session down
            // unless a concurrent request has already committed a newer one
            // (it rotated the token we sent).
            Err(e) if rejects_refresh_token(&e) => {
                self.diagnose(DiagnosticOperation::Refresh, &e);
                self.teardown_observed(
                    &session,
                    headers,
                    TeardownReason::RefreshRejected,
                    &RefreshResult::Failed,
                )
                .await
            }
            // Every other failure — transient, a client or configuration
            // error, an unparseable or oversized response — refutes nothing
            // about this session. Re-read the clock: the retry loop slept, and
            // the token may have expired while we were waiting.
            Err(e) if self.clock.now() < token_expiry => {
                self.diagnose(DiagnosticOperation::Refresh, &e);
                self.record_refresh(&RefreshResult::FailedRetained);
                // Rare transient path — retain as-is without an activity touch;
                // the next request re-evaluates liveness.
                LoadedSession::Active {
                    session,
                    set_cookies: SetCookies::default(),
                }
            }
            // Failure past token expiry: authentication can be neither
            // confirmed nor refuted, so fail the *request*, not the session.
            // Deleting here would permanently destroy a session (and its
            // refresh token) that resumes by itself once the authorization
            // server recovers or the deployment is fixed — an AS blip at the
            // wrong moment must not force every idle user back through login.
            Err(e) => {
                self.diagnose(DiagnosticOperation::Refresh, &e);
                self.record_refresh(&RefreshResult::FailedUnavailable);
                LoadedSession::RefreshUnavailable
            }
        }
    }

    /// Tears down a session because of its observed refresh credentials,
    /// unless another request has replaced them in the meantime.
    ///
    /// A stale observation serves the current session while its access token
    /// is valid, otherwise yielding `RefreshUnavailable`. Both outcomes keep
    /// the browser cookies: they point at the same record. A storage failure
    /// leaves the outcome unknown, so the session and cookies are retained and
    /// only this request fails. The next request re-evaluates the session.
    async fn teardown_observed(
        &self,
        session: &SD::SessionType,
        headers: &HeaderMap,
        reason: TeardownReason,
        result: &RefreshResult,
    ) -> LoadedSession<SD::SessionType> {
        match self.session_store.revoke_observed(session).await {
            Ok(None) => {
                let clears = self.set_cookies(self.session_store.clear_session_cookies(headers));
                self.record_refresh(result);
                self.record_teardown(reason);
                LoadedSession::Cleared { reason, clears }
            }
            Ok(Some(current)) => {
                // A newer revision can expire while this request waits for
                // its exchange. Keep it for a later refresh, but do not serve
                // an expired access token.
                let token_valid = current
                    .upstream_tokens()
                    .is_some_and(|tokens| self.clock.now() < tokens.token_expiry);
                if !token_valid {
                    self.record_refresh(&RefreshResult::FailedUnavailable);
                    return LoadedSession::RefreshUnavailable;
                }
                self.record_refresh(&RefreshResult::Superseded);
                LoadedSession::Active {
                    session: current,
                    set_cookies: SetCookies::default(),
                }
            }
            Err(e) => {
                self.diagnose(DiagnosticOperation::Revoke, &e);
                self.record_refresh(&RefreshResult::FailedUnavailable);
                LoadedSession::RefreshUnavailable
            }
        }
    }

    /// Exchanges the refresh token up to [`REFRESH_MAX_ATTEMPTS`] times,
    /// retrying [`RetryAdvice::Retry`] errors with exponential backoff plus
    /// jitter ([`refresh_retry_delay`]), extended to any delay the server asked
    /// for and capped at [`REFRESH_RETRY_MAX_DELAY`]. Errors advising no retry,
    /// and delays past that cap, return immediately.
    async fn refresh_with_retry(&self, rt: &RefreshToken) -> Result<TokenResponse, Error> {
        let refresh_grant = self.grant.to_refresh_grant();
        let mut attempt = 0;
        loop {
            attempt += 1;
            match refresh_grant
                .exchange(RefreshGrantParameters::refresh_token(rt.clone()))
                .await
            {
                Ok(tr) => return Ok(tr),
                Err(e) => {
                    // Only a transient failure is worth repeating, and only
                    // within the attempt budget.
                    let RetryAdvice::Retry { after } = e.retry_advice() else {
                        return Err(e);
                    };
                    if attempt >= REFRESH_MAX_ATTEMPTS {
                        return Err(e);
                    }
                    // Honour a server-supplied delay (`Retry-After`, `slow_down`)
                    // when it exceeds our own backoff, but never hold the request
                    // longer than `REFRESH_RETRY_MAX_DELAY`: past that the caller
                    // is better served by the retryable-failure path, which keeps
                    // the session and lets the next request try again.
                    let delay = refresh_retry_delay(attempt).max(after.unwrap_or_default());
                    if delay > REFRESH_RETRY_MAX_DELAY {
                        crate::metrics::emit_counter(
                            "huskarl.session.refresh_retry",
                            [("outcome", "delay_exceeded")],
                            self.metrics_name.as_deref(),
                        );
                        return Err(e);
                    }
                    crate::metrics::emit_counter(
                        "huskarl.session.refresh_retry",
                        [("outcome", "scheduled")],
                        self.metrics_name.as_deref(),
                    );
                    // Retry delays use the same monotonic timer as the grant.
                    let Some(deadline) = self.timer.now().checked_add(delay) else {
                        return Err(e);
                    };
                    self.timer.sleep_until(deadline).await;
                }
            }
        }
    }
}

/// Whether a refresh failure is the authorization server's verdict that the
/// refresh token is no longer valid, as opposed to a failure that says
/// nothing about it.
fn rejects_refresh_token(error: &Error) -> bool {
    error
        .verdict()
        .is_some_and(|verdict| *verdict.code() == OAuthErrorCode::InvalidGrant)
}

/// Maximum number of refresh attempts (initial + retries) before giving up.
pub(super) const REFRESH_MAX_ATTEMPTS: u32 = 3;

/// Base delay for the first refresh retry; doubled on each subsequent attempt.
const REFRESH_RETRY_BASE_DELAY: Duration = Duration::from_millis(100);

/// Maximum random jitter added on top of the exponential base.
const REFRESH_RETRY_JITTER_MAX: Duration = Duration::from_millis(50);

/// Longest a single refresh retry may wait, server-supplied delays included.
///
/// The retry happens inside a request the browser is waiting on, so a
/// `Retry-After` of a minute must not become a minute of latency.
const REFRESH_RETRY_MAX_DELAY: Duration = Duration::from_secs(1);

/// Randomize the proactive refresh threshold independently on each load.
/// Keep at least three quarters of the configured headroom, without sleeping
/// or postponing an expired token. A session-wide offset would merely move
/// the point at which concurrent requests all decide to refresh.
pub(super) fn refresh_due(
    expiry: Timestamp,
    now: Timestamp,
    margin: Duration,
    rng: &mut impl rand::Rng,
) -> bool {
    let Ok(remaining) = Duration::try_from(expiry.duration_since(now)) else {
        return true;
    };
    let jitter_window = margin / 4;
    if remaining <= margin.saturating_sub(jitter_window) {
        return true;
    }
    if remaining > margin {
        return false;
    }
    remaining <= margin.saturating_sub(rng.random_range(Duration::ZERO..=jitter_window))
}

/// Wait before retry `attempt` (1-indexed): `base * 2^(attempt-1) + jitter`,
/// jitter uniform in `[0, REFRESH_RETRY_JITTER_MAX)`.
fn refresh_retry_delay(attempt: u32) -> Duration {
    let base = REFRESH_RETRY_BASE_DELAY * (1u32 << (attempt - 1).min(16));
    let jitter_max_ms = u64::try_from(REFRESH_RETRY_JITTER_MAX.as_millis()).unwrap_or(u64::MAX);
    let jitter_ms = rand::rng().random_range(0..jitter_max_ms);
    base + Duration::from_millis(jitter_ms)
}

#[cfg(test)]
mod retry_delay_tests {
    use std::collections::HashSet;

    use super::{REFRESH_RETRY_BASE_DELAY, REFRESH_RETRY_JITTER_MAX, refresh_retry_delay};

    fn base(attempt: u32) -> std::time::Duration {
        REFRESH_RETRY_BASE_DELAY * (1u32 << (attempt - 1))
    }

    #[test]
    fn delay_stays_within_jitter_window() {
        for attempt in 1..=3 {
            let lo = base(attempt);
            let hi = lo + REFRESH_RETRY_JITTER_MAX;
            // Sample repeatedly: a single sample could miss a future
            // off-by-one that only fires near the window edges.
            for _ in 0..50 {
                let d = refresh_retry_delay(attempt);
                assert!(
                    d >= lo && d < hi,
                    "attempt {attempt}: delay {d:?} out of [{lo:?}, {hi:?})",
                );
            }
        }
    }

    #[test]
    fn later_attempts_strictly_outpace_earlier_ones() {
        // Attempt n+1's minimum (2×base) must exceed attempt n's maximum
        // (base + jitter_max). Holds as long as jitter_max < base, which the
        // constants enforce: 50ms < 100ms.
        assert!(
            REFRESH_RETRY_JITTER_MAX < REFRESH_RETRY_BASE_DELAY,
            "jitter must stay below base or successive windows overlap",
        );
    }

    #[test]
    fn jitter_actually_varies_across_calls() {
        // With a real PRNG, 50 samples should produce many distinct values.
        // A single value would mean the random source isn't wired up.
        let samples: HashSet<_> = (0..50).map(|_| refresh_retry_delay(1)).collect();
        assert!(
            samples.len() > 5,
            "expected jitter to vary, got {samples:?}"
        );
    }
}

#[cfg(test)]
mod refresh_threshold_tests {
    use rand::{SeedableRng, rngs::StdRng};
    use rstest::rstest;

    use super::{Duration, Timestamp, refresh_due};

    #[rstest]
    #[case::expired(Duration::from_secs(30), -1, true)]
    #[case::at_expiry(Duration::from_secs(30), 0, true)]
    #[case::guaranteed_refresh(Duration::from_secs(30), 22_500_000_000, true)]
    #[case::outside_margin(Duration::from_secs(30), 30_000_000_001, false)]
    #[case::zero_margin_before_expiry(Duration::ZERO, 1, false)]
    #[case::zero_margin_at_expiry(Duration::ZERO, 0, true)]
    #[case::zero_margin_expired(Duration::ZERO, -1, true)]
    #[case::subnanosecond_window(Duration::from_nanos(3), 3, true)]
    #[case::tiny_margin_outside(Duration::from_nanos(3), 4, false)]
    #[case::maximum_margin(Duration::MAX, 1, true)]
    fn threshold_boundaries(
        #[case] margin: Duration,
        #[case] remaining_nanos: i64,
        #[case] expected: bool,
    ) {
        let now = Timestamp::UNIX_EPOCH + Duration::from_secs(1);
        let remaining = Duration::from_nanos(remaining_nanos.unsigned_abs());
        let expiry = if remaining_nanos < 0 {
            now - remaining
        } else {
            now + remaining
        };
        let mut rng = StdRng::seed_from_u64(42);
        for _ in 0..100 {
            assert_eq!(refresh_due(expiry, now, margin, &mut rng), expected);
        }
    }

    #[test]
    fn requests_in_jitter_window_make_different_decisions() {
        let now = Timestamp::UNIX_EPOCH;
        let expiry = now + Duration::from_secs(26);
        let mut rng = StdRng::seed_from_u64(42);
        let due = (0..100)
            .filter(|_| refresh_due(expiry, now, Duration::from_secs(30), &mut rng))
            .count();
        assert!(
            due > 0 && due < 100,
            "requests must not share a fixed threshold"
        );
    }
}

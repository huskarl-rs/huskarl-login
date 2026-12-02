//! Server-side session liveness (idle) tracking.
//!
//! The `last_active` timestamp backing idle-timeout enforcement, tracked only
//! for store-backed sessions and kept separate from session storage. Idle
//! enforcement fails open: a missing entry or read error is treated as active,
//! never expired.

use uuid::Uuid;

use crate::{
    Timestamp,
    config::ConfigError,
    core::platform::{Duration, MaybeSendBoxFuture, MaybeSendSync},
    session::SessionError,
};

/// Default minimum interval between liveness writes: one hour.
const DEFAULT_TOUCH_MIN_INTERVAL: Duration = Duration::from_hours(1);

/// Default [`idle_timeout`](LivenessConfig::idle_timeout): 30 days.
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_hours(30 * 24);

/// A server-side store for session liveness (`last_active`) timestamps, keyed
/// by the store-backed session's `Uuid`.
///
/// Liveness fails open: a read error is treated as active, and touch or clear
/// errors do not fail the request. Failures increment the optional
/// `huskarl.session.liveness_failure` counter. The driver does not log or pass
/// these errors to the engine's diagnostic handler; observe individual errors
/// in your implementation or a wrapper. Classify transient backend failures
/// with [`SessionErrorKind::Unavailable`](crate::SessionErrorKind::Unavailable).
///
/// See [Add idle-timeout tracking](crate::_docs::how_to::liveness) for attachment,
/// backend requirements, and verification.
pub trait LivenessStore: MaybeSendSync {
    /// Returns the last activity instant recorded for `key`, or `None` when no
    /// entry exists. `None` is treated as active, not expired.
    fn last_active(
        &self,
        key: Uuid,
    ) -> MaybeSendBoxFuture<'_, Result<Option<Timestamp>, SessionError>>;

    /// Records activity for `key` at `now`. Apply `deadline` as the entry's
    /// absolute TTL. Concurrent or delayed writes must
    /// never move the stored activity time backwards or shorten retention.
    /// Apply that comparison atomically across replicas. The driver throttles
    /// touches; the backend need not debounce them.
    fn touch(
        &self,
        key: Uuid,
        now: Timestamp,
        deadline: Timestamp,
    ) -> MaybeSendBoxFuture<'_, Result<(), SessionError>>;

    /// Removes the liveness entry for `key` (called when a session is deleted).
    fn clear(&self, key: Uuid) -> MaybeSendBoxFuture<'_, Result<(), SessionError>>;
}

/// Configuration for session liveness tracking, carried alongside the
/// [`LivenessStore`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct LivenessConfig {
    /// Inactivity duration after which the engine expires the session. Defaults to
    /// [`DEFAULT_IDLE_TIMEOUT`]. Both external-store record retention and
    /// liveness-entry retention are bounded by the session's effective absolute
    /// deadline (`min(session.expire_at(), created_at + max_lifetime)`).
    pub idle_timeout: Duration,

    /// Minimum interval between liveness writes for an active session. Must be
    /// less than [`idle_timeout`](Self::idle_timeout): `last_active` advances at
    /// most once per interval, so a longer interval would expire sessions that
    /// were active the whole time. Defaults to one hour, capped at a quarter of
    /// `idle_timeout`.
    pub touch_min_interval: Duration,
}

#[bon::bon]
impl LivenessConfig {
    /// Builds a [`LivenessConfig`], validating the intervals against each other.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::InvalidDuration`] if `idle_timeout` is zero, or if
    /// `touch_min_interval` is not less than `idle_timeout`.
    #[builder]
    pub fn new(
        /// Inactivity duration after which the engine expires the session. Defaults to
        /// [`DEFAULT_IDLE_TIMEOUT`] (30 days).
        idle_timeout: Option<Duration>,
        /// Minimum interval between liveness writes. Must be less than
        /// `idle_timeout`. Defaults to one hour, capped at `idle_timeout / 4`.
        touch_min_interval: Option<Duration>,
    ) -> Result<Self, ConfigError> {
        let idle_timeout = idle_timeout.unwrap_or(DEFAULT_IDLE_TIMEOUT);
        if idle_timeout == Duration::ZERO {
            return Err(ConfigError::InvalidDuration {
                field: "idle_timeout",
                reason: "must be greater than zero",
            });
        }
        let touch_min_interval = match touch_min_interval {
            // The hard bound: `last_active` advances at most once per
            // `touch_min_interval`, so an interval reaching `idle_timeout`
            // expires sessions that received requests the whole time.
            Some(touch) if touch >= idle_timeout => {
                return Err(ConfigError::InvalidDuration {
                    field: "touch_min_interval",
                    reason: "must be less than idle_timeout",
                });
            }
            Some(touch) => touch,
            None => DEFAULT_TOUCH_MIN_INTERVAL.min(idle_timeout / 4),
        };
        Ok(Self {
            idle_timeout,
            touch_min_interval,
        })
    }
}

impl Default for LivenessConfig {
    fn default() -> Self {
        Self {
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
            touch_min_interval: DEFAULT_TOUCH_MIN_INTERVAL,
        }
    }
}

/// Outcome of evaluating a session's liveness on a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LivenessVerdict {
    /// No liveness is tracked for this driver (cookie session, or no
    /// [`LivenessStore`] configured).
    Untracked,
    /// The session is active.
    Active,
    /// The session has been idle longer than
    /// [`idle_timeout`](LivenessConfig::idle_timeout) and should be torn down.
    Expired,
}

impl LivenessConfig {
    /// Decides the [`LivenessVerdict`] for a successfully-read `last_active`
    /// against the current time. `None` and future (clock-skewed) values are
    /// treated as active.
    #[must_use]
    pub fn verdict(&self, last_active: Option<Timestamp>, now: Timestamp) -> LivenessVerdict {
        let Some(last_active) = last_active else {
            return LivenessVerdict::Active;
        };
        let idle = crate::time::elapsed_since(last_active, now);
        if idle > self.idle_timeout {
            LivenessVerdict::Expired
        } else {
            LivenessVerdict::Active
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: Duration = Duration::from_hours(1);
    const DAY: Duration = Duration::from_hours(24);

    fn config(idle_timeout: Duration) -> LivenessConfig {
        LivenessConfig::builder()
            .idle_timeout(idle_timeout)
            .build()
            .unwrap()
    }

    // ── verdict ───────────────────────────────────────────────────────────

    #[test]
    fn missing_entry_is_fail_open_active() {
        let now = Timestamp::UNIX_EPOCH + DAY;
        assert_eq!(config(HOUR).verdict(None, now), LivenessVerdict::Active);
    }

    #[test]
    fn recent_activity_is_active() {
        let now = Timestamp::UNIX_EPOCH + DAY;
        let last_active = now - Duration::from_secs(60);
        assert_eq!(
            config(HOUR).verdict(Some(last_active), now),
            LivenessVerdict::Active
        );
    }

    #[test]
    fn idle_past_timeout_expires() {
        let now = Timestamp::UNIX_EPOCH + DAY;
        let last_active = now - (HOUR + Duration::from_secs(1));
        assert_eq!(
            config(HOUR).verdict(Some(last_active), now),
            LivenessVerdict::Expired
        );
    }

    #[test]
    fn future_last_active_is_active_not_expired() {
        let now = Timestamp::UNIX_EPOCH + DAY;
        let last_active = now + HOUR; // clock skew into the future
        assert_eq!(
            config(HOUR).verdict(Some(last_active), now),
            LivenessVerdict::Active
        );
    }

    #[test]
    fn default_config_bounds_idle_at_thirty_days() {
        let config = LivenessConfig::default();
        assert_eq!(config.idle_timeout, DEFAULT_IDLE_TIMEOUT);
        assert_eq!(config.touch_min_interval, HOUR);

        // The default is a real bound, not a tracking-only mode.
        let now = Timestamp::UNIX_EPOCH + DAY * 40;
        assert_eq!(
            config.verdict(Some(Timestamp::UNIX_EPOCH), now),
            LivenessVerdict::Expired
        );
    }

    // ── builder validation ────────────────────────────────────────────────

    #[test]
    fn builder_without_idle_timeout_defaults_touch_to_one_hour() {
        let config = LivenessConfig::builder().build().unwrap();
        assert_eq!(config.touch_min_interval, HOUR);
    }

    #[test]
    fn builder_derives_touch_as_quarter_of_idle_timeout() {
        // idle 1h → derived touch 15min, well below the timeout, so a
        // continuously-active session always re-touches before it can expire.
        let config = LivenessConfig::builder()
            .idle_timeout(HOUR)
            .build()
            .unwrap();
        assert_eq!(config.touch_min_interval, HOUR / 4);
    }

    #[test]
    fn builder_derived_touch_is_capped_at_one_hour() {
        // idle 24h → idle/4 would be 6h; the derived default never exceeds
        // the 1h ceiling (more frequent writes are fine, less frequent aren't).
        let config = LivenessConfig::builder().idle_timeout(DAY).build().unwrap();
        assert_eq!(config.touch_min_interval, HOUR);
    }

    #[test]
    fn builder_accepts_explicit_touch_below_idle_timeout() {
        let config = LivenessConfig::builder()
            .idle_timeout(HOUR)
            .touch_min_interval(Duration::from_mins(30))
            .build()
            .unwrap();
        assert_eq!(config.touch_min_interval, Duration::from_mins(30));
    }

    #[test]
    fn builder_rejects_touch_at_or_above_idle_timeout() {
        // The footgun this guards: with touch >= idle, `last_active` cannot
        // advance in time, so continuously-active sessions idle out.
        for touch in [HOUR, HOUR + Duration::from_secs(1)] {
            let err = LivenessConfig::builder()
                .idle_timeout(HOUR)
                .touch_min_interval(touch)
                .build()
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    crate::ConfigError::InvalidDuration {
                        field: "touch_min_interval",
                        ..
                    }
                ),
                "expected reject for touch {touch:?}, got {err:?}"
            );
        }
    }

    #[test]
    fn builder_accepts_explicit_touch_below_default_idle_timeout() {
        let config = LivenessConfig::builder()
            .touch_min_interval(DAY)
            .build()
            .unwrap();
        assert_eq!(config.touch_min_interval, DAY);
        assert_eq!(config.idle_timeout, DEFAULT_IDLE_TIMEOUT);
    }

    #[test]
    fn builder_rejects_zero_idle_timeout() {
        let err = LivenessConfig::builder()
            .idle_timeout(Duration::ZERO)
            .build()
            .unwrap_err();
        assert!(matches!(
            err,
            crate::ConfigError::InvalidDuration {
                field: "idle_timeout",
                ..
            }
        ));
    }
}

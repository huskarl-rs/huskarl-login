//! Authentication assurance (`acr`) and freshness (`max_age`) requirements.

use std::time::Duration;

use http::HeaderValue;
use serde::{Deserialize, Serialize};
use snafu::Snafu;

use crate::Timestamp;

/// Authentication assurance and freshness requirements enforced against ID
/// token claims (`acr` and `auth_time`) both at callback and on every request.
///
/// Requirements form a join-semilattice under [`tighten`](Self::tighten) with
/// [`Default::default`] (`acr_values: None`, `max_age: None`) as the identity:
///
/// - `max_age` takes the shorter (stricter) duration.
/// - `acr_values` intersects the allowed sets (`None` means unconstrained;
///   `Some(vec![])` is unsatisfiable and fails closed).
///
/// Attach baseline requirements to
/// [`LoginConfig::auth_requirements`](crate::LoginConfig::auth_requirements),
/// or pass per-route requirements to
/// [`LoginEngine::load_session_with`](crate::engine::LoginEngine::load_session_with)
/// and
/// [`LoginEngine::redirect_to_login_with`](crate::engine::LoginEngine::redirect_to_login_with)
/// to tighten the baseline for step-up authentication.
/// When loading returns a step-up challenge, use
/// [`LoginEngine::respond_to_step_up`](crate::engine::LoginEngine::respond_to_step_up)
/// to preserve its effective requirements in the response.
/// Use [`checked_tighten`](Self::checked_tighten) to reject impossible
/// compositions, or [`validate`](Self::validate) for standalone requirements.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, bon::Builder)]
#[non_exhaustive]
pub struct AuthRequirements {
    /// Acceptable `acr` values, ordered from most to least preferred.
    /// Forwarded as `acr_values` on the authorization request; `None` means no
    /// `acr` restriction, while `Some(vec![])` is unsatisfiable (fails closed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acr_values: Option<Vec<String>>,
    /// Maximum acceptable age of the end-user's authentication (`auth_time`).
    /// Forwarded as `max_age` on the authorization request and enforced on
    /// every session load.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_age: Option<Duration>,
}

/// Authentication requirements that cannot be satisfied by any authentication.
///
/// Validation detects contradictions within the requirements; it does not
/// determine which ACR values an authorization server supports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Snafu)]
#[non_exhaustive]
pub enum AuthRequirementsError {
    /// No ACR value is allowed, including when baseline and route sets are disjoint.
    #[snafu(display("authentication requirements allow no ACR values"))]
    EmptyAcrValues,
}

/// Clock-skew leeway applied consistently to `auth_time` checks on both
/// callback verification and ongoing session loads (matches `huskarl`'s
/// `IdTokenValidator` default of 10 seconds).
const AUTH_TIME_CLOCK_LEEWAY: Duration = Duration::from_secs(10);

impl AuthRequirements {
    /// Checks that these requirements are satisfiable.
    ///
    /// # Errors
    ///
    /// Returns [`AuthRequirementsError::EmptyAcrValues`] for `Some(vec![])`.
    /// Unconstrained ACR values and a zero `max_age` are valid.
    pub fn validate(&self) -> Result<(), AuthRequirementsError> {
        if self.acr_values.as_ref().is_some_and(Vec::is_empty) {
            return Err(AuthRequirementsError::EmptyAcrValues);
        }
        Ok(())
    }

    /// Returns `true` when neither `acr_values` nor `max_age` is set
    /// (the identity element of [`tighten`](Self::tighten)).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.acr_values.is_none() && self.max_age.is_none()
    }

    /// Combines `self` with `other`, returning a requirement satisfied if and
    /// only if both `self` and `other` are satisfied (join-semilattice
    /// operation).
    ///
    /// - `max_age`: takes the shorter duration (`None` is the identity).
    /// - `acr_values`: intersects the allowed sets (`None` is the identity;
    ///   disjoint non-empty sets yield `Some(vec![])`, which fails closed).
    ///   When both are `Some`, preference order follows `other`.
    #[must_use]
    pub fn tighten(&self, other: &Self) -> Self {
        let acr_values = match (&self.acr_values, &other.acr_values) {
            (None, r) | (r, None) => r.clone(),
            (Some(a), Some(b)) => Some(b.iter().filter(|v| a.contains(v)).cloned().collect()),
        };
        let max_age = match (self.max_age, other.max_age) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        Self {
            acr_values,
            max_age,
        }
    }

    /// Combines requirements like [`tighten`](Self::tighten), rejecting an
    /// unsatisfiable result. ACR preference order follows `other`.
    ///
    /// # Errors
    ///
    /// Returns [`AuthRequirementsError::EmptyAcrValues`] when either ACR set
    /// is empty or the two sets have no overlap.
    pub fn checked_tighten(&self, other: &Self) -> Result<Self, AuthRequirementsError> {
        let combined = self.tighten(other);
        combined.validate()?;
        Ok(combined)
    }

    /// Returns whether the given ID token `acr` and `auth_time` satisfy these
    /// requirements at `now`.
    ///
    /// Fails closed: if `acr_values` or `max_age` is configured and the
    /// corresponding claim is absent, returns `false`. Allows up to 10 seconds
    /// of clock skew between the authorization server and this service
    /// consistently across both callback verification and ongoing session loads.
    #[must_use]
    pub fn satisfied_by(
        &self,
        acr: Option<&str>,
        auth_time: Option<Timestamp>,
        now: Timestamp,
    ) -> bool {
        if let Some(allowed) = &self.acr_values {
            let Some(actual) = acr else {
                return false;
            };
            if !allowed.iter().any(|candidate| candidate == actual) {
                return false;
            }
        }
        if let Some(max_age) = self.max_age {
            let Some(at) = auth_time else {
                return false;
            };
            if let Ok(ahead) = Duration::try_from(at.duration_since(now))
                && ahead > AUTH_TIME_CLOCK_LEEWAY
            {
                return false;
            }
            let elapsed = crate::time::elapsed_since(at, now);
            if elapsed > max_age.saturating_add(AUTH_TIME_CLOCK_LEEWAY) {
                return false;
            }
        }
        true
    }

    /// Builds a `WWW-Authenticate` header value for non-navigation `401`
    /// responses (RFC 9470 `insufficient_user_authentication` parameters when
    /// requirements are non-empty, plain `Cookie` otherwise).
    pub(crate) fn www_authenticate_header(&self) -> HeaderValue {
        if self.is_empty() {
            return HeaderValue::from_static("Cookie");
        }
        let mut header = String::from("Cookie error=\"insufficient_user_authentication\"");
        if let Some(acr_values) = &self.acr_values
            && !acr_values.is_empty()
            && acr_values.iter().all(|v| {
                !v.is_empty()
                    && v.bytes()
                        .all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\')
            })
        {
            header.push_str(", acr_values=\"");
            header.push_str(&acr_values.join(" "));
            header.push('"');
        }
        if let Some(max_age) = self.max_age {
            use std::fmt::Write as _;
            let _ = write!(header, ", max_age={}", max_age.as_secs());
        }
        HeaderValue::from_str(&header).unwrap_or_else(|_| {
            HeaderValue::from_static("Cookie error=\"insufficient_user_authentication\"")
        })
    }
}

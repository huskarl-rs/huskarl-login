//! Application sessions and their framework-managed identity, timing, and
//! optional upstream token state.
//!
//! Every application session embeds a [`SessionState`] and exposes it through
//! [`Session`]. Server-side liveness is stored separately; see
//! [`crate::liveness`].

use http::{HeaderValue, header::InvalidHeaderValue};
use serde::{Deserialize, Serialize};

use crate::{
    AuthRequirements, ClaimSnapshot, SessionError, Timestamp,
    client::{
        grant::core::TokenResponse,
        token::{IdToken, RefreshToken},
    },
    core::{platform::Duration, secrets::SecretString},
    time::{option_unix_secs, unix_secs},
};

/// Sentinel `expire_at` decoded from legacy sessions stored with
/// `expire_at: null` or omitted `expire_at` (from the removed
/// `DelegatedToAuthorizationServer` mode). Because the engine and stores always
/// clamp via `session.expire_at().min(created_at + max_lifetime)`, this lets
/// legacy sessions remain valid under the configured `max_lifetime` cap.
/// Re-saved legacy sessions retain this sentinel rather than a login-frozen
/// deadline, so they follow live `max_lifetime` changes until the next login.
fn legacy_unbounded_expire_at() -> Timestamp {
    Timestamp::UNIX_EPOCH + Duration::from_hours(100 * 365 * 24)
}

/// Temporary one-release serde compatibility shim for [`SessionState::expire_at`]:
/// serializes as normal `unix_secs`, while deserializing `null` or omitted
/// values as [`legacy_unbounded_expire_at`]. Remove in the next release and
/// switch back to `#[serde(with = "unix_secs")]`.
mod compat_expire_at {
    use serde::{Deserializer, Serializer};

    use super::{Timestamp, legacy_unbounded_expire_at, option_unix_secs, unix_secs};

    pub(super) fn serialize<S: Serializer>(
        value: &Timestamp,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        unix_secs::serialize(value, serializer)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Timestamp, D::Error> {
        Ok(option_unix_secs::deserialize(deserializer)?.unwrap_or_else(legacy_unbounded_expire_at))
    }
}

/// Upstream OAuth 2.0 token state retained in [`SessionState`].
///
/// New sessions retain this state when
/// [`LoginConfig::upstream_tokens`](crate::LoginConfig::upstream_tokens) is
/// enabled. Existing sessions can still contain it after management is disabled;
/// its presence does not guarantee refresh management or token validity.
#[non_exhaustive]
#[derive(Debug, Clone, Serialize, Deserialize, bon::Builder)]
pub struct UpstreamTokens {
    /// The upstream access token secret.
    pub access_token: SecretString,
    /// The token scheme returned by the authorization server (e.g. `"Bearer"` or `"DPoP"`).
    #[builder(into, default = "Bearer".to_owned())]
    pub token_type: String,
    /// `DPoP` JWK thumbprint when the access token is sender-constrained.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[builder(into)]
    pub dpop_jkt: Option<String>,
    /// Absolute expiry of the access token (from `expires_in`, else the default lifetime).
    #[serde(with = "unix_secs")]
    pub token_expiry: Timestamp,
    /// Refresh token issued alongside the access token, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<RefreshToken>,
    /// Store-backed refresh generation. Only a successful conditional refresh
    /// commit advances this value; application updates must preserve it.
    /// This is not the backend's CAS version and does not order cookie delivery
    /// in the browser.
    #[serde(default)]
    #[builder(default)]
    pub refresh_revision: u64,
}

impl UpstreamTokens {
    /// Constructs upstream token state from a token response.
    #[must_use]
    pub fn from_token_response(token_response: &TokenResponse, default_lifetime: Duration) -> Self {
        let access = token_response.access_token();
        let token_expiry = token_response
            .received_at()
            .checked_add(access.effective_lifetime(default_lifetime))
            .unwrap_or(Timestamp::MAX);
        Self {
            access_token: access.token().clone(),
            token_type: access.token_type().to_owned(),
            dpop_jkt: access.dpop_jkt().map(str::to_owned),
            token_expiry,
            refresh_token: token_response.refresh_token().cloned(),
            refresh_revision: 0,
        }
    }

    /// Produces updated upstream token state from a refresh response, keeping
    /// the existing refresh token unless the response rotates it.
    #[must_use]
    pub fn refreshed(&self, token_response: &TokenResponse, default_lifetime: Duration) -> Self {
        let access = token_response.access_token();
        Self {
            access_token: access.token().clone(),
            token_type: access.token_type().to_owned(),
            dpop_jkt: access.dpop_jkt().map(str::to_owned),
            token_expiry: token_response
                .received_at()
                .checked_add(access.effective_lifetime(default_lifetime))
                .unwrap_or(Timestamp::MAX),
            refresh_token: token_response
                .refresh_token()
                .cloned()
                .or_else(|| self.refresh_token.clone()),
            refresh_revision: self.refresh_revision,
        }
    }

    /// Formats the access token as an `Authorization` header value
    /// (`"{token_type} {token}"`).
    ///
    /// # Errors
    ///
    /// Returns [`InvalidHeaderValue`] if the token type is `"N_A"` (RFC 8693
    /// §2.2.1) or if the formatted value contains invalid header bytes.
    pub fn expose_header_value(&self) -> Result<HeaderValue, InvalidHeaderValue> {
        // Deterministically produce an `InvalidHeaderValue` (the type has no
        // public constructor) so an RFC 8693 §2.2.1 `N_A` token is never
        // presented as an `Authorization` credential — mirrors
        // `huskarl::token::AccessToken::expose_header_value`.
        if self.token_type == "N_A" {
            return HeaderValue::from_str("\n");
        }
        HeaderValue::from_str(&format!(
            "{} {}",
            self.token_type,
            self.access_token.expose_secret()
        ))
    }

    /// Compare the refresh fields a whole-session save is not allowed to
    /// change. Expiry uses the same whole-second precision as `unix_secs`;
    /// a freshly committed session may retain finer precision than storage.
    pub(crate) fn matches_persisted_refresh(&self, stored: &Self) -> bool {
        let seconds = |time: Timestamp| (time >= Timestamp::UNIX_EPOCH).then(|| time.as_second());
        let expiry = seconds(self.token_expiry);
        self.refresh_revision == stored.refresh_revision
            && self.refresh_token == stored.refresh_token
            && expiry.is_some()
            && expiry == seconds(stored.token_expiry)
    }
}

/// Framework-managed identity, timing, and optional token fields embedded in
/// every session.
///
/// Applications normally receive this value as the seed passed to a
/// [`SessionEnricher`](crate::SessionEnricher) and preserve it inside their
/// session type. Use [`SessionState::builder`] for tests and custom flows.
///
/// When creating a session, the raw ID token is stored only when
/// [`LogoutConfig::retain_id_token`](crate::LogoutConfig::retain_id_token) is
/// enabled; upstream access and refresh tokens are stored only when
/// [`LoginConfig::upstream_tokens`](crate::LoginConfig::upstream_tokens) is
/// enabled. Disabling upstream token management does not remove tokens from
/// existing sessions.
#[non_exhaustive]
#[derive(Clone, Serialize, Deserialize, bon::Builder)]
pub struct SessionState {
    /// Subject identifier from the ID token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[builder(into)]
    pub sub: Option<String>,
    /// Session ID from the ID token, for logout revocation lookup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[builder(into)]
    pub sid: Option<String>,
    /// Authentication time (`auth_time`) from the ID token, if present.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "option_unix_secs"
    )]
    pub auth_time: Option<Timestamp>,
    /// Authentication Context Class Reference (`acr`) from the ID token, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[builder(into)]
    pub acr: Option<String>,
    /// Selected validated ID-token claims used for authorization. Empty for
    /// legacy sessions and when [`LoginConfig::retain_claims`](crate::LoginConfig::retain_claims)
    /// is unconfigured. Access-token refresh preserves this login-time snapshot.
    #[serde(default, skip_serializing_if = "ClaimSnapshot::is_empty")]
    #[builder(default)]
    pub claim_snapshot: ClaimSnapshot,
    /// Raw ID token retained for `id_token_hint` on RP-Initiated Logout when
    /// [`LogoutConfig::retain_id_token`](crate::LogoutConfig::retain_id_token)
    /// is enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id_token: Option<IdToken>,
    /// Stored upstream OAuth 2.0 tokens, if retained at login. Existing sessions
    /// keep this state after [`LoginConfig::upstream_tokens`](crate::LoginConfig::upstream_tokens)
    /// is disabled; its presence does not guarantee refresh management or validity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_tokens: Option<UpstreamTokens>,
    /// When the session was created (initial login).
    #[serde(with = "unix_secs")]
    pub created_at: Timestamp,
    /// Absolute session deadline, **fixed at login**: `created_at` plus the
    /// [`LoginConfig::max_lifetime`](crate::LoginConfig::max_lifetime) cap in
    /// force when the session was created.
    #[serde(default = "legacy_unbounded_expire_at", with = "compat_expire_at")]
    pub expire_at: Timestamp,
    /// Store-backed tombstone written by a conditional teardown before the
    /// record is deleted. A tombstoned record is treated as missing, so a
    /// failed delete cannot leave it usable and a racing write cannot revive it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[builder(skip)]
    pub(crate) terminated: bool,
}

impl SessionState {
    /// Compare the refresh fields a whole-session save is not allowed to change.
    pub(crate) fn matches_persisted_refresh(&self, stored: &Self) -> bool {
        match (&self.upstream_tokens, &stored.upstream_tokens) {
            (None, None) => true,
            (Some(a), Some(b)) => a.matches_persisted_refresh(b),
            _ => false,
        }
    }

    /// Store-backed refresh generation, or `0` when no upstream tokens are stored.
    pub(crate) fn refresh_revision(&self) -> u64 {
        self.upstream_tokens
            .as_ref()
            .map_or(0, |tokens| tokens.refresh_revision)
    }

    /// Creates a `SessionState` from a completed login.
    pub(crate) fn from_completed(
        completed: &crate::CompletedLogin,
        max_lifetime: Duration,
        upstream_default_lifetime: Option<Duration>,
        retain_id_token: bool,
        retained_claims: &[String],
        now: Timestamp,
    ) -> Result<Self, SessionError> {
        let token_response = completed.token_response();
        let claims = completed.id_token_claims();

        let sub = completed.subject().map(str::to_string);
        let sid = claims.and_then(|c| c.sid.clone());
        let auth_time = claims.and_then(|c| c.auth_time).map(|secs| {
            Timestamp::UNIX_EPOCH
                .checked_add(Duration::from_secs(secs))
                .unwrap_or(Timestamp::MAX)
        });
        let acr = claims.and_then(|c| c.acr.clone());
        let id_token = retain_id_token
            .then(|| token_response.id_token().cloned())
            .flatten();
        let upstream_tokens = upstream_default_lifetime.map(|default_lifetime| {
            UpstreamTokens::from_token_response(token_response, default_lifetime)
        });

        Ok(Self {
            sub,
            sid,
            auth_time,
            acr,
            claim_snapshot: ClaimSnapshot::capture(completed, retained_claims)?,
            id_token,
            upstream_tokens,
            created_at: now,
            expire_at: now.checked_add(max_lifetime).unwrap_or(Timestamp::MAX),
            terminated: false,
        })
    }

    /// Applies a token-refresh response to this session's upstream token state.
    pub(crate) fn apply_refresh(
        &mut self,
        token_response: &TokenResponse,
        default_lifetime: Duration,
    ) {
        self.upstream_tokens = Some(match &self.upstream_tokens {
            Some(existing) => existing.refreshed(token_response, default_lifetime),
            None => UpstreamTokens::from_token_response(token_response, default_lifetime),
        });
    }
}

/// Gives the engine access to an application's session state.
///
/// Implement this trait for a custom application session. Embed the
/// [`SessionState`] supplied by the session enricher, then implement only
/// [`state`](Self::state) and [`set_state`](Self::set_state). The default
/// methods expose its identity, authentication-assurance, lifecycle, and
/// optional upstream-token fields.
///
/// # Example
///
/// ```
/// use huskarl_login::{Session, SessionState};
///
/// #[derive(Clone, serde::Serialize, serde::Deserialize)]
/// struct AppSession {
///     state: SessionState,
///     display_name: Option<String>,
/// }
///
/// impl Session for AppSession {
///     fn state(&self) -> &SessionState {
///         &self.state
///     }
///     fn set_state(&mut self, state: SessionState) {
///         self.state = state;
///     }
/// }
/// ```
///
/// Populate this type with a store builder's `build_with_claims` or
/// `build_with_enricher` method. See [Build an application
/// session](crate::_docs::how_to::enrichment) for construction examples.
pub trait Session {
    /// Returns a shared reference to the embedded [`SessionState`].
    fn state(&self) -> &SessionState;

    /// Replaces the embedded [`SessionState`] with a new value.
    fn set_state(&mut self, state: SessionState);

    /// Subject identifier from the ID token, if present.
    fn sub(&self) -> Option<&str> {
        self.state().sub.as_deref()
    }

    /// Session ID from the ID token, if present.
    fn sid(&self) -> Option<&str> {
        self.state().sid.as_deref()
    }

    /// Authentication time (`auth_time`) from the ID token, if present.
    fn auth_time(&self) -> Option<Timestamp> {
        self.state().auth_time
    }

    /// Authentication Context Class Reference (`acr`) from the ID token, if present.
    fn acr(&self) -> Option<&str> {
        self.state().acr.as_deref()
    }

    /// The selected validated claim values captured at login. Missing claims
    /// fail membership checks; refreshing access tokens does not reload them.
    fn claim_snapshot(&self) -> &ClaimSnapshot {
        &self.state().claim_snapshot
    }

    /// The ID token, if retained for `id_token_hint` on logout.
    ///
    /// Defaults to [`SessionState::id_token`], which is populated automatically
    /// when [`LogoutConfig::retain_id_token`](crate::LogoutConfig::retain_id_token)
    /// is enabled.
    fn id_token(&self) -> Option<&IdToken> {
        self.state().id_token.as_ref()
    }

    /// Returns stored upstream OAuth 2.0 token state, if present, regardless of
    /// the current [`LoginConfig::upstream_tokens`](crate::LoginConfig::upstream_tokens)
    /// configuration.
    ///
    /// Token presence does not guarantee refresh management or token validity.
    /// With management disabled, existing tokens remain accessible even after
    /// expiry; the engine neither refreshes them nor checks their expiry.
    fn upstream_tokens(&self) -> Option<&UpstreamTokens> {
        self.state().upstream_tokens.as_ref()
    }

    /// Returns the stored upstream access token secret, if present, regardless
    /// of the current [`LoginConfig::upstream_tokens`](crate::LoginConfig::upstream_tokens)
    /// configuration.
    ///
    /// Token presence does not guarantee refresh management or token validity.
    /// This accessor can return an expired token; see [`Self::upstream_tokens`].
    fn access_token(&self) -> Option<&SecretString> {
        self.upstream_tokens().map(|tokens| &tokens.access_token)
    }

    /// When the session was created (initial login).
    fn created_at(&self) -> Timestamp {
        self.state().created_at
    }

    /// Absolute session deadline fixed at login — see [`SessionState::expire_at`].
    fn expire_at(&self) -> Timestamp {
        self.state().expire_at
    }

    /// Returns whether this session satisfies `requirements` at `now`.
    ///
    /// Fails closed: if `requirements` specifies `acr_values` or `max_age` and
    /// the corresponding claim is absent from the session, returns `false`.
    fn satisfies(&self, requirements: &AuthRequirements, now: Timestamp) -> bool {
        requirements.satisfied_by(self.acr(), self.auth_time(), now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: Duration = Duration::from_hours(1);
    const DAY: Duration = Duration::from_hours(24);

    /// `offset` past the epoch.
    fn at(offset: Duration) -> Timestamp {
        Timestamp::UNIX_EPOCH + offset
    }

    #[test]
    fn oversized_session_lifetime_saturates_to_a_serializable_deadline() {
        let base = at(DAY);
        let completed = crate::CompletedLogin::builder()
            .token_response(crate::test_support::rotating_token_response("rt", base))
            .build();
        let state = SessionState::from_completed(&completed, Duration::MAX, None, false, &[], base)
            .unwrap();
        assert_eq!(state.expire_at, Timestamp::MAX);
        assert!(crate::cookie::encode_payload(&state).is_ok());
    }

    #[test]
    fn oversized_token_expires_in_is_bounded_without_panicking() {
        let received_at = at(DAY);
        let token_response = crate::client::grant::core::RawTokenResponse::builder()
            .access_token(SecretString::new("access-token"))
            .token_type("Bearer")
            .expires_in(u64::MAX)
            .build()
            .into_token_response_with_receipt(None, crate::test_support::token_receipt(received_at))
            .unwrap();
        let completed = crate::CompletedLogin::builder()
            .token_response(token_response)
            .build();

        let state =
            SessionState::from_completed(&completed, DAY, Some(HOUR), false, &[], at(DAY)).unwrap();

        assert_eq!(state.upstream_tokens.unwrap().token_expiry, Timestamp::MAX);
    }

    #[test]
    fn login_only_omits_upstream_tokens_and_id_token_by_default() {
        let token_response = crate::client::grant::core::RawTokenResponse::builder()
            .access_token(SecretString::new("access-token"))
            .refresh_token(SecretString::new("refresh-token"))
            .id_token("raw.id.token")
            .token_type("Bearer")
            .build()
            .into_token_response_with_receipt(None, crate::test_support::token_receipt(at(DAY)))
            .unwrap();
        let completed = crate::CompletedLogin::builder()
            .token_response(token_response)
            .build();

        let state =
            SessionState::from_completed(&completed, DAY, None, false, &[], at(DAY)).unwrap();
        assert!(state.upstream_tokens.is_none());
        assert!(state.id_token.is_none());

        let state_with_id =
            SessionState::from_completed(&completed, DAY, None, true, &[], at(DAY)).unwrap();
        assert_eq!(
            state_with_id.id_token.as_ref().map(IdToken::token),
            Some("raw.id.token")
        );
    }

    #[test]
    fn legacy_null_or_missing_expire_at_deserializes_for_compat() {
        let legacy_null = serde_json::json!({
            "token_expiry": 3600,
            "created_at": 1000,
            "expire_at": null,
            "sub": "user-1"
        });
        let from_null: SessionState = serde_json::from_value(legacy_null).unwrap();
        assert_eq!(from_null.created_at, at(Duration::from_secs(1000)));
        assert_eq!(from_null.expire_at, legacy_unbounded_expire_at());
        assert_eq!(from_null.sub.as_deref(), Some("user-1"));

        let legacy_omitted = serde_json::json!({
            "created_at": 1000
        });
        let from_omitted: SessionState = serde_json::from_value(legacy_omitted).unwrap();
        assert_eq!(from_omitted.expire_at, legacy_unbounded_expire_at());

        // Round-trips through CBOR (cookie encoding) with an explicit timestamp.
        let explicit = SessionState::builder()
            .created_at(at(DAY))
            .expire_at(at(DAY + HOUR))
            .build();
        let encoded = crate::cookie::encode_payload(&explicit).unwrap();
        let decoded: SessionState = crate::cookie::decode_payload(&encoded).unwrap();
        assert_eq!(decoded.expire_at, at(DAY + HOUR));
    }
}

# Session lifetime policy

Every deployment sets a required absolute session cap via
[`LoginConfig::max_lifetime`](crate::LoginConfig::max_lifetime). There is
deliberately no default: absolute session lifetime is a security policy
decision, not a tuning knob.

## Absolute lifetime (`max_lifetime`)

[`LoginConfig::max_lifetime`](crate::LoginConfig::max_lifetime) tears the
session down a fixed duration after login, regardless of activity or
authorization server policy. The deadline is frozen into each session at login
([`SessionState::expire_at`](crate::SessionState::expire_at)); cookie
`Max-Age`, external-store record TTLs, and liveness-entry TTLs all derive from
that one stored value, so the configured lifetime lives in exactly one place.
Without a [`LivenessStore`](crate::LivenessStore), abandoned external-store
records persist until `expire_at`.

Freezing makes changing the cap one-directional for existing sessions. The
engine enforces the tighter of the frozen and configured deadlines, so lowering
the cap — the security direction — applies to them immediately. Raising it
cannot extend sessions already issued: their cookies and store records were
stamped with the old deadline and would be discarded under it regardless of
what the engine now accepts. Current users therefore log out once at the old
cap and get the new one on their next login.

## Re-authentication freshness and assurance (`AuthRequirements`)

Absolute lifetime bounds how long a *local session* lasts from callback, not
how recently or how strongly the user authenticated at the identity provider.
Use [`AuthRequirements`](crate::AuthRequirements) (`acr_values` and `max_age`)
on [`LoginConfig::auth_requirements`](crate::LoginConfig::auth_requirements) or
per-route via
[`LoginEngine::load_session_with`](crate::engine::LoginEngine::load_session_with)
to enforce ID-token `acr` and `auth_time` on every request and on callback.
When requirements are not met, the engine returns
[`LoadedSession::StepUpRequired`](crate::engine::LoadedSession::StepUpRequired)
without clearing the existing session. Its
[`StepUpChallenge`](crate::engine::StepUpChallenge) captures the effective
baseline and route requirements. Pass the challenge to
[`LoginEngine::respond_to_step_up`](crate::engine::LoginEngine::respond_to_step_up)
to preserve those requirements in the provider request and callback validation.

Baseline and route ACR sets are intersected. An empty set cannot be satisfied:
configuration rejects an empty baseline, and login start rejects an empty
effective set before contacting the provider. Adapters should validate routes
at construction with
[`LoginEngine::effective_auth_requirements`](crate::engine::LoginEngine::effective_auth_requirements).

## Login-only vs. upstream access tokens

By default the engine runs in **login-only mode**: no access or refresh tokens
are stored in [`SessionState`](crate::SessionState) and no token refreshes are
performed. Enable
[`LoginConfig::upstream_tokens`](crate::LoginConfig::upstream_tokens) only when
the service needs a live access token to call upstream APIs.

Idle timeout is separate, configured on the liveness store — see
[liveness](crate::_docs::explanation::liveness).

## Time providers and stored timestamps

The engine and session driver share the authorization-code grant's
[`Clock`](crate::core::time::Clock). Configure `.clock(...)` on the grant to
control session creation, authentication freshness, expiry, and remaining cookie
lifetimes consistently. Refresh retry waits use the grant's monotonic
[`Timer`](crate::core::time::Timer). The defaults are
[`PlatformClock`](crate::core::time::PlatformClock) and
[`PlatformTimer`](crate::core::time::PlatformTimer);
[`ManualTime`](crate::core::time::ManualTime) implements both for tests without
real-time sleeps.

Public wall-clock values use [`Timestamp`](crate::Timestamp), while lifetime
settings use `std::time::Duration`. Cookies and records retain numeric Unix
seconds, so migrating Rust types does not change their timestamp encoding.

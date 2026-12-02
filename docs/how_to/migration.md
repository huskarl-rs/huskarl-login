# Adapt an existing integration

Use the sections that apply when updating an older engine integration or session
backend to the API documented here. For Axum and Pingora, also follow the
adapter's migration instructions. These notes describe API and behavior changes;
use the dependency versions selected by your adapter's release.

## Login-only sessions, upstream tokens, and authentication requirements

- **Use Jiff timestamps and shared time providers:** Public wall-clock values,
  including session timestamps, authentication times, external-store deadlines,
  and liveness timestamps, now use [`Timestamp`](crate::Timestamp) instead of
  `SystemTime`. Positive lifetime settings remain `std::time::Duration`.
  The engine inherits the authorization-code grant's `Clock` and `Timer` and
  shares its clock with the session driver. Configure the grant with
  `.clock(...)` and `.timer(...)`; the default providers use platform time.
  `core::time::ManualTime` supplies both interfaces for deterministic tests.
  Session cookies and records still encode timestamps as non-negative numeric
  Unix seconds, preserving existing whole-second precision and fractional-input
  truncation. Values outside Jiff's timestamp range are rejected.
- **Replace `SessionLifetime` with `LoginConfig::max_lifetime`:** Replace
  `.session_lifetime(SessionLifetime::Bounded(d))` with `.max_lifetime(d)`.
  `SessionLifetime::DelegatedToAuthorizationServer` is removed, and
  [`SessionState::expire_at`](crate::SessionState::expire_at) is now a
  non-optional `Timestamp`. For one release, a serde compatibility shim lets
  new servers deserialize legacy `expire_at: null` or omitted `expire_at`
  records so those sessions remain valid under `max_lifetime`. Compatibility is
  one-way: 0.5.1 servers require a top-level `token_expiry` field and cannot
  load sessions written by new servers, so requests bouncing between versions
  during a mixed-version rollout log users out. Cut over all instances at once
  or accept re-login during the rollout. The next release removes this shim.
- **Opt in to `UpstreamTokensConfig` for upstream APIs:** By default, the
  engine runs in login-only mode: it does not store access or refresh tokens
  and does not refresh tokens during `load_session`. If your service calls
  upstream APIs with an access token, add
  `.upstream_tokens(UpstreamTokensConfig::builder()...build()?)`. This config
  now holds `refresh_margin` and `default_token_lifetime`, which no longer
  appear at the top level of `LoginConfig`.
- **Use `SessionState` directly for tokens and logout hints:** The `Session`
  trait no longer defines `apply_refresh`, `token_expiry`, or `refresh_token`.
  Upstream token state (including `access_token`) now lives in
  [`SessionState::upstream_tokens`](crate::SessionState::upstream_tokens),
  accessible through `Session::upstream_tokens()` and `Session::access_token()`.
  To retain the raw ID token for `id_token_hint` during logout without a custom
  session type, set `.retain_id_token(true)` on
  [`LogoutConfig`](crate::LogoutConfig).
- **Handle `LoadedSession::StepUpRequired` in adapters:** When a session does
  not satisfy [`AuthRequirements`](crate::AuthRequirements),
  `load_session` and `load_session_with` return
  [`LoadedSession::StepUpRequired`](crate::engine::LoadedSession::StepUpRequired).
  Match `StepUpRequired { challenge }` instead of `StepUpRequired { session }`.
  Keep the existing session cookie intact and call
  [`LoginEngine::respond_to_step_up`](crate::engine::LoginEngine::respond_to_step_up)
  with `&challenge`. It carries the effective baseline and route requirements,
  so the adapter no longer needs to pass route requirements again. The previous
  session is available through `challenge.session()` or `challenge.into_session()`.
- **Validate route requirements at construction:** Use
  [`LoginEngine::effective_auth_requirements`](crate::engine::LoginEngine::effective_auth_requirements)
  to detect disjoint baseline and route ACR sets. An empty baseline now fails
  configuration with [`ConfigError::InvalidAuthRequirements`](crate::ConfigError::InvalidAuthRequirements).
  An empty effective ACR set at login start returns `500` before provider I/O
  or login-state cookie creation, including for API requests.
- **Update driver and `PendingPersist` calls:**
  [`SessionDriver::create`](crate::SessionDriver::create) no longer takes
  `default_lifetime` because `SessionPolicy` supplies it.
  [`PendingPersist::builder`](crate::engine::PendingPersist::builder) accepts
  an optional `default_token_lifetime` (defaulting to
  `UpstreamTokensConfig::default().default_token_lifetime`).
- **Attach a `LivenessStore` for idle expiry:** The driver retains
  external-store records until `max_lifetime` rather than a coarse
  activity-horizon TTL. Without a [`LivenessStore`](crate::LivenessStore),
  abandoned records remain in storage until `max_lifetime`.
- **Require a deadline for liveness writes:** Change the `deadline` argument of
  [`LivenessStore::touch`](crate::LivenessStore::touch) from `Option<SystemTime>`
  to `Timestamp`. Every activity entry must use the supplied absolute
  session deadline as its TTL; the driver no longer supports unbounded entries.
- **Plan for existing stored sessions:** In login-only mode, legacy sessions
  without `upstream_tokens` deserialize cleanly (serde ignores unknown legacy
  fields such as top-level `token_expiry` and `refresh_token`). When you enable
  `upstream_tokens`, the engine tears down legacy sessions without
  `upstream_tokens` using
  [`TeardownReason::MissingUpstreamTokens`](crate::TeardownReason::MissingUpstreamTokens)
  so the user re-authenticates once.
- **Retain claims for route authorization:** Selected validated ID-token claims
  can now be saved with [`LoginConfig::retain_claims`](crate::LoginConfig::retain_claims)
  and checked with [`ClaimRequirements`](crate::ClaimRequirements). This is
  opt-in. Existing sessions without `claim_snapshot` still load, and missing
  claims fail their membership predicates. Roll out retention before rules that
  require a new claim, allowing sessions to acquire it through new logins.
  Current policy is evaluated on every request; decisions are never saved in
  the session. See [claim authorization](crate::_docs::how_to::authorization)
  for adapter hooks.

## Classified session errors

Older external-store implementations declared their own `type Error`. Remove
that associated type, return `SessionError` from each backend method, and map
errors at the I/O or decoding boundary:

- Use `SessionError::new(SessionErrorKind::Unavailable, error)` for transient
  connection or service failures.
- Use `SessionError::new(SessionErrorKind::Store, error)` for corrupt data,
  schema mismatches, or permanent failures.
- Keep missing records and version conflicts as `LoadOutcome` and `SaveOutcome`.

`SessionDriver` is sealed; choose a built-in driver and implement
`ExternalSessionStore` for a custom backend. Adapter tests should use a built-in
driver with a test backend, such as `testing::InMemoryExternalSessionStore`
under the `test-support` feature. Driver loads return `SessionError`.

Adapters can replace handwritten failure responses with
[`LoginEngine::session_error_response`](crate::engine::LoginEngine::session_error_response)
for returned session errors and
[`LoginEngine::refresh_unavailable_response`](crate::engine::LoginEngine::refresh_unavailable_response)
for `LoadedSession::RefreshUnavailable`. Both use the configured error page and
`Cache-Control: no-store`. The refresh helper adds local `Retry-After: 5`
guidance. The session-error helper shares the default persist policy's status
classification, including `503` for `Unavailable`, `409` for `Conflict`, and
`401` with a cookie challenge for `Gone`. Keep observing returned errors and
using `PersistFailurePolicy` for failures after the application handler runs.

## Refresh revisions and whole-session saves

When [`LoginConfig::upstream_tokens`](crate::LoginConfig::upstream_tokens) is
enabled, [`UpstreamTokens::refresh_revision`](crate::UpstreamTokens::refresh_revision)
fences concurrent refresh commits. Application updates must preserve the
framework-managed [`SessionState`](crate::SessionState); direct backend writes
bypass the driver's checks.

Direct callers of `SessionDriver::apply_refresh_and_save` and adapter tests using
`PendingPersist::builder` must supply `expected_refresh_revision` from before
the token exchange. Keep that same value on a deferred retry, even when the
in-memory session has changed. A lost write acknowledgement may mean the first
commit succeeded; the retry then adopts stored state rather than applying the
refresh response again.

Whole-session saves compare revision, refresh token, and expiry with stored
state before committing through CAS. Expiry comparison uses serialized
whole-second precision and preserves the stored value. Use `PendingPersist::commit`
for pending refreshes and `StoreBackedSessionStore::update` for application field
changes. A whole-session save can now reject a stale or pending token state with
`SessionErrorKind::Conflict`.

When rolling out these guards for the first time, account for older writers:
binaries without the guards and direct backend writes can still overwrite
protected state. The guarantee holds once all writers follow the contract.
Verify concurrent refresh, application updates, and logout with the
[backend checks](crate::_docs::how_to::external_store#verify-the-backend) and
[rotation checks](crate::_docs::how_to::rotation).

## Optional telemetry and diagnostics

When moving from the always-on telemetry used in 0.4.0 to the opt-in API documented
here, enable `metrics` to retain counters and keep an application recorder
installed. Unnamed series carry `name=""`; update dashboards and label selectors.
Consult the [`metrics`](crate::metrics) catalog for current names and populations.

Replace reliance on library log messages with an engine `.diagnostics(...)`
handler for consumed engine errors. Observe returned errors at adapter call
sites, and instrument the supplied stores for individual best-effort liveness
and superseded-record cleanup failures. Drop guards expose counts, not individual
log events. Decrypt counters have no key-ID label.

Adapter maintainers can forward an optional login dependency's feature with
`huskarl-login?/metrics`; keep adapter diagnostics separate from engine diagnostics
and avoid emitting the engine's counters twice. See
[Observe login failures](crate::_docs::how_to::observability) for wiring and checks.

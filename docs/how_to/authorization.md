# Authorize routes using ID-token claims

Use [`ClaimRequirements`](crate::ClaimRequirements) to express shared baseline
and per-route authorization policy. It works with the default cookie and
store-backed session types, and with custom sessions that preserve their
framework-managed `SessionState`. Framework adapters own path matching and
invoke the policy after authenticating the request.

## Save claims independently of rules

Configure the exact JSON Pointers to save when constructing the engine's
[`LoginConfig`](crate::LoginConfig):

```rust
use std::time::Duration;
use huskarl_login::LoginConfig;

let config = LoginConfig::builder()
    .callback_path("/callback")
    .scope(vec!["openid".to_owned(), "email".to_owned()])
    .max_lifetime(Duration::from_hours(8))
    .retain_claims(vec![
        "/groups".to_owned(),
        "/email_verified".to_owned(),
        "/realm_access/roles".to_owned(),
    ])
    .build()?;
# Ok::<(), huskarl_login::ConfigError>(())
```

The framework selects values from validated ID-token claims at login. A nested
selector such as `/realm_access/roles` saves that value alone. JSON Pointer
escapes apply (`~1` for `/`, `~0` for `~`); paths are case-sensitive. The engine's
callback also preserves available registered claims such as `/iss`, `/sub`, and
`/aud` for selection. It uses validated metadata; it never reparses an unverified
raw token for authorization. Claims not present in the validated result remain
absent. Provider scopes and claim configuration determine what is available.

No additional claims are saved by default. Saving selected claim data does not
require retaining the raw ID token. Values consume cookie space with the cookie
driver, so select only data needed by authorization. Snapshots can contain
personal data; avoid logging their values. Snapshot `Debug` shows only a count.

The snapshot contains claim values, **not an authorization decision**. Evaluate
the current rule on every request. Changing rule structure or allowed values
therefore takes effect for sessions already saved. Access-token refresh retains
the original claim snapshot; it does not fetch new identity data or permissions.

When introducing rules for a new claim, roll out retention first. Allow existing
sessions to cycle through new logins before enabling the rule. Simply waiting
does not add claims to an existing session: plan around its remaining lifetime
or arrange reauthentication. Missing required claims fail their predicates,
including for legacy sessions. They do not cause global session teardown.
Provider-side membership changes likewise require new authentication, or an
application-owned live authorization lookup when immediate updates are needed.

## Compose typed membership checks

```rust
use huskarl_login::ClaimRequirements as Claims;

let baseline = Claims::any([
    Claims::member("/groups", "staff"),
    Claims::member("/groups", "admin"),
]);
let route = Claims::any([
    Claims::member("/groups", "billing"),
    Claims::member("/groups", "admin"),
]);
let effective = baseline.tighten(&route)
    .tighten(&Claims::member("/email_verified", true));
effective.validate()?;
# Ok::<(), huskarl_login::ClaimRequirementsError>(())
```

Both clauses must hold, so someone in `staff` and `billing` is allowed without
belonging to `admin`. Composition conjoins expressions without distributing AND
over OR or intersecting array-member alternatives. Reordering or repeating a
condition has the same meaning. `all([])` allows everyone and is the identity
for tightening; `any([])` denies everyone and is valid configuration.

Predicates accept strings, booleans, and numbers. A scalar claim acts as a
singleton set; an array must contain scalar values of the predicate's type.
There is no coercion: `true` differs from `"true"`, and numeric `2` differs
from `"2"`. Numbers follow `serde_json::Number` equality, including its integer
versus floating-point distinction. Missing, null, object, mixed-type array,
and nested-array claims fail the predicate. Invalid policy fails closed even
when another OR branch would succeed.

No provider claim schema or single-value cardinality is assumed. The engine
validates selector syntax, scalar membership values, and retention coverage;
it does not attempt general satisfiability analysis.

## Hooks for Pingora and Axum

At adapter construction, compose each applicable baseline and route policy and
call
[`LoginEngine::validate_claim_requirements`](crate::engine::LoginEngine::validate_claim_requirements).
It rejects policy that references an unretained path, including an OR
alternative. Exact paths must be selected: retaining `/realm_access` does not
select `/realm_access/roles`. Adapters may use
[`referenced_claims`](crate::ClaimRequirements::referenced_claims) to collect
selectors across routes before configuring retention, but retention should have
an independent rollout lifecycle.

At request time, use the same shared check with either adapter:

```rust
use huskarl_login::{ClaimRequirements, ClaimRequirementsError, SessionDriver};
use huskarl_login::engine::{LoginEngine, LoginResponse};

fn authorize<SD: SessionDriver>(
    engine: &LoginEngine<SD>,
    session: &SD::SessionType,
    effective: &ClaimRequirements,
) -> Result<Option<LoginResponse>, ClaimRequirementsError> {
    Ok(if engine.check_claims(session, effective)? {
        None // Proceed to the application handler.
    } else {
        Some(engine.claim_denied_response())
    })
}
```

[`check_claims`](crate::engine::LoginEngine::check_claims) performs no I/O.
`Ok(false)` is an authorization denial: `claim_denied_response()` renders the
configured error page with `403` and `Cache-Control: no-store`, retaining the
session for other paths. An error is invalid configuration; report it and
return `500` rather than redirecting to login. Absent sessions still follow
the adapter's ordinary public, optional, or required authentication policy.
Session-loading methods do not apply claim authorization automatically.

For **Pingora**, store the composed policy with the route rule and invoke this
check alongside the existing session authorization check before forwarding.
For **Axum**, a route/subtree authorization layer can check the loaded session
extension before calling its inner service. Validate middleware ordering and
fail closed when a required session loader has not run. These are integration
points for adapter changes; this crate does not add adapter-specific builders.

In both adapters, preserve the normal persistence lifecycle on a denied
request. Deliver `Active`'s owed `SetCookies` with the denial; for
`ActivePending`, commit the pending save and apply the existing persist-failure
policy before completing the response. A denial must not drop rotated token
updates. See the [adapter guide](crate::_docs::how_to::adapter).

Claim authorization is separate from authentication freshness and assurance.
An ACR or `max_age` failure uses the existing step-up challenge; a failed
permission predicate returns `403` and starts no authentication flow.

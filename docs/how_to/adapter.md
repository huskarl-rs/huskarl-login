# Build a framework adapter

Use this guide when integrating the engine into a framework or proxy lifecycle.
For application setup with an existing adapter, start with
[`huskarl-axum`](https://docs.rs/huskarl-axum/latest/huskarl_axum/) or
[`huskarl-pingora`](https://docs.rs/huskarl-pingora/latest/huskarl_pingora/).
This guide assumes you have an engine; the
[engine tutorial](crate::_docs::tutorial::getting_started) shows its construction.

[`LoginEngine`](crate::engine::LoginEngine) is framework-neutral: it takes
`http` types in (`HeaderMap`, `Method`, `Uri`) and hands back
[`LoginResponse`](crate::engine::LoginResponse) values and
[`SetCookies`](crate::engine::SetCookies) guards. An adapter is the glue that
runs the engine at the right points in a framework's request lifecycle and
delivers *everything* the engine returns. This guide builds one against a
neutral `Response` stand-in; the final section maps the pieces onto the two
reference adapters, `huskarl-axum` (a tower middleware) and `huskarl-pingora`
(proxy filter phases).

An adapter owns three things:

1. a shared engine handle (typically `Arc<LoginEngine<SD>>`),
2. a [`PersistFailurePolicy`](crate::PersistFailurePolicy) (the provided
   [`DefaultPersistFailurePolicy`](crate::DefaultPersistFailurePolicy) unless
   the application overrides it), and
3. two small response helpers, written once — the subject of the next two
   sections.

## Convert `LoginResponse` into a framework response

Convert with [`into_parts`](crate::engine::LoginResponse::into_parts), which
materializes a redirect's `Location`, its `Cache-Control: no-store`, and its
`Set-Cookie` headers for you:

```rust
use bytes::Bytes;
use http::{HeaderName, HeaderValue, StatusCode};
use huskarl_login::engine::LoginResponse;

/// Stand-in for the framework's response type.
struct Response {
    status: StatusCode,
    headers: Vec<(HeaderName, HeaderValue)>,
    body: Bytes,
}

fn into_framework_response(resp: LoginResponse) -> Response {
    let (status, headers, body) = resp.into_parts();
    Response { status, headers, body }
}
```

Avoid matching the [`Redirect`](crate::engine::LoginResponse::Redirect) variant
field-by-field: its `set_cookies` must be delivered (after the callback they
mint the initial session cookie; after logout they clear it), and a
destructuring that drops the field compiles fine and strands every new login.

## Delivering `SetCookies`

[`SetCookies`](crate::engine::SetCookies) is a drop-guard around session
`Set-Cookie` headers the engine owes the client. Write one helper that appends
them to a response and marks it non-cacheable, and route every `SetCookies`
you receive through it:

```rust
# use bytes::Bytes;
# use http::{HeaderName, HeaderValue, StatusCode};
# struct Response {
#     status: StatusCode,
#     headers: Vec<(HeaderName, HeaderValue)>,
#     body: Bytes,
# }
use http::header;
use huskarl_login::engine::SetCookies;

fn attach_cookies(resp: &mut Response, set_cookies: SetCookies) {
    if !set_cookies.is_empty() {
        // Session cookies must never enter a shared cache — see the
        // response-caching guide.
        resp.headers
            .push((header::CACHE_CONTROL, HeaderValue::from_static("no-store")));
    }
    resp.headers
        .extend(set_cookies.into_iter().map(|v| (header::SET_COOKIE, v)));
}
```

Two contract points, both covered in depth elsewhere:

- **Never drop a non-empty guard.** A dropped re-sealed session cookie after a
  refresh with rotation strands the rotated refresh token and kills the
  session. With `metrics` enabled, the guard counts a dropped cookie update.
  When the response is already gone, explicitly call
  [`discard`](crate::engine::SetCookies::discard).
- **`Cache-Control: no-store` goes out with the cookies.** The engine marks its own
  responses; cookies attached to the *inner handler's* response are the
  adapter's responsibility — see the
  [response-caching guide](crate::_docs::how_to::caching).

## Validate route authentication requirements

Before serving requests, check each route's requirements against the engine's
baseline. [`effective_auth_requirements`](crate::engine::LoginEngine::effective_auth_requirements)
returns their checked composition so an adapter can reject incompatible route
configuration during construction:

```rust
use huskarl_login::{AuthRequirements, AuthRequirementsError, SessionDriver};
use huskarl_login::engine::LoginEngine;

fn validate_route<SD: SessionDriver>(
    engine: &LoginEngine<SD>,
    requirements: &AuthRequirements,
) -> Result<(), AuthRequirementsError> {
    engine.effective_auth_requirements(Some(requirements))?;
    Ok(())
}
```

`acr_values: None` is unconstrained, while `Some(vec![])` allows no ACR value.
Baseline and route sets must overlap. For policy composition independent of an
engine, use [`AuthRequirements::checked_tighten`](crate::AuthRequirements::checked_tighten);
use [`validate`](crate::AuthRequirements::validate) for standalone requirements.
These checks detect contradictions in the policy, without checking which ACR
values the provider supports.

The engine rejects an impossible baseline during configuration or engine
construction. If incompatible route requirements reach
[`redirect_to_login_with`](crate::engine::LoginEngine::redirect_to_login_with),
it returns `500 Internal Server Error` for navigation and API requests, before
provider I/O or login-state cookie creation. Diagnostics report
[`AuthRequirementsError`](crate::AuthRequirementsError) with operation `Start`.
An existing session cannot satisfy an empty ACR set and yields `StepUpRequired`.
Its challenge preserves that empty set, so
[`respond_to_step_up`](crate::engine::LoginEngine::respond_to_step_up) also
rejects the impossible flow.

## Use common session-failure responses

Use [`refresh_unavailable_response`](crate::engine::LoginEngine::refresh_unavailable_response)
for `LoadedSession::RefreshUnavailable`. It renders the configured error page
with `503`, `Cache-Control: no-store`, and `Retry-After: 5`, while retaining the
session. The delay is local retry guidance; this outcome carries no provider
retry advice and can also require a configuration fix.

Use [`session_error_response`](crate::engine::LoginEngine::session_error_response)
for returned `SessionError`s. Its default mapping is `Unavailable` → `503`,
`Conflict` → `409`, `Gone` → `401` with `WWW-Authenticate: Cookie`, and other
kinds → `500`. It uses the configured error page with a generic message and
`no-store`, without exposing error context or sources. Observe returned errors
at the adapter call site; rendering does not report them to diagnostics.

These are response conveniences. For a deferred persist failure after the
handler has run, keep using
[`PersistFailurePolicy`](crate::PersistFailurePolicy) to decide whether to
replace the handler's response, since its side effects may already have occurred.

## The request lifecycle

For ID-token claim authorization, compose baseline and route policies with
[`ClaimRequirements`](crate::ClaimRequirements), validate them at construction,
and call [`check_claims`](crate::engine::LoginEngine::check_claims) on the loaded
session before the application handler. Both adapters can share this policy
and evaluator; follow the [claim authorization guide](crate::_docs::how_to::authorization)
for retention rollout, `403` responses, and pending-write handling on denial.

With the helpers in place, the adapter's per-request work is one function.
The order matters and is the same in every adapter:

```rust
# use bytes::Bytes;
# use http::{HeaderName, HeaderValue};
# struct Response {
#     status: StatusCode,
#     headers: Vec<(HeaderName, HeaderValue)>,
#     body: Bytes,
# }
# fn into_framework_response(resp: huskarl_login::engine::LoginResponse) -> Response {
#     let (status, headers, body) = resp.into_parts();
#     Response { status, headers, body }
# }
# fn attach_cookies(resp: &mut Response, set_cookies: huskarl_login::engine::SetCookies) {
#     if !set_cookies.is_empty() {
#         resp.headers.push((
#             http::header::CACHE_CONTROL,
#             HeaderValue::from_static("no-store"),
#         ));
#     }
#     resp.headers
#         .extend(set_cookies.into_iter().map(|v| (http::header::SET_COOKIE, v)));
# }
# async fn inner_handler<S>(_session: Option<&S>) -> Response {
#     Response {
#         status: StatusCode::OK,
#         headers: Vec::new(),
#         body: Bytes::new(),
#     }
# }
use http::{HeaderMap, Method, StatusCode, Uri};
use huskarl_login::{
    PersistFailurePolicy, SessionDriver,
    engine::{is_cors_preflight, LoadedSession, LoginEngine},
};

async fn handle_request<SD: SessionDriver>(
    engine: &LoginEngine<SD>,
    policy: &dyn PersistFailurePolicy,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
) -> Response {
    // 1. CORS preflights carry no cookies and must not be answered with a
    //    login redirect — pass them through untouched.
    if is_cors_preflight(method, headers) {
        return inner_handler::<SD::SessionType>(None).await;
    }

    // 2. The engine's own routes: the OAuth callback and logout. `None`
    //    means "not mine" and the request falls through to the app.
    //    Forward Origin unchanged: logout POSTs require an exact public-origin
    //    match as their CSRF boundary.
    if let Some(resp) = engine.try_handle_login_route(method, headers, uri).await {
        return into_framework_response(resp);
    }

    // 3. Load and validate the session. This never redirects; it only
    //    reports which state the request is in. For per-route policy, call
    //    load_session_with(headers, route_requirements) here; any step-up
    //    challenge captures the effective requirements for its response.
    let loaded = match engine.load_session(headers).await {
        Ok(loaded) => loaded,
        Err(e) => {
            // The session store failed — authentication is unknowable.
            // Observe the returned error here before rendering the response.
            return into_framework_response(engine.session_error_response(&e));
        }
    };

    // 4. One arm per session state.
    match loaded {
        // No session: ask the client to authenticate. The engine picks a
        // 302-to-the-AS for browser navigations and a 401 for API/XHR
        // requests. (On routes that don't require auth, run the inner
        // handler anonymously instead.)
        LoadedSession::Missing => into_framework_response(engine.redirect_to_login(headers, uri).await),

        // A session was presented but torn down (expired, refresh rejected,
        // …). Same as Missing, except the clears for the stale cookies must
        // reach whatever response goes out — anonymous ones included.
        LoadedSession::Cleared { clears, .. } => {
            let mut resp = into_framework_response(engine.redirect_to_login(headers, uri).await);
            attach_cookies(&mut resp, clears);
            resp
        }

        // A valid session was presented, but its `acr` or `auth_time` did not
        // satisfy the request's `AuthRequirements`. Keep the existing session
        // cookie intact and ask the client to re-authenticate or step up.
        LoadedSession::StepUpRequired { challenge } => {
            into_framework_response(engine.respond_to_step_up(headers, uri, &challenge).await)
        }

        // The access token expired and its refresh is unavailable.
        // Fail the *request*, not the session: a retryable error, never an
        // anonymous fallback or a login redirect (both would misfire against
        // the same unavailable authorization server).
        LoadedSession::RefreshUnavailable => {
            into_framework_response(engine.refresh_unavailable_response())
        }

        // Authenticated and fully persisted. `set_cookies` is usually empty;
        // after an eager token refresh it re-seals the session cookies and
        // must reach the response.
        LoadedSession::Active { session, set_cookies } => {
            let mut resp = inner_handler(Some(&session)).await;
            attach_cookies(&mut resp, set_cookies);
            resp
        }

        // Authenticated, but the eager persist of a refreshed session
        // failed — a save is owed after the inner handler returns, before sending the response.
        LoadedSession::ActivePending { pending } => {
            let mut resp = inner_handler(Some(pending.session())).await;
            match pending.commit(engine, headers).await {
                Ok(set_cookies) => {
                    attach_cookies(&mut resp, set_cookies);
                    resp
                }
                // The retry failed too. The policy decides whether the
                // handler's response still goes out (its side effects have
                // already happened) or is replaced to force a clean retry.
                Err(e) => match policy.handle(&e) {
                    Some(replacement) => into_framework_response(replacement),
                    None => resp,
                },
            }
        }
    }
}
```

Step 4's `match` is total on purpose:
[`LoadedSession`](crate::engine::LoadedSession) is not `#[non_exhaustive]`, so
a future session state is a compile error in your adapter rather than a
silently mishandled request.

How the session reaches the inner handler is the framework's idiom — a request
extension, a context value, a handler argument. For the `ActivePending` arm,
[`PendingPersist::session_arc`](crate::engine::PendingPersist::session_arc)
hands out a shared handle that never needs to be returned:
[`commit`](crate::engine::PendingPersist::commit) proceeds on a clone if a
handle is still alive. The arm is also the easiest to leave untested, since it
only arises when an eager persist fails — which is why
[`PendingPersist::builder`](crate::engine::PendingPersist::builder) is public: adapter
tests can fabricate the deferred-persist path without arranging a failing
store. Set `expected_refresh_revision` to the revision from before
the exchange; the retry must retain that value even when in-memory state changes.

## Speculative loads and frames

The 302-versus-401 choice in
[`redirect_to_login`](crate::engine::LoginEngine::redirect_to_login) is made
by [`is_navigation_request`](crate::engine::is_navigation_request), and two kinds
of request that look like navigations are deliberately classified out:

- **Frame loads.** An `<iframe>` navigation sends `Sec-Fetch-Mode: navigate`
  too; only `Sec-Fetch-Dest: document` is a top-level navigation. An
  unauthenticated frame therefore gets the 401, not a redirect into an
  authorization server that will typically refuse framing anyway.
- **Prefetch and prerender.** Requests carrying `Sec-Purpose` (or the legacy
  `Purpose: prefetch`) are speculative — the user may never look at the
  result — so the engine starts no login flow and mints no login-state cookie.

Rejection is how these protocols are meant to be used: a non-2xx response
makes the browser discard the prefetch or cancel the prerender, and the user's
real click performs a fresh navigation that takes the normal login redirect.
Each rejection is still one wasted request, though, and only the application
can prevent that — there is no response header that forbids future prefetches.
Same-site prefetching of protected pages is almost always app-authored
(`<link rel="prefetch">`, speculation rules, framework link components that
prefetch by default, like Next.js `<Link>`). The exception is Chrome's
address-bar prerendering, which has no server-side opt-out; the `Sec-Purpose`
rejection is the backstop there.

When configuring the application that uses the adapter, exclude the
authenticated area from prefetch hints. Use `prefetch={false}` or a
speculation-rules `where` clause such as
`{ "not": { "href_matches": "/app/*" } }`.

## Serving the session on public routes

Most applications have routes that don't require authentication. The split
belongs *after* `load_session`, not before it: run the same lifecycle, and
only change what `Missing` and `Cleared` mean — serve the inner handler
anonymously instead of redirecting. Two invariants survive the split:

- `Cleared`'s clears still go out on the anonymous response; dropping them
  keeps the browser re-presenting a dead session on every request.
- `Active`'s `set_cookies` still go out even though the route is public — an
  eager refresh can happen on any authenticated request.

## Application-initiated saves and terminations

Beyond the lifecycle above, expose the engine's explicit persistence methods
to the application in whatever shape fits the framework:

- [`save_session`](crate::engine::LoginEngine::save_session) after the
  application mutated its session. Store-backed saves reject mismatched refresh
  revisions, tokens, or expiry; application fields and cookie delivery remain
  last-writer-wins. For store-backed sessions mutated concurrently, prefer
  [`StoreBackedSessionStore::update`](crate::StoreBackedSessionStore::update),
  which merges via compare-and-swap and returns no cookies to deliver.
- [`terminate_session`](crate::engine::LoginEngine::terminate_session) to end a
  session outside the logout route. It returns a
  [`TerminateSessionOutcome`](crate::TerminateSessionOutcome): always deliver its
  browser clears, then independently handle the server-side revocation result.

Route all returned [`SetCookies`](crate::engine::SetCookies) through the same
`attach_cookies` helper. If the application terminates the session while an
`ActivePending` persist is in flight, the owed save is moot: spell that with
[`abandon`](crate::engine::PendingPersist::abandon) instead of letting the drop
guard fire.

## URIs behind a front proxy

For mapping construction and a public-to-ingress example, see
[Configure public and ingress URLs](crate::_docs::how_to::url_mapping).

Pass the engine the URI *as your server received it* — including any path
prefix a front proxy adds. [`LoginConfig::strip_prefix`](crate::LoginConfig)
tells the engine what to remove when it reconstructs the browser-facing URL
(the post-login return URL, the login-state cookie `Path`); the configured
[`callback_path`](crate::LoginConfig) and logout path are matched against the
engine-side path as-is.

If the framework rewrites the request URI before your adapter sees it (a
nested router that strips its mount point, say), recover the original first —
`huskarl-axum` does this by preferring a request extension carrying the
as-received URL over the possibly-rewritten `Request::uri`. What matters is
that the *same* URI feeds both `try_handle_login_route` and
`redirect_to_login`, so route matching and the post-login return URL agree.

## Mapping onto real frameworks

The lifecycle is identical in both reference adapters; what differs is where
its pieces land.

**Buffered middleware (`huskarl-axum`).** A tower service runs the whole
function in one stack frame: the inner handler is `inner.call(request)`, the
session travels as a request extension, and the `ActivePending` commit happens
after the inner future resolves but before the response is returned — so the
[`PersistFailurePolicy`](crate::PersistFailurePolicy) can still replace the
response wholesale. The lifecycle is also split into three composable layers —
login routes (step 2), session loading (steps 1 and 3–4), and a
require-session gate that owns the `redirect_to_login` decision — mounted so
the login routes sit outside the gate. Split designs need a guard against
misassembly: the loader inserts a marker extension, and a gate that finds it
missing fails closed with a 500 rather than redirect-looping every request to
the authorization server.

**Proxy filters (`huskarl-pingora`).** There is no single stack frame from
request to response, so the lifecycle splits across proxy phases and the
in-flight state is carried on the per-request context:

- The *request filter* runs steps 1–4. Engine-authored responses (callback,
  redirects, errors) are written directly and end the request; otherwise the
  session, any un-committed [`PendingPersist`](crate::engine::PendingPersist),
  the owed cookie headers, and a **clone of the request headers** (`commit`
  and `terminate_session` need them after the request parts are gone) are
  stashed on the context and the request proceeds upstream.
- The *response-header filter* is the persist phase: append the owed cookies
  to the upstream's `&mut ResponseHeader` (the response is the upstream's —
  the adapter can only append, consuming the [`SetCookies`](crate::engine::SetCookies)
  guard at that point) and
  commit the pending persist. The upstream body is already committed, so a
  `PersistFailurePolicy` replacement response degrades to failing the request
  with the replacement's *status*.
- A *logging/end-of-request phase* is the fallback for requests that never
  reached the response filter (the proxy answered early, or upstream failed):
  commit the owed persist so the store is right, and
  [`discard`](crate::engine::SetCookies::discard) the returned cookies — the
  response is already gone, which is exactly the case `discard` exists for.

Before sending the upstream request, a reverse-proxy adapter should call
[`LoginEngine::strip_session_credentials`](crate::engine::LoginEngine::strip_session_credentials)
on its outgoing headers. The engine preserves unrelated application cookies
while the session driver removes its own pointer, chunk, and key-id cookies;
the proxy therefore does not need to know the driver's cookie layout.

The engine persists refreshes *eagerly* inside `load_session`, reducing its
dependence on later adapter phases. A failed eager save still needs a retry,
and cookie-session writes still require delivery to the browser. See the
[refresh explanation](crate::_docs::explanation::refresh).

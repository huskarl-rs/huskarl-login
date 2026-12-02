# Build an application session

Use this guide to add claims or application data to the session your adapter
exposes to handlers. After a successful login, the session driver supplies
framework-managed initial state (the _seed_) and a
[`CompletedLogin`](crate::CompletedLogin). Your code combines them into the
session type. Keep the supplied seed unchanged.

Choose a recipe below according to whether construction needs network I/O.
The examples use [`CookieSessionStore`](crate::CookieSessionStore). For
store-backed sessions, embed [`PersistedSessionState`](crate::PersistedSessionState)
and implement [`PersistedSession`](crate::PersistedSession) as well as
[`Session`](crate::Session); the [external-store guide](crate::_docs::how_to::external_store)
shows that type. Its enricher receives `PersistedSessionState` as the seed.

The session type must be `Clone`. Cookie payloads also need serde serialization
and deserialization. Enrichment runs at login; it does not automatically reload
profile data on later requests or refreshes. Request the provider scopes needed
for your selected claims (for example, `profile` or `email` alongside `openid`).

For portable route authorization, [`LoginConfig::retain_claims`](crate::LoginConfig::retain_claims)
can retain selected validated claims in the framework-managed seed without a
custom session type. [`ClaimRequirements`](crate::ClaimRequirements) evaluates
current rules against that snapshot; see
[claim authorization](crate::_docs::how_to::authorization).

## No claims, no I/O — `build()`

Use the default `CookieSession` payload and call `build()` to retain token and
timing state plus `sub`/`sid`. For a custom type with application defaults,
implement `From<SessionState>`; [`NoEnrichment`](crate::NoEnrichment) then builds
it from the supplied seed.

## Map ID token claims, no I/O — `build_with_claims`

The common case: the session is the seed plus a few ID token claims, no network
call. Pass a synchronous closure — no `SessionEnricher` impl, no
`Box::pin(async move { … })`:

```rust
use huskarl_login::core::crypto::{cipher::AeadCipher, seal::AeadV1Sealer};
use huskarl_login::{CookieSessionStore, Session, SessionState};

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct MySession {
    state: SessionState,
    email: Option<String>,
}

impl Session for MySession {
    fn state(&self) -> &SessionState { &self.state }
    fn set_state(&mut self, state: SessionState) { self.state = state; }
}
# fn attach(cipher: impl AeadCipher + 'static) -> CookieSessionStore<MySession> {
let store = CookieSessionStore::<MySession>::builder()
    .sealer(AeadV1Sealer::new(cipher))
    .cookie_name("session".parse().unwrap())
    .cookie_path("/".parse().unwrap())
    .build_with_claims(|state, completed| {
        Ok(MySession {
            state,
            email: completed
                .id_token_claims()
                .and_then(|c| c.profile.email.clone()),
        })
    });
# store
# }
```

Returning `Err` from the closure fails session creation (the callback responds
500). For non-standard claims, use `claims.extra.get("…")`.

## A named, reusable enricher — `SessionEnricher`

The same no-I/O mapping written as a type, when you want to name and reuse it:

```rust
use huskarl_login::core::platform::MaybeSendBoxFuture;
use huskarl_login::{CompletedLogin, SessionEnricher, SessionError, SessionState};
# struct MySession {
#     state: SessionState,
#     email: Option<String>,
#     name: Option<String>,
# }

struct ClaimsEnricher;

impl SessionEnricher<SessionState, MySession> for ClaimsEnricher {
    fn build_session<'a>(
        &'a self,
        seed: SessionState,
        completed: &'a CompletedLogin,
    ) -> MaybeSendBoxFuture<'a, Result<MySession, SessionError>> {
        Box::pin(async move {
            let claims = completed.id_token_claims();
            Ok(MySession {
                state: seed,
                email: claims.and_then(|c| c.profile.email.clone()),
                name: claims.and_then(|c| c.profile.name.clone()),
            })
        })
    }
}
```

## Call the `UserInfo` endpoint — `SessionEnricher` with I/O

When the session needs claims the ID token doesn't carry, the enricher owns its
clients and awaits them. Attach it with `build_with_enricher`:

```rust
use std::sync::Arc;

use huskarl_login::client::userinfo::UserInfoClient;
use huskarl_login::core::crypto::seal::AeadV1Sealer;
use huskarl_login::core::{http::HttpClient, platform::MaybeSendBoxFuture};
use huskarl_login::{
    CompletedLogin, CookieSessionStore, SessionEnricher, SessionError, SessionErrorKind,
    SessionState,
};
# struct MySession {
#     state: SessionState,
#     email: Option<String>,
#     name: Option<String>,
# }

struct UserInfoEnricher {
    http_client: Arc<dyn HttpClient>,
    userinfo: UserInfoClient,
}

impl SessionEnricher<SessionState, MySession> for UserInfoEnricher {
    fn build_session<'a>(
        &'a self,
        seed: SessionState,
        completed: &'a CompletedLogin,
    ) -> MaybeSendBoxFuture<'a, Result<MySession, SessionError>> {
        Box::pin(async move {
            let sub = seed.sub.clone().ok_or_else(|| {
                SessionError::new(SessionErrorKind::Store, "no subject in session seed")
            })?;
            let info = self
                .userinfo
                .get(
                    &self.http_client,
                    completed.token_response().access_token(),
                    &sub,
                )
                .await?;
            Ok(MySession {
                state: seed,
                email: info.profile.email,
                name: info.profile.name,
            })
        })
    }
}

# fn attach(
#     cipher: impl huskarl_login::core::crypto::cipher::AeadCipher + 'static,
#     http_client: Arc<dyn HttpClient>,
#     userinfo: UserInfoClient,
# ) -> CookieSessionStore<MySession> {
let store = CookieSessionStore::<MySession>::builder()
    .sealer(AeadV1Sealer::new(cipher))
    .cookie_name("session".parse().unwrap())
    .cookie_path("/".parse().unwrap())
    .build_with_enricher(UserInfoEnricher {
        http_client,
        userinfo,
    });
# store
# }
```

An error from a `UserInfo` call is a [`crate::core::Error`] and converts with
`?` directly; a local mapping failure is a
[`SessionError::new`](crate::SessionError::new) with a
[`Store`](crate::SessionErrorKind) kind. An enricher that treats its extra data
as optional should catch its own errors and return a partially-populated
session instead of failing the login.

For store-backed sessions, implement
`SessionEnricher<PersistedSessionState, MySession>` and keep that seed in the
session's persisted-state field. The claim-mapping and I/O logic can stay the same.

## Customizing the `Session` trait

Beyond _building_ the session, a custom session type only needs to implement
[`Session::state`](crate::Session::state) and
[`Session::set_state`](crate::Session::set_state). Framework-managed state —
including `sub`, `sid`, `auth_time`, `acr`, optional
[`UpstreamTokens`](crate::UpstreamTokens) (when
[`LoginConfig::upstream_tokens`](crate::LoginConfig::upstream_tokens) is
enabled), and the optional raw `id_token` (when
[`LogoutConfig::retain_id_token`](crate::LogoutConfig::retain_id_token) is
enabled) — lives directly in [`SessionState`](crate::SessionState).

You can still override [`Session::id_token`](crate::Session::id_token) if your
application stores the raw ID token separately.

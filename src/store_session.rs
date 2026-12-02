//! Server-held session storage.
//!
//! [`StoreBackedSessionStore`] keeps an encrypted pointer cookie in the browser
//! and delegates session data to an [`ExternalSessionStore`] (Redis, a database,
//! etc.). This enables server-side revocation, idle tracking, larger sessions,
//! and compare-and-swap updates.

use std::{sync::Arc, time::Duration};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use http::HeaderValue;
use uuid::Uuid;

use crate::{
    Timestamp,
    config::RoutePath,
    cookie::{CookieName, CookieSealer, DEFAULT_COOKIE_MAX_AGE, get_cookie},
    core::{
        crypto::seal::AeadSealerUnsealer,
        platform::{MaybeSend, MaybeSendSync},
        prelude::*,
        time::{Clock, PlatformClock},
    },
    enrich::{NoEnrichment, SessionEnricher},
    liveness::{LivenessConfig, LivenessStore},
    metrics::DecryptResult,
    session::{DriverLoad, InvalidSessionReason, SessionError, SessionErrorKind},
    session_state::Session,
};

mod driver;
mod external;
mod operations;

pub use external::{
    ExternalSessionStore, LoadOutcome, PersistedSession, PersistedSessionState, SaveOutcome,
    SessionNotFound, VersionConflict,
};

/// Attempts an optimistic [`update`](StoreBackedSessionStore::update) makes
/// before giving up with [`VersionConflict`].
const UPDATE_MAX_ATTEMPTS: u32 = 5;

/// Stores sessions server-side behind an encrypted browser pointer.
///
/// The session is built after login by a [`SessionEnricher`] from the
/// [`PersistedSessionState`] seed; `build()` uses [`NoEnrichment`],
/// `build_with_enricher(…)` supplies a custom one. The engine sets the
/// `Secure` attribute and `__Host-` prefix, so this store takes no `secure`
/// setting. Prefer this driver over [`CookieSessionStore`](crate::CookieSessionStore)
/// when sessions are large or need server-side revocation, liveness tracking,
/// or compare-and-swap updates.
///
/// See [Implement an external session store](crate::_docs::how_to::external_store)
/// for a complete backend and builder example, and
/// [Add idle-timeout tracking](crate::_docs::how_to::liveness) for liveness wiring.
pub struct StoreBackedSessionStore<E: ExternalSessionStore> {
    clock: Arc<dyn Clock>,
    external: E,
    enricher: Box<dyn SessionEnricher<PersistedSessionState, E::SessionType>>,
    /// Cookie-sealing machinery for the pointer cookie — see [`CookieSealer`].
    sealer: CookieSealer,
    /// Optional server-side liveness (idle) tracking; `None` disables it.
    /// Attached via [`with_liveness`](Self::with_liveness).
    liveness: Option<(Box<dyn LivenessStore>, LivenessConfig)>,
    /// The [`LoginConfig::max_lifetime`](crate::LoginConfig::max_lifetime) cap,
    /// stamped by the engine at construction; frozen into each new session's
    /// [`SessionState::expire_at`](crate::SessionState) at login. Defaults to
    /// `max_age` until stamped.
    max_lifetime: Duration,
    /// Default upstream access-token lifetime when upstream tokens are enabled;
    /// `None` in login-only mode.
    upstream_default_lifetime: Option<Duration>,
    /// Whether to retain the raw ID token in [`SessionState::id_token`](crate::SessionState::id_token)
    /// for `id_token_hint` on logout.
    retain_id_token: bool,
    retained_claims: Vec<String>,
}

#[bon::bon]
impl<E: ExternalSessionStore> StoreBackedSessionStore<E> {
    /// Creates a new store-backed session store. Finish with `build()` (uses
    /// [`NoEnrichment`]) or `build_with_enricher(…)`.
    #[builder(finish_fn(vis = "", name = build_internal))]
    pub fn new(
        #[builder(finish_fn)] enricher: Box<
            dyn SessionEnricher<PersistedSessionState, E::SessionType>,
        >,
        external: E,
        #[builder(with = |sealer: impl AeadSealerUnsealer + 'static| Arc::new(sealer) as Arc<dyn AeadSealerUnsealer>)]
        sealer: Arc<dyn AeadSealerUnsealer>,
        /// Base name for the session cookie.
        cookie_name: CookieName,
        /// Cookie `Path` scope. Defaults to `/` — which also enables the
        /// strongest `__Host-` cookie prefix; set a narrower path only
        /// deliberately. It must cover the configured callback and logout
        /// routes so re-login and logout can revoke the referenced record.
        #[builder(default = RoutePath::root())]
        cookie_path: RoutePath,
        /// Cookie `Max-Age`; defaults to 400 days. The engine clamps it to
        /// [`LoginConfig::max_lifetime`](crate::LoginConfig::max_lifetime) at
        /// construction; set it explicitly only to go *shorter*.
        #[builder(default = DEFAULT_COOKIE_MAX_AGE)]
        max_age: Duration,
    ) -> Self {
        Self {
            clock: Arc::new(PlatformClock),
            external,
            enricher,
            sealer: CookieSealer::builder()
                .sealer(sealer)
                .cookie_name(cookie_name)
                .cookie_path(cookie_path)
                .max_age(max_age)
                .build(),
            liveness: None,
            max_lifetime: max_age,
            upstream_default_lifetime: None,
            retain_id_token: false,
            retained_claims: Vec::new(),
        }
    }
}

impl<E: ExternalSessionStore, S: store_backed_session_store_builder::IsComplete>
    StoreBackedSessionStoreBuilder<E, S>
{
    /// Finishes the builder with [`NoEnrichment`] (`From<PersistedSessionState>`).
    #[must_use]
    pub fn build(self) -> StoreBackedSessionStore<E>
    where
        E::SessionType: From<PersistedSessionState>,
    {
        self.build_internal(Box::new(NoEnrichment))
    }

    /// Finishes the builder with a custom [`SessionEnricher`], for sessions that
    /// need ID token claims or I/O to construct. Seed type is
    /// [`PersistedSessionState`].
    #[must_use]
    pub fn build_with_enricher(
        self,
        enricher: impl SessionEnricher<PersistedSessionState, E::SessionType> + 'static,
    ) -> StoreBackedSessionStore<E> {
        self.build_internal(Box::new(enricher))
    }

    /// Finishes the builder with a synchronous claim-mapper that builds the
    /// session from the seed and the [`CompletedLogin`](crate::CompletedLogin)
    /// without I/O. For `await`ing enrichment use
    /// [`build_with_enricher`](Self::build_with_enricher).
    #[must_use]
    pub fn build_with_claims<F>(self, f: F) -> StoreBackedSessionStore<E>
    where
        F: Fn(
                PersistedSessionState,
                &crate::CompletedLogin,
            ) -> Result<E::SessionType, SessionError>
            + MaybeSendSync
            + 'static,
    {
        self.build_internal(Box::new(crate::enrich::ClaimsFn(f)))
    }
}

impl<E: ExternalSessionStore> StoreBackedSessionStore<E> {
    /// Attach server-side liveness (idle-timeout) tracking, backed by the given
    /// [`LivenessStore`] and configured by `config`. Returns `self`. See
    /// [`crate::liveness`] for the fail-open / monotonic contract and
    /// [Add idle-timeout tracking](crate::_docs::how_to::liveness) for an example.
    #[must_use]
    pub fn with_liveness(
        mut self,
        store: impl LivenessStore + 'static,
        config: LivenessConfig,
    ) -> Self {
        self.liveness = Some((Box::new(store), config));
        self
    }

    /// Atomically apply `mutate` to the stored session, retrying on concurrent
    /// writes (optimistic concurrency control) via
    /// [`compare_and_swap`](ExternalSessionStore::compare_and_swap). Returns the
    /// committed session.
    ///
    /// `mutate` may run more than once against freshly-loaded state, so it must
    /// be replayable: compute the new state from the session it is given, never
    /// from a value captured before the load. Keep external side effects out
    /// of the closure, since it can run again after a conflict.
    ///
    /// Change application fields only. Preserve the session key and the
    /// framework-managed [`SessionState`](crate::SessionState), including refresh
    /// token, expiry, and revision. This method does not validate those fields
    /// after the closure runs. Use
    /// [`PendingPersist::commit`](crate::engine::PendingPersist::commit) for a
    /// pending refresh. No browser cookies are returned by an update.
    /// See [Update application fields](crate::_docs::how_to::external_store#update-application-fields)
    /// for an example.
    ///
    /// # Errors
    ///
    /// [`SessionErrorKind::Gone`] (no session), [`SessionErrorKind::Conflict`]
    /// (retry budget exhausted), or the backend's classified [`SessionError`], propagated unchanged.
    pub async fn update<F>(
        &self,
        session_key: Uuid,
        mutate: F,
    ) -> Result<E::SessionType, SessionError>
    where
        F: Fn(&mut E::SessionType) + MaybeSend,
    {
        self.try_update(session_key, move |session| {
            mutate(session);
            Ok(())
        })
        .await
    }

    /// Like [`update`](Self::update), for mutations that can fail: `mutate`
    /// returning `Err` aborts the update — nothing is written — and the error
    /// is returned as-is. The same replayability contract applies: `mutate`
    /// may run more than once against freshly-loaded state. Preserve the
    /// session key and framework-managed state as required by [`update`](Self::update).
    ///
    /// # Errors
    ///
    /// Whatever `mutate` returned, or the same errors as
    /// [`update`](Self::update).
    pub async fn try_update<F>(
        &self,
        session_key: Uuid,
        mutate: F,
    ) -> Result<E::SessionType, SessionError>
    where
        F: Fn(&mut E::SessionType) -> Result<(), SessionError> + MaybeSend,
    {
        for _ in 0..UPDATE_MAX_ATTEMPTS {
            let Some((mut session, version)) = self.load_live(session_key).await? else {
                return Err(SessionError::new(SessionErrorKind::Gone, SessionNotFound));
            };
            mutate(&mut session)?;
            match self
                .external
                .compare_and_swap(&session, version, self.session_deadline(&session))
                .await?
            {
                SaveOutcome::Committed => return Ok(session),
                SaveOutcome::Conflict => {}
                SaveOutcome::Missing => {
                    return Err(SessionError::new(SessionErrorKind::Gone, SessionNotFound));
                }
            }
        }
        Err(SessionError::new(
            SessionErrorKind::Conflict,
            VersionConflict,
        ))
    }

    /// Encrypt the pointer cookie (the UUID's 16 raw bytes) and emit it
    /// alongside the kid sidecar (a `Max-Age=0` clear when there is no identity).
    /// Both cookies use the remaining lifetime until `deadline`.
    pub(super) async fn pointer_cookie_headers(
        &self,
        session_key: Uuid,
        deadline: Timestamp,
    ) -> Result<Vec<HeaderValue>, SessionError> {
        let aad = self.sealer.aad("session_ptr");
        let sealed = self
            .sealer
            .cipher
            .seal(session_key.as_bytes(), &aad)
            .await
            .map_err(|e| SessionError::new(SessionErrorKind::Crypto, e))?;
        // The seal returns the kid of the key that sealed this bundle, so the
        // sidecar always names the right key even under a multi-key cipher.
        let kid = sealed.kid;
        self.sealer.record_encrypt(kid.as_deref());
        let cookie_value = URL_SAFE_NO_PAD.encode(&sealed.bundle);
        let remaining: Duration = deadline
            .duration_since(self.clock.now())
            .try_into()
            .map_err(|_| SessionError::from(SessionErrorKind::Gone))?;
        if remaining == Duration::ZERO {
            return Err(SessionErrorKind::Gone.into());
        }
        let attrs = self.sealer.cookie_attrs_with_max_age(remaining);
        let pointer = HeaderValue::from_str(&format!(
            "{}={cookie_value}; {attrs}",
            self.sealer.cookie_name
        ))
        .map_err(|e| SessionError::new(SessionErrorKind::Encoding, e))?;
        let kid_header = self
            .sealer
            .build_kid_header_with_attrs(kid.as_deref(), &attrs)?;
        Ok(vec![pointer, kid_header])
    }

    /// Effective absolute cap for browser cookies and storage, combining the frozen
    /// session deadline with the policy currently stamped on the driver.
    pub(super) fn session_deadline(&self, session: &E::SessionType) -> Timestamp {
        let configured = session
            .created_at()
            .checked_add(self.max_lifetime)
            .unwrap_or(Timestamp::MAX);
        session.expire_at().min(configured)
    }

    /// Read and decrypt the pointer cookie to get the session key.
    pub(super) async fn read_pointer_cookie(&self, headers: &http::HeaderMap) -> DriverLoad<Uuid> {
        let Some(encoded) = get_cookie(headers, &self.sealer.cookie_name) else {
            return DriverLoad::Absent;
        };

        let plaintext = match self
            .sealer
            .unseal_cookie_value(headers, encoded, "session_ptr")
            .await
        {
            Ok(plaintext) => plaintext,
            Err(reason) => return DriverLoad::Invalid(reason),
        };
        // Must be exactly 16 bytes (UUID); anything else is a corrupted cookie.
        if let Ok(bytes) = <[u8; 16]>::try_from(plaintext) {
            self.sealer.record_decrypt(&DecryptResult::Ok);
            DriverLoad::Valid(Uuid::from_bytes(bytes))
        } else {
            self.sealer.record_decrypt(&DecryptResult::PayloadInvalid);
            DriverLoad::Invalid(InvalidSessionReason::InvalidPayload)
        }
    }

    /// Clears the browser's pointer cookie and key-identity sidecar without
    /// touching the backing store.
    pub(super) fn clear_session_cookie_headers(&self) -> Vec<HeaderValue> {
        // Clear the pointer cookie and the kid sidecar.
        let mut headers = Vec::with_capacity(2);
        if let Ok(pointer) = self.sealer.build_clear_header(&self.sealer.cookie_name) {
            headers.push(pointer);
        }
        if let Ok(kid) = self.sealer.build_kid_header(None) {
            headers.push(kid);
        }
        headers
    }
}

#[cfg(test)]
mod tests;

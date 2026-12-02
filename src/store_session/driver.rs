//! [`SessionDriver`] implementation for [`StoreBackedSessionStore`].

use std::sync::Arc;

use http::HeaderValue;

use super::{ExternalSessionStore, PersistedSession, StoreBackedSessionStore};
use crate::{
    Timestamp,
    client::grant::core::TokenResponse,
    core::crypto::seal::AeadSealerUnsealer,
    liveness::LivenessVerdict,
    metrics::LivenessFailure,
    session::{DriverLoad, SessionDriver, SessionError, SessionPolicy},
    session_state::Session,
};

impl<E: ExternalSessionStore> crate::session::sealed::Sealed for StoreBackedSessionStore<E> {}

impl<E: ExternalSessionStore> SessionDriver for StoreBackedSessionStore<E> {
    type SessionType = E::SessionType;

    fn apply_session_policy(&mut self, policy: &SessionPolicy) -> Result<(), crate::ConfigError> {
        // The callback must receive the old pointer so a successful re-login
        // can revoke the superseded server record before replacing the cookie.
        policy.validate_callback_cookie_path(self.sealer.cookie_path())?;
        policy.validate_logout_cookie_path(self.sealer.cookie_path())?;
        self.sealer.apply_session_policy(policy);
        // Retained to freeze `SessionState::expire_at` and token/logout policy into new sessions.
        self.max_lifetime = policy.max_lifetime();
        self.upstream_default_lifetime = policy.upstream_default_lifetime();
        self.retain_id_token = policy.retain_id_token();
        self.retained_claims = policy.retained_claims().to_vec();
        self.clock = policy.clock();
        Ok(())
    }

    fn session_sealer(&self) -> Arc<dyn AeadSealerUnsealer> {
        self.sealer.cipher.clone()
    }

    fn clear_session_cookies(&self, _headers: &http::HeaderMap) -> Vec<HeaderValue> {
        self.clear_session_cookie_headers()
    }

    fn strip_session_credentials(&self, headers: &mut http::HeaderMap) {
        let kid_name = crate::cookie::kid_cookie_name(&self.sealer.cookie_name);
        crate::cookie::strip_cookies(headers, |name| {
            name == self.sealer.cookie_name || name == kid_name
        });
    }

    async fn create(
        &self,
        completed: crate::CompletedLogin,
        headers: &http::HeaderMap,
    ) -> Result<(E::SessionType, Vec<HeaderValue>), SessionError> {
        let created = self.create_session(&completed).await?;
        // A failed new-session build leaves the old session untouched. Once
        // the replacement is durable and its cookie is ready, revocation of
        // the superseded record is best-effort and cannot fail the login.
        self.delete_superseded_session(headers).await;
        Ok(created)
    }

    async fn load(
        &self,
        headers: &http::HeaderMap,
    ) -> Result<DriverLoad<E::SessionType>, SessionError> {
        self.load_session(headers).await
    }

    async fn save(
        &self,
        session: &E::SessionType,
        _headers: &http::HeaderMap,
    ) -> Result<Vec<HeaderValue>, SessionError> {
        self.save_session(session).await
    }

    async fn apply_refresh_and_save(
        &self,
        session: &mut E::SessionType,
        token_response: &TokenResponse,
        expected_refresh_revision: u64,
        default_lifetime: std::time::Duration,
        _headers: &http::HeaderMap,
    ) -> Result<Vec<HeaderValue>, SessionError> {
        let key = session.persisted().session_key;
        match self
            .commit_refresh(
                key,
                token_response,
                expected_refresh_revision,
                default_lifetime,
            )
            .await
        {
            Ok(committed) => {
                *session = committed;
                // A refresh never changes the session key, so the pointer
                // cookie is unchanged.
                Ok(vec![])
            }
            Err(e) => {
                // Keep the trait contract: on error the refresh is applied in
                // memory (the request can still serve the new tokens). The
                // write may have committed before its acknowledgement failed;
                // retries must retain the original expected revision.
                let mut state = session.state().clone();
                state.apply_refresh(token_response, default_lifetime);
                session.set_state(state);
                Err(e)
            }
        }
    }

    async fn check_liveness(
        &self,
        session: &E::SessionType,
        now: Timestamp,
        record_activity: bool,
        expire_at: Timestamp,
    ) -> Result<LivenessVerdict, SessionError> {
        let Some((liveness, config)) = &self.liveness else {
            return Ok(LivenessVerdict::Untracked);
        };
        let key = session.persisted().session_key;
        // Fail open: a read failure must not tear the session down (and leaves
        // us without a timestamp to throttle against, so we skip the write).
        // Idle enforcement degrades to the absolute lifetime bound until the
        // store recovers.
        let last_active = match liveness.last_active(key).await {
            Ok(last_active) => last_active,
            Err(_error) => {
                self.record_liveness_failure(&LivenessFailure::Read);
                return Ok(LivenessVerdict::Active);
            }
        };
        let verdict = config.verdict(last_active, now);

        // Record activity for a live request, throttled against the persisted
        // `last_active` (so steady traffic is one write per `touch_min_interval`,
        // shared across servers). Skipped when the engine classified this
        // request as non-activity (cross-site embed, background poll, …). The
        // write is best-effort and monotonic — a failure just delays the next
        // advance.
        let due = match last_active {
            None => true, // no entry yet — establish one
            Some(prev) => crate::time::elapsed_since(prev, now) >= config.touch_min_interval,
        };
        // Entry TTL: the engine's effective absolute deadline, matching the
        // backing record's retention TTL. An entry must not expire before its
        // record — a missing entry reads as active, which would resurrect an
        // idle session whose record is still stored. See the liveness
        // explanation page.
        if record_activity
            && verdict == LivenessVerdict::Active
            && due
            && let Err(_error) = liveness.touch(key, now, expire_at).await
        {
            self.record_liveness_failure(&LivenessFailure::Touch);
        }
        Ok(verdict)
    }

    async fn revoke(&self, session: &E::SessionType) -> Result<(), SessionError> {
        self.revoke_session(session).await
    }

    async fn revoke_observed(
        &self,
        session: &E::SessionType,
    ) -> Result<Option<E::SessionType>, SessionError> {
        self.revoke_observed_session(session).await
    }
}

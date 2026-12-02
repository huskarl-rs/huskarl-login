//! CAS lifecycle operations, refresh commits, tombstones, and cleanup for [`StoreBackedSessionStore`].

use std::time::Duration;

use http::HeaderValue;
use uuid::Uuid;

use super::{
    ExternalSessionStore, LoadOutcome, PersistedSession, PersistedSessionState, SaveOutcome,
    SessionNotFound, StoreBackedSessionStore, UPDATE_MAX_ATTEMPTS, VersionConflict,
};
use crate::{
    client::grant::core::TokenResponse,
    metrics::{LivenessFailure, SupersededDeleteResult},
    session::{DriverLoad, InvalidSessionReason, SessionError, SessionErrorKind},
    session_state::{Session, SessionState},
};

/// Generates a time-ordered session key using UUID v7.
fn generate_session_key() -> Uuid {
    Uuid::now_v7()
}

impl<E: ExternalSessionStore> StoreBackedSessionStore<E> {
    /// Commit against the refresh generation observed before exchange. CAS
    /// protects each load/check/write; unrelated application writes can retry.
    pub(super) async fn commit_refresh(
        &self,
        key: Uuid,
        response: &TokenResponse,
        expected_revision: u64,
        lifetime: Duration,
    ) -> Result<E::SessionType, SessionError> {
        for _ in 0..UPDATE_MAX_ATTEMPTS {
            let Some((mut fresh, version)) = self.load_live(key).await? else {
                return Err(SessionError::new(SessionErrorKind::Gone, SessionNotFound));
            };
            if fresh.state().refresh_revision() != expected_revision {
                // Another refresh won, including a prior attempt whose write
                // succeeded but whose acknowledgement was lost. Do not write.
                return Ok(fresh);
            }
            let next_revision = expected_revision.checked_add(1).ok_or_else(|| {
                SessionError::from(SessionErrorKind::Store)
                    .with_context("session refresh revision exhausted")
            })?;
            let mut state = fresh.state().clone();
            state.apply_refresh(response, lifetime);
            if let Some(tokens) = state.upstream_tokens.as_mut() {
                tokens.refresh_revision = next_revision;
            }
            fresh.set_state(state);
            match self
                .external
                .compare_and_swap(&fresh, version, self.session_deadline(&fresh))
                .await?
            {
                SaveOutcome::Committed => return Ok(fresh),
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

    pub(crate) async fn create_session(
        &self,
        completed: &crate::CompletedLogin,
    ) -> Result<(E::SessionType, Vec<HeaderValue>), SessionError> {
        let seed = PersistedSessionState {
            session_key: generate_session_key(),
            state: SessionState::from_completed(
                completed,
                self.max_lifetime,
                self.upstream_default_lifetime,
                self.retain_id_token,
                &self.retained_claims,
                self.clock.now(),
            )?,
        };

        let session = self.enricher.build_session(seed, completed).await?;
        let deadline = self.session_deadline(&session);
        // Prepare every fallible browser artifact before inserting. Once the
        // record exists, only best-effort superseded-session cleanup remains,
        // so a local seal/encoding failure cannot orphan the new record.
        let cookies = self
            .pointer_cookie_headers(session.persisted().session_key, deadline)
            .await?;
        let now = self.clock.now();
        if deadline <= now {
            return Err(SessionErrorKind::Gone.into());
        }
        self.external.insert(&session, deadline).await?;
        // Login is the session's first activity. Seed liveness immediately so
        // precise idle tracking starts at creation rather than at the first
        // qualifying request after the callback. This remains best-effort like
        // later activity touches: the record deadline is the fail-open bound.
        if let Some((liveness, _)) = &self.liveness
            && let Err(_error) = liveness
                .touch(session.persisted().session_key, now, deadline)
                .await
        {
            self.record_liveness_failure(&LivenessFailure::Touch);
        }
        Ok((session, cookies))
    }

    /// Counts a failed (best-effort) liveness operation.
    pub(super) fn record_liveness_failure(&self, failure: &LivenessFailure) {
        crate::metrics::emit_counter(
            "huskarl.session.liveness_failure",
            [("op", failure.as_str())],
            self.sealer.metrics_name.as_deref(),
        );
    }

    pub(crate) async fn load_session(
        &self,
        headers: &http::HeaderMap,
    ) -> Result<DriverLoad<E::SessionType>, SessionError> {
        let session_key = match self.read_pointer_cookie(headers).await {
            DriverLoad::Absent => return Ok(DriverLoad::Absent),
            DriverLoad::Invalid(reason) => return Ok(DriverLoad::Invalid(reason)),
            DriverLoad::Valid(key) => key,
        };

        Ok(match self.load_live(session_key).await? {
            Some((session, _version)) => DriverLoad::Valid(session),
            None => DriverLoad::Invalid(InvalidSessionReason::SessionNotFound),
        })
    }

    pub(crate) async fn save_session(
        &self,
        session: &E::SessionType,
    ) -> Result<Vec<HeaderValue>, SessionError> {
        let key = session.persisted().session_key;
        for _ in 0..UPDATE_MAX_ATTEMPTS {
            let Some((current, version)) = self.load_live(key).await? else {
                return Err(SessionError::new(SessionErrorKind::Gone, SessionNotFound));
            };
            if !session.state().matches_persisted_refresh(current.state()) {
                return Err(SessionError::new(
                    SessionErrorKind::Conflict,
                    VersionConflict,
                ));
            }
            // Whole-session saves may replace application fields, but may
            // not publish a pending refresh under its old revision. Preserve
            // stored expiry exactly after the wire-precision comparison.
            let mut candidate = session.clone();
            let mut state = candidate.state().clone();
            if let (Some(cand_tokens), Some(curr_tokens)) = (
                state.upstream_tokens.as_mut(),
                current.state().upstream_tokens.as_ref(),
            ) {
                cand_tokens.token_expiry = curr_tokens.token_expiry;
            }
            candidate.set_state(state);
            match self
                .external
                .compare_and_swap(&candidate, version, self.session_deadline(&candidate))
                .await?
            {
                // The session key is unchanged, so no new pointer cookie.
                SaveOutcome::Committed => return Ok(vec![]),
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

    pub(crate) async fn revoke_session(
        &self,
        session: &E::SessionType,
    ) -> Result<(), SessionError> {
        self.external.delete(session).await?;
        // Best-effort: drop the liveness entry too. A failure here just leaves a
        // stale entry that expires under its own TTL; it must not fail logout.
        if let Some((liveness, _)) = &self.liveness {
            let key = session.persisted().session_key;
            if let Err(_error) = liveness.clear(key).await {
                self.record_liveness_failure(&LivenessFailure::Clear);
            }
        }
        Ok(())
    }

    /// Load a record, treating a tombstone left by
    /// [`revoke_observed_session`](Self::revoke_observed_session) as missing.
    pub(super) async fn load_live(
        &self,
        session_key: Uuid,
    ) -> Result<LoadOutcome<E>, SessionError> {
        Ok(self
            .external
            .load(session_key)
            .await?
            .filter(|(session, _)| !session.state().terminated))
    }

    /// Revoke the session only while it still holds the refresh revision the
    /// caller observed, returning the current session otherwise.
    ///
    /// The trait's `delete` is unconditional, so the check is made durable by
    /// first writing a tombstone through `compare_and_swap`: a refresh
    /// committed after our load makes that write conflict, and every later
    /// writer sees the tombstone as a missing record. The delete that follows
    /// is cleanup; if it fails, the tombstone expires under the record's TTL.
    pub(crate) async fn revoke_observed_session(
        &self,
        observed: &E::SessionType,
    ) -> Result<Option<E::SessionType>, SessionError> {
        let key = observed.persisted().session_key;
        let observed_revision = observed.state().refresh_revision();
        for _ in 0..UPDATE_MAX_ATTEMPTS {
            let Some((current, version)) = self.external.load(key).await? else {
                return Ok(None);
            };
            if current.state().terminated {
                self.delete_tombstone(&current).await;
                return Ok(None);
            }
            if current.state().refresh_revision() != observed_revision {
                return Ok(Some(current));
            }
            let mut tombstone = current.clone();
            let mut state = tombstone.state().clone();
            state.terminated = true;
            // Drop the disowned credential, and advance the revision so that
            // a writer which does not know about tombstones still conflicts.
            if let Some(tokens) = state.upstream_tokens.as_mut() {
                tokens.refresh_token = None;
                tokens.refresh_revision = observed_revision.saturating_add(1);
            }
            tombstone.set_state(state);
            match self
                .external
                .compare_and_swap(&tombstone, version, self.session_deadline(&current))
                .await?
            {
                SaveOutcome::Committed => {
                    self.delete_tombstone(&tombstone).await;
                    return Ok(None);
                }
                SaveOutcome::Conflict => {}
                SaveOutcome::Missing => return Ok(None),
            }
        }
        Err(SessionError::new(
            SessionErrorKind::Conflict,
            VersionConflict,
        ))
    }

    /// Best-effort removal of a tombstoned record and its liveness entry. The
    /// tombstone already reads as missing, so failures only delay cleanup.
    async fn delete_tombstone(&self, tombstone: &E::SessionType) {
        if self.external.delete(tombstone).await.is_err() {
            return;
        }
        if let Some((liveness, _)) = &self.liveness
            && let Err(_error) = liveness.clear(tombstone.persisted().session_key).await
        {
            self.record_liveness_failure(&LivenessFailure::Clear);
        }
    }

    /// Delete the record a still-valid incoming pointer cookie references,
    /// before a new login's cookie overwrites the pointer: a fresh login
    /// supersedes the old session, so an exfiltrated copy of its pointer must
    /// not keep working until the storage deadline reaps it. Best-effort:
    /// failures are counted when metrics are enabled and must not fail the login.
    pub(super) async fn delete_superseded_session(&self, headers: &http::HeaderMap) {
        let old_key = match self.read_pointer_cookie(headers).await {
            DriverLoad::Valid(key) => key,
            DriverLoad::Absent | DriverLoad::Invalid(_) => return,
        };
        let result = match self.external.load(old_key).await {
            Ok(Some((old, _version))) => match self.external.delete(&old).await {
                Ok(()) => SupersededDeleteResult::Deleted,
                Err(_error) => SupersededDeleteResult::DeleteFailed,
            },
            Ok(None) => SupersededDeleteResult::NotFound,
            Err(_error) => SupersededDeleteResult::LoadFailed,
        };
        crate::metrics::emit_counter(
            "huskarl.session.superseded_delete",
            [("outcome", result.as_str())],
            self.sealer.metrics_name.as_deref(),
        );
        // Preserve the old liveness verdict when the authoritative record may
        // still exist. Clearing it after a load/delete failure would turn the
        // old record into a fail-open session and reset its idle history on the
        // next request.
        let record_is_gone = matches!(
            result,
            SupersededDeleteResult::Deleted | SupersededDeleteResult::NotFound
        );
        if record_is_gone
            && let Some((liveness, _)) = &self.liveness
            && let Err(_error) = liveness.clear(old_key).await
        {
            self.record_liveness_failure(&LivenessFailure::Clear);
        }
    }
}

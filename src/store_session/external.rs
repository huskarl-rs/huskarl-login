//! External session-store trait, persisted state types, and CAS outcomes.

use serde::{Deserialize, Serialize};
use snafu::Snafu;
use uuid::Uuid;

use crate::{
    Timestamp,
    core::platform::{MaybeSend, MaybeSendSync},
    session::SessionError,
    session_state::{Session, SessionState},
};

/// Persistence backend for a [`StoreBackedSessionStore`](super::StoreBackedSessionStore).
///
/// Implement this trait over Redis, SQL, or another server-side store. Its
/// responsibilities are deliberately limited to insert, load,
/// compare-and-swap, delete, and record retention. Session construction is
/// handled by the [`SessionEnricher`](crate::SessionEnricher) attached to the driver.
///
/// A missing record and a version conflict are normal outcomes, represented
/// by [`LoadOutcome`] and [`SaveOutcome`]. Reserve [`SessionError`] for backend
/// failures. Every successful write must change [`Self::Version`] and apply
/// the supplied `deadline` as the record's absolute retention deadline.
///
/// ## Errors
///
/// Return [`SessionError`] with a classification appropriate to the specific
/// failure. Use [`SessionErrorKind::Unavailable`](crate::SessionErrorKind::Unavailable)
/// for transient connection or service failures, and
/// [`SessionErrorKind::Store`](crate::SessionErrorKind::Store) for corrupt
/// stored data, schema mismatches, or permanent backend failures. Do not
/// classify every database error as unavailable. Preserve the backend cause with
/// [`SessionError::new`]; the driver and engine propagate the error unchanged.
/// Missing records and version conflicts remain ordinary outcomes, not errors.
///
/// ## Versioning contract
///
/// Each record is stored alongside a version — the
/// [`Version`](crate::ExternalSessionStore::Version) associated type — that the
/// store owns entirely. It never appears in the session type; it travels through
/// the trait methods instead:
///
/// - [`load`](crate::ExternalSessionStore::load) returns the stored version with
///   the session, and the driver supplies a loaded version as `expected` when
///   attempting a write.
/// - [`compare_and_swap`](crate::ExternalSessionStore::compare_and_swap) writes
///   only if the stored version still equals `expected`, changing it on success
///   and returning [`SaveOutcome::Conflict`](crate::SaveOutcome) on a version
///   mismatch or [`SaveOutcome::Missing`](crate::SaveOutcome) if the row is gone.
///   Never insert a missing row: logout must not be undone by an in-flight write.
///
/// Version is compared by **equality only**, so any per-write-unique value works:
/// an integer column you `+ 1` on write, a database row version (e.g. Postgres
/// `xmin`), an `ETag`, a fresh UUID per write.
///
/// ## TTL contract
///
/// Every insert and compare-and-swap receives an absolute `deadline` from
/// the driver: the effective absolute session cap (`min(session.expire_at(),
/// created_at + max_lifetime)`). Idle expiry is enforced independently by the
/// [`LivenessStore`](crate::LivenessStore) (whose entries use the same absolute
/// TTL so a liveness entry never expires before its session record), allowing
/// active login-only sessions to remain valid up to `max_lifetime` without
/// rewriting the backing record on every request. Apply the supplied deadline as
/// the record's absolute TTL on **every** successful write, erring late:
///
/// - The deadline is measured on the application's clock, so a backend expiring
///   exactly at it by its own clock can already be early — deleting early logs a
///   user out, while a late delete costs storage and stretches the idle bound by
///   at most the skew. Add a margin; rounding up is free.
/// - Re-apply the TTL on **every** write — backends like Redis drop a key's TTL
///   on a plain overwrite.
/// - Never use a sliding window: one shorter than the remaining deadline deletes
///   an idle-but-valid record out from under its user.
/// - On backends whose TTLs are relative (Cassandra, etcd leases), compute
///   `deadline − now` at write time and clamp up to a small positive value rather
///   than deleting.
///
/// Without a [`LivenessStore`](crate::LivenessStore), the engine does not
/// enforce an idle timeout, and abandoned records (including any stored
/// upstream refresh tokens) remain in storage until `deadline`. If you use a
/// long `max_lifetime` and want idle sessions to expire earlier, attach a
/// [`LivenessStore`](crate::LivenessStore) with
/// [`StoreBackedSessionStore::with_liveness`](super::StoreBackedSessionStore::with_liveness).
///
/// See [Implement an external session store](crate::_docs::how_to::external_store)
/// for a worked implementation.
pub trait ExternalSessionStore: MaybeSendSync {
    /// The session type returned by this store. Must implement [`Session`] and
    /// [`PersistedSession`]. `Clone` because
    /// [`PendingPersist::commit`](crate::engine::PendingPersist::commit)
    /// persists from a clone.
    type SessionType: Session + PersistedSession + Clone + MaybeSendSync + 'static;

    /// Optimistic-concurrency token: returned by [`load`](Self::load) with
    /// the session and handed back unchanged as `expected` to
    /// [`compare_and_swap`](Self::compare_and_swap). Compared by equality
    /// only. See the
    /// [versioning contract](ExternalSessionStore#versioning-contract) for
    /// choosing a representation.
    type Version: MaybeSendSync + 'static;

    /// Persist a newly created session. Called once per login, after
    /// enrichment. Apply `deadline` as the record's absolute TTL; the retention
    /// contract on [`compare_and_swap`](Self::compare_and_swap) applies.
    fn insert(
        &self,
        session: &Self::SessionType,
        deadline: Timestamp,
    ) -> impl Future<Output = Result<(), SessionError>> + MaybeSend;

    /// Load a session by its key, together with the stored
    /// [`Version`](Self::Version). Returns `None` if the key does not exist.
    fn load(
        &self,
        session_key: Uuid,
    ) -> impl Future<Output = Result<LoadOutcome<Self>, SessionError>> + MaybeSend;

    /// Save `session` only if the stored [`Version`](Self::Version) still
    /// equals `expected`, changing it on success. Return
    /// [`SaveOutcome::Conflict`] for a version mismatch or
    /// [`SaveOutcome::Missing`] when the record does not exist, without
    /// writing. Never insert a missing record: this prevents an in-flight
    /// write from resurrecting a session deleted by logout.
    ///
    /// Apply the supplied `deadline` as the record's absolute TTL on **every**
    /// successful write — backends like Redis drop a key's TTL on a plain
    /// overwrite — and never convert it to a sliding duration.
    /// See the [TTL contract](ExternalSessionStore#ttl-contract)
    /// for the full retention contract.
    fn compare_and_swap(
        &self,
        session: &Self::SessionType,
        expected: Self::Version,
        deadline: Timestamp,
    ) -> impl Future<Output = Result<SaveOutcome, SessionError>> + MaybeSend;

    /// Delete the session's stored record. Idempotent: a missing record is
    /// `Ok(())`.
    fn delete(
        &self,
        session: &Self::SessionType,
    ) -> impl Future<Output = Result<(), SessionError>> + MaybeSend;
}

/// Outcome of [`ExternalSessionStore::load`]: the session and its stored
/// version, or `None` if the key does not exist.
pub type LoadOutcome<E> = Option<(
    <E as ExternalSessionStore>::SessionType,
    <E as ExternalSessionStore>::Version,
)>;

/// Outcome of an [`ExternalSessionStore::compare_and_swap`] write.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaveOutcome {
    /// The version matched; the session was written and the version changed.
    Committed,
    /// Another writer changed the version first; nothing was written.
    Conflict,
    /// The record no longer exists; nothing was written.
    ///
    /// In particular, a save racing logout must return this instead of
    /// recreating the deleted record.
    Missing,
}

/// [`StoreBackedSessionStore::update`](super::StoreBackedSessionStore::update)
/// found no session for the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Snafu)]
#[snafu(display("session not found"))]
pub struct SessionNotFound;

/// [`StoreBackedSessionStore::update`](super::StoreBackedSessionStore::update)
/// exhausted its retry budget under sustained concurrent rewrites.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Snafu)]
#[snafu(display("session update conflict: the session was modified concurrently"))]
pub struct VersionConflict;

/// Framework-managed session state carried by every store-backed session, and
/// the seed passed to the [`SessionEnricher`](crate::SessionEnricher) after
/// login.
#[non_exhaustive]
#[derive(Clone, Serialize, Deserialize, bon::Builder)]
pub struct PersistedSessionState {
    /// Primary lookup key in the external store. A time-ordered `UUIDv7`.
    pub session_key: Uuid,
    /// Shared token and timing state. See [`SessionState`] for the field set.
    pub state: SessionState,
}

impl Session for PersistedSessionState {
    fn state(&self) -> &SessionState {
        &self.state
    }
    fn set_state(&mut self, state: SessionState) {
        self.state = state;
    }
}

/// Exposes the embedded [`PersistedSessionState`] to the framework. Implemented
/// by every store-backed session type, forwarding to its embedded field.
pub trait PersistedSession {
    /// Returns a shared reference to the embedded [`PersistedSessionState`].
    fn persisted(&self) -> &PersistedSessionState;

    /// Returns a mutable reference to the embedded [`PersistedSessionState`].
    fn persisted_mut(&mut self) -> &mut PersistedSessionState;
}

impl PersistedSession for PersistedSessionState {
    fn persisted(&self) -> &PersistedSessionState {
        self
    }
    fn persisted_mut(&mut self) -> &mut PersistedSessionState {
        self
    }
}

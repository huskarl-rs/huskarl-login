use std::sync::atomic::{AtomicBool, AtomicUsize};

use super::*;
use crate::{
    ExternalSessionStore, LoadOutcome, SaveOutcome,
    core::{
        secrets::SecretString,
        time::{Clock, ManualTime},
    },
};

/// Fails the first refresh write, optionally after it has committed.
struct FailingRefreshStore {
    inner: RevocableExternalStore<PersistedSessionState>,
    fail_once: AtomicBool,
    lose_acknowledgement: bool,
}

impl ExternalSessionStore for FailingRefreshStore {
    type SessionType = PersistedSessionState;
    type Version = u64;

    async fn insert(
        &self,
        session: &PersistedSessionState,
        deadline: Timestamp,
    ) -> Result<(), SessionError> {
        self.inner.insert(session, deadline).await
    }

    async fn load(&self, key: uuid::Uuid) -> Result<LoadOutcome<Self>, SessionError> {
        self.inner.load(key).await
    }

    async fn compare_and_swap(
        &self,
        session: &PersistedSessionState,
        expected: u64,
        deadline: Timestamp,
    ) -> Result<SaveOutcome, SessionError> {
        if self.fail_once.swap(false, Ordering::Relaxed) {
            if self.lose_acknowledgement {
                assert_eq!(
                    self.inner
                        .compare_and_swap(session, expected, deadline)
                        .await?,
                    SaveOutcome::Committed
                );
            }
            return Err(SessionError::new(
                SessionErrorKind::Unavailable,
                crate::testing::InjectedExternalStoreError,
            ));
        }
        self.inner
            .compare_and_swap(session, expected, deadline)
            .await
    }

    async fn delete(&self, session: &PersistedSessionState) -> Result<(), SessionError> {
        self.inner.delete(session).await
    }
}

struct PendingRefresh {
    engine: LoginEngine<StoreBackedSessionStore<FailingRefreshStore>>,
    external: RevocableExternalStore<PersistedSessionState>,
    headers: HeaderMap,
    pending: PendingPersist<PersistedSessionState>,
}

async fn pending_refresh(lose_acknowledgement: bool) -> PendingRefresh {
    let now = Timestamp::from_second(1_700_000_000).unwrap();
    let time = ManualTime::new(now);
    let external = RevocableExternalStore::default();
    let store = StoreBackedSessionStore::builder()
        .external(FailingRefreshStore {
            inner: external.clone(),
            fail_once: AtomicBool::new(true),
            lose_acknowledgement,
        })
        .sealer(test_sealer().await)
        .cookie_name("session".parse().unwrap())
        .cookie_path("/".parse().unwrap())
        .build();
    let engine = LoginEngine::builder()
        .config(default_config())
        .grant(test_grant_with_time(TokenHttp, time.clone(), time.clone()).await)
        .session_store(store)
        .build()
        .unwrap();
    let response = crate::client::grant::core::RawTokenResponse::builder()
        .access_token(SecretString::new("old-access-token"))
        .refresh_token(SecretString::new("refresh-token"))
        .token_type("Bearer")
        .expires_in(1)
        .build()
        .into_token_response_with_receipt(None, crate::test_support::token_receipt(now))
        .unwrap();
    let completed = CompletedLogin::builder().token_response(response).build();
    let (_, cookies) = engine
        .session_store()
        .create(completed, &HeaderMap::new())
        .await
        .unwrap();
    let headers = request_cookies(&cookies);
    time.advance(Duration::from_mins(1)).unwrap();
    let LoadedSession::ActivePending { pending } = engine.load_session(&headers).await.unwrap()
    else {
        panic!("a failed eager refresh persist must leave a pending retry");
    };
    let (stored, _) = external
        .load(pending.session().session_key)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        stored.state().refresh_revision(),
        u64::from(lose_acknowledgement)
    );
    assert_eq!(pending.expected_refresh_revision, 0);
    assert_eq!(
        pending.session().upstream_tokens().unwrap().token_expiry,
        time.now() + Duration::from_hours(1)
    );
    PendingRefresh {
        engine,
        external,
        headers,
        pending,
    }
}

fn assert_session_clears(clears: super::super::SetCookies) {
    let headers = clears.into_headers();
    assert_eq!(headers.len(), 2);
    for name in ["__Host-session", "__Host-session.kid"] {
        assert!(headers.iter().any(|header| {
            let value = header.to_str().unwrap();
            value.starts_with(&format!("{name}=; ")) && value.contains("Max-Age=0")
        }));
    }
}

#[rstest]
#[case::failed_write(false)]
#[case::lost_acknowledgement(true)]
#[tokio::test]
async fn pending_refresh_is_abandoned_after_termination(#[case] lose_acknowledgement: bool) {
    let PendingRefresh {
        engine,
        external,
        headers,
        pending,
    } = pending_refresh(lose_acknowledgement).await;
    let probe = Arc::new(AtomicUsize::new(0));
    let pending = pending.with_drop_probe(Arc::clone(&probe));
    let session = pending.session_arc();

    let (clears, revocation) = engine
        .terminate_session(&session, &headers)
        .await
        .into_parts();
    revocation.unwrap();
    assert_session_clears(clears);
    assert!(external.is_empty());
    let calls = external.calls();
    pending.abandon();
    assert_eq!(probe.load(Ordering::Relaxed), 0);
    assert_eq!(
        external.calls(),
        calls,
        "abandon must not retry the refresh write"
    );

    let LoadedSession::Cleared { reason, clears } = engine.load_session(&headers).await.unwrap()
    else {
        panic!("the original pointer must no longer authenticate");
    };
    assert_eq!(reason, TeardownReason::InvalidSession);
    assert_session_clears(clears);
}

#[rstest]
#[case::failed_write(false)]
#[case::lost_acknowledgement(true)]
#[tokio::test]
async fn pending_refresh_is_retained_until_failed_termination_is_retried(
    #[case] lose_acknowledgement: bool,
) {
    let PendingRefresh {
        engine,
        external,
        headers,
        pending,
    } = pending_refresh(lose_acknowledgement).await;
    let probe = Arc::new(AtomicUsize::new(0));
    let pending = pending.with_drop_probe(Arc::clone(&probe));
    let key = pending.session().session_key;
    external.set_fail_deletes(true);

    let (clears, revocation) = engine
        .terminate_session(pending.session(), &headers)
        .await
        .into_parts();
    assert_eq!(
        revocation.unwrap_err().kind(),
        SessionErrorKind::Unavailable
    );
    assert_session_clears(clears);
    assert!(
        external.contains(key),
        "failed revocation must be reported independently"
    );

    external.set_fail_deletes(false);
    let (clears, revocation) = engine
        .terminate_session(pending.session(), &headers)
        .await
        .into_parts();
    revocation.unwrap();
    assert_session_clears(clears);
    pending.abandon();
    assert!(external.is_empty());
    assert_eq!(probe.load(Ordering::Relaxed), 0);
}

#[rstest]
#[case::failed_write(false)]
#[case::lost_acknowledgement(true)]
#[tokio::test]
async fn pending_refresh_commit_after_termination_cannot_restore_session(
    #[case] lose_acknowledgement: bool,
) {
    let PendingRefresh {
        engine,
        external,
        headers,
        pending,
    } = pending_refresh(lose_acknowledgement).await;
    let probe = Arc::new(AtomicUsize::new(0));
    let pending = pending.with_drop_probe(Arc::clone(&probe));
    let session = pending.session_arc();
    let (clears, revocation) = engine
        .terminate_session(&session, &headers)
        .await
        .into_parts();
    revocation.unwrap();
    assert_session_clears(clears);

    // A response-phase retry can arrive after another request has terminated
    // the session. Even a previously committed refresh must not recreate it.
    let calls = external.calls();
    let error = pending.commit(&engine, &headers).await.unwrap_err();
    assert_eq!(error.kind(), SessionErrorKind::Gone);
    assert!(external.is_empty());
    assert_eq!(external.calls().inserts, calls.inserts);
    assert_eq!(external.calls().compare_and_swaps, calls.compare_and_swaps);
    assert_eq!(probe.load(Ordering::Relaxed), 0);
}
